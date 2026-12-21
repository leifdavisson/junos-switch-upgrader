# SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
    Safe 3-step business-hours campus authentication cutover wrapper (RADIUS -> Local Super-User).

.DESCRIPTION
    Executes the lockout-proof 3-step sequence across a target campus (or explicit switch list)
    during business hours with zero reboots:

      Step 1 (Additive Only - RADIUS Untouched):
        Logs in using existing credentials.json (e.g. legacy 18.1 RADIUS / root), cleans storage,
        syncs skewed switch clocks, commits the new local super-user account on every switch
        missing it (including switches that currently rely on `ssh root-login allow`), and saves
        the rescue configuration.

      Step 2 (Fresh-Session Proof Using ONLY New Local Account):
        Runs a read-only `precheck` authenticating EXCLUSIVELY as `-FallbackUser` via in-memory
        `$env:JUNOS_PASSWORD` (`credentials.json` is intentionally omitted). Hard-stops before any
        RADIUS or SSH root-login change if even one switch fails fresh SSH login as `-FallbackUser`.

      Step 3 (Optional `-RemoveRadius` Cutover With `commit confirmed` + Live SSH Re-Verify):
        Only after Step 2 succeeds 100%, runs `junos-upgrader harden --dry-run` followed by live
        `junos-upgrader harden --remove-radius --harden-ssh --save-rescue` as `-FallbackUser`.
        Uses Junos `commit confirmed 3` and verifies a brand-new SSH connection before confirming
        the final commit (auto-rolls back on any login failure).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\prepare-campus-auth.ps1 -Site CAMPUS_A -FallbackUser netops_local -Manifest deliverables\site-inventory.json

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\prepare-campus-auth.ps1 -Site CAMPUS_A -FallbackUser netops_local -Manifest deliverables\site-inventory.json -RemoveRadius
#>
[System.Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSAvoidUsingPlainTextForPassword',
    'CredentialsFile',
    Justification = 'Path to a JSON credentials file on disk, not a plaintext password string.'
)]
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$Site = "",

    [Parameter(Mandatory = $false)]
    [string[]]$HostList = @(),

    [string]$FallbackUser = "netops_local",
    [string]$Manifest = "deliverables\site-inventory.json",
    [string]$CredentialsFile = "credentials.json",
    [string]$Releases = "",
    [string]$FallbackSshKey = "",
    [switch]$PurgePreviousPkg,
    [switch]$RemoveRadius
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"

if (-not $Site -and (-not $HostList -or $HostList.Count -eq 0)) {
    Write-Error "Specify -Site <CAMPUS> and/or -HostList <SW1,SW2> so you target one campus wave at a time."
    exit 1
}

if ($FallbackUser.Trim().ToLower() -eq "root") {
    Write-Error "-FallbackUser must be a dedicated non-root super-user (e.g. netops_local), not 'root'."
    exit 1
}

$PythonExe = $null
if (Test-Path $VenvPython) {
    $PythonExe = $VenvPython
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $PythonExe = (Get-Command python).Source
} else {
    Write-Error "Python / .venv not found. Run '.\setup-windows.ps1 -Fix' first."
    exit 1
}

function Resolve-InputPath([string]$Candidate) {
    if ([System.IO.Path]::IsPathRooted($Candidate)) { return $Candidate }
    $PwdCandidate = Join-Path (Get-Location).Path $Candidate
    if (Test-Path $PwdCandidate) { return $PwdCandidate }
    return (Join-Path $RepoRoot $Candidate)
}

$ManifestPath = Resolve-InputPath $Manifest
if (-not (Test-Path $ManifestPath)) {
    Write-Error "Inventory manifest not found: $ManifestPath"
    exit 1
}

$CredsPath = Resolve-InputPath $CredentialsFile
if (-not (Test-Path $CredsPath)) {
    Write-Error "Credentials file not found: $CredsPath"
    exit 1
}

$ReleasesArgs = @()
if ($Releases) {
    $RelPath = Resolve-InputPath $Releases
    if (-not (Test-Path $RelPath)) {
        Write-Error "Releases catalog not found: $RelPath"
        exit 1
    }
    $ReleasesArgs = @("--releases", $RelPath)
}

$FilterArgs = @()
if ($Site) {
    $FilterArgs += @("--site", $Site)
}
foreach ($h in $HostList) {
    if ($h -and $h.Trim()) {
        $FilterArgs += @("--host", $h.Trim())
    }
}

Write-Host ""
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  Junos Safe 3-Step Campus Authentication Prep (Zero Reboots)" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  Manifest       : $ManifestPath" -ForegroundColor White
if ($Site) { Write-Host "  Target Site    : $Site" -ForegroundColor White }
if ($HostList.Count -gt 0) { Write-Host ("  Target Host(s) : " + ($HostList -join ", ")) -ForegroundColor White }
Write-Host "  Local Admin    : $FallbackUser (class super-user)" -ForegroundColor White
Write-Host ("  Step 3 Cutover : " + $(if ($RemoveRadius) { "ENABLED (remove RADIUS + ssh root-login deny after Step 2 proof)" } else { "SKIPPED (add & prove $FallbackUser only; pass -RemoveRadius to cut over)" })) -ForegroundColor Yellow
Write-Host ""

$SecPw1 = Read-Host -Prompt "Enter password for local super-user '$FallbackUser'" -AsSecureString
$SecPw2 = Read-Host -Prompt "Confirm password for local super-user '$FallbackUser'" -AsSecureString

$Bstr1 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecPw1)
$Bstr2 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecPw2)
$PrevEnvPw = $env:JUNOS_PASSWORD

try {
    $Plain1 = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($Bstr1)
    $Plain2 = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($Bstr2)
    if (-not $Plain1 -or $Plain1 -ne $Plain2) {
        Write-Error "Passwords did not match or were empty. Aborting before touching any switch."
        exit 1
    }

    # ------------------------------------------------------------------
    # STEP 1: Add local super-user non-destructively (RADIUS untouched)
    # ------------------------------------------------------------------
    Write-Host ""
    Write-Host "[Step 1/3] Adding '$FallbackUser' via existing credentials (RADIUS left intact)..." -ForegroundColor Cyan
    $Step1Args = @(
        "-m", "junos_upgrader.cli", "precheck",
        "--manifest", $ManifestPath,
        "--credentials-file", $CredsPath,
        "--fix",
        "--create-fallback-user", $FallbackUser,
        "--fallback-password-stdin",
        "--yes"
    ) + $ReleasesArgs + $FilterArgs

    if ($FallbackSshKey) {
        $Step1Args += @("--fallback-ssh-key", $FallbackSshKey)
    }
    if ($PurgePreviousPkg) {
        $Step1Args += "--purge-previous-pkg"
    }

    $Plain1 | & $PythonExe @Step1Args
    if ($LASTEXITCODE -ne 0) {
        Write-Error "[HARD STOP] Step 1 failed (exit $LASTEXITCODE). RADIUS was NOT modified; resolve failing switch(es) before proceeding."
        exit $LASTEXITCODE
    }
    Write-Host "[Step 1/3 PASS] '$FallbackUser' provisioned and rescue configs saved." -ForegroundColor Green

    # ------------------------------------------------------------------
    # STEP 2: Prove fresh SSH login using ONLY $FallbackUser
    # ------------------------------------------------------------------
    Write-Host ""
    Write-Host "[Step 2/3] Proving fresh SSH login using ONLY '$FallbackUser' (credentials.json bypassed)..." -ForegroundColor Cyan
    $env:JUNOS_PASSWORD = $Plain1
    $Step2Args = @(
        "-m", "junos_upgrader.cli", "precheck",
        "--manifest", $ManifestPath,
        "--username", $FallbackUser
    ) + $ReleasesArgs + $FilterArgs

    & $PythonExe @Step2Args
    if ($LASTEXITCODE -ne 0) {
        Write-Error "[HARD STOP] Step 2 fresh login proof as '$FallbackUser' failed (exit $LASTEXITCODE). RADIUS was NOT removed."
        exit $LASTEXITCODE
    }
    Write-Host "[Step 2/3 PASS] Every targeted switch authenticated a brand-new SSH session as '$FallbackUser'." -ForegroundColor Green

    # ------------------------------------------------------------------
    # STEP 3 (Optional): Cut over to local auth & remove RADIUS safely
    # ------------------------------------------------------------------
    if (-not $RemoveRadius) {
        Write-Host ""
        Write-Host "[Step 3/3 SKIPPED] Pass -RemoveRadius when ready to delete system radius-server and enforce ssh root-login deny." -ForegroundColor Yellow
        Write-Host "REMINDER: Add '$FallbackUser' to your password vault and credentials.json before running stage/upgrade." -ForegroundColor Green
        exit 0
    }

    Write-Host ""
    Write-Host "[Step 3a/3] Running 'commit check' dry-run for RADIUS removal & SSH root-login deny..." -ForegroundColor Cyan
    $HardenBaseArgs = @(
        "-m", "junos_upgrader.cli", "harden",
        "--manifest", $ManifestPath,
        "--username", $FallbackUser,
        "--remove-radius",
        "--harden-ssh",
        "--no-clean-debug-traceoptions",
        "--no-syslog-archive",
        "--no-auto-snapshot",
        "--no-enable-lldp",
        "--save-rescue"
    ) + $FilterArgs

    & $PythonExe @HardenBaseArgs "--dry-run"
    if ($LASTEXITCODE -ne 0) {
        Write-Error "[HARD STOP] Step 3a `commit check` dry-run failed (exit $LASTEXITCODE). No auth changes were committed."
        exit $LASTEXITCODE
    }

    Write-Host ""
    Write-Host "[Step 3b/3] Committing RADIUS removal via 'commit confirmed 3' + live fresh-SSH verification..." -ForegroundColor Cyan
    & $PythonExe @HardenBaseArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Error "[HARD STOP] Step 3b auth cutover failed (exit $LASTEXITCODE); unverified switches rolled back automatically."
        exit $LASTEXITCODE
    }

    Write-Host ""
    Write-Host "======================================================================" -ForegroundColor Green
    Write-Host "  SUCCESS: All 3 steps passed. Local super-user '$FallbackUser' is" -ForegroundColor Green
    Write-Host "  verified live, RADIUS is removed, and rescue configs are updated." -ForegroundColor Green
    Write-Host "  NEXT: Put '$FallbackUser' first in credentials.json (and in vault)" -ForegroundColor Green
    Write-Host "        before running 'junos-upgrader stage' / 'upgrade'." -ForegroundColor Green
    Write-Host "======================================================================" -ForegroundColor Green
    exit 0
} finally {
    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($Bstr1)
    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($Bstr2)
    $Plain1 = $null
    $Plain2 = $null
    if ($null -eq $PrevEnvPw) {
        Remove-Item Env:JUNOS_PASSWORD -ErrorAction SilentlyContinue
    } else {
        $env:JUNOS_PASSWORD = $PrevEnvPw
    }
}
