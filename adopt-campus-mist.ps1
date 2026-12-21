# SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
    Phase E brownfield Juniper Mist Wired Assurance campus adoption wrapper (monitoring-only safety).

.DESCRIPTION
    Executes a safe 2-stage Phase E Mist onboarding workflow across a target campus (or explicit
    switch list) after upgrades and baseline hardening:

      Stage 1 (Pre-Flight Dry-Run & Guardrails - Zero Persistent Change):
        - Authenticates to Juniper Mist API using a scoped Org API Token (via $env:MIST_API_TOKEN
          or a hidden SecureString prompt; token is passed via stdin and never logged).
        - Auto-maps the campus code (or explicit -MistSite) to the Mist Site UUID.
        - Verifies target switch serial numbers do NOT have Mist 'Manage Configuration' enabled
          (prevents Mist from overwriting brownfield VLANs/trunks upon connection).
        - Probes DNS resolution + outbound TCP/2200 reachability from each switch to Mist oc-term.
        - Runs `configure exclusive` -> `commit check` -> `rollback 0` on every targeted switch.

      Stage 2 (Live Commit & TCP/2200 Tunnel Verification):
        - Only runs if Stage 1 passes 100% (skipped when -DryRunOnly is set).
        - Backs up pre-Mist `config.set.txt`, commits Mist `outbound-ssh` stanzas, saves rescue
          configuration, and verifies `show system connections | match 2200` reaches ESTABLISHED.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\adopt-campus-mist.ps1 -Site CAMPUS_A -Manifest deliverables\site-inventory.json

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\adopt-campus-mist.ps1 -Site CAMPUS_A -MistSite "Campus A Elementary" -MistHost api.ac2.mist.com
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

    [string]$Manifest = "deliverables\site-inventory.json",
    [string]$CredentialsFile = "credentials.json",
    [string]$MistHost = $(if ($env:MIST_HOST) { $env:MIST_HOST } else { "api.mist.com" }),
    [string]$OrgId = $(if ($env:MIST_ORG_ID) { $env:MIST_ORG_ID } else { "" }),
    [string]$MistSite = "",
    [switch]$Unassigned,
    [switch]$SkipReachabilityCheck,
    [switch]$DryRunOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"

if (-not $Site -and (-not $HostList -or $HostList.Count -eq 0)) {
    Write-Error "Specify -Site <CAMPUS> and/or -HostList <SW1,SW2> so you adopt one campus wave at a time."
    exit 1
}

if ($Unassigned -and $MistSite) {
    Write-Error "Cannot combine -Unassigned and -MistSite."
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

$CommonArgs = @(
    "-m", "junos_upgrader.cli", "adopt-mist",
    "--manifest", $ManifestPath,
    "--credentials-file", $CredsPath,
    "--mist-host", $MistHost,
    "--mist-token-stdin"
)

if ($Site) {
    $CommonArgs += @("--site", $Site)
}
foreach ($h in $HostList) {
    if ($h -and $h.Trim()) {
        $CommonArgs += @("--host", $h.Trim())
    }
}
if ($OrgId) {
    $CommonArgs += @("--org-id", $OrgId)
}
if ($MistSite) {
    $CommonArgs += @("--mist-site", $MistSite)
}
if ($Unassigned) {
    $CommonArgs += "--unassigned"
}
if ($SkipReachabilityCheck) {
    $CommonArgs += "--skip-reachability-check"
}

Write-Host ""
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  Phase E: Juniper Mist Brownfield Adoption (Monitoring-Only Safety)" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  Manifest    : $ManifestPath" -ForegroundColor White
Write-Host "  Mist Cloud  : $MistHost" -ForegroundColor White
if ($Site) { Write-Host "  Campus Code : $Site" -ForegroundColor White }
if ($MistSite) { Write-Host "  Mist Site   : $MistSite" -ForegroundColor White }
Write-Host ""

$PlainToken = $env:MIST_API_TOKEN
$BstrToken = [IntPtr]::Zero

try {
    if (-not $PlainToken) {
        $SecToken = Read-Host -Prompt "Enter scoped Juniper Mist API Token" -AsSecureString
        $BstrToken = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecToken)
        $PlainToken = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($BstrToken)
    }

    if (-not $PlainToken -or -not $PlainToken.Trim()) {
        Write-Error "Mist API Token cannot be empty."
        exit 1
    }

    Write-Host "[Stage 1/2] Running Mist monitoring-only check, switch TCP/2200 probe & commit-check DRY-RUN..." -ForegroundColor Cyan
    $DryArgs = $CommonArgs + @("--dry-run")
    $PlainToken | & $PythonExe @DryArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Error "[HARD STOP] Stage 1 Mist dry-run failed (exit $LASTEXITCODE). No switches were modified."
        exit $LASTEXITCODE
    }
    Write-Host "[Stage 1/2 PASS] Mist inventory safety, DNS + TCP/2200 reachability, and Junos commit-check passed." -ForegroundColor Green

    if ($DryRunOnly) {
        Write-Host "[Stage 2/2 SKIPPED] -DryRunOnly specified; zero persistent changes made." -ForegroundColor Yellow
        exit 0
    }

    Write-Host ""
    Write-Host "[Stage 2/2] Committing Mist outbound-ssh stanzas & verifying TCP/2200 session ESTABLISHED..." -ForegroundColor Cyan
    $PlainToken | & $PythonExe @CommonArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Error "[FAIL] Stage 2 Mist adoption reported failures (exit $LASTEXITCODE)."
        exit $LASTEXITCODE
    }
    Write-Host "[Stage 2/2 PASS] Phase E Mist Wired Assurance adoption completed." -ForegroundColor Green
} finally {
    if ($BstrToken -ne [IntPtr]::Zero) {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BstrToken)
    }
    $PlainToken = $null
}
