# SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
    Helpdesk-ready emergency Junos serial console password recovery wrapper for Windows.

.DESCRIPTION
    Auto-detects USB-to-Serial (FTDI) COM ports, verifies pyserial in .venv, prompts securely
    for the new root/admin password (hidden, never passed on the command line), and runs
    `junos-upgrader recover-password` over the serial console.

    Supports both EX2300/EX3400/EX4100/EX4400 (FreeBSD/armv6 U-Boot loader: Ctrl-C -> 5 -> 2)
    and legacy EX4300/EX4600/QFX (Space -> boot -s -> recovery).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\recover-switch.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\recover-switch.ps1 -Port COM4 -AdminUser netops_local -Me0Dhcp
#>
[CmdletBinding()]
param(
    [string]$Port = "",
    [int]$Baud = 9600,
    [string]$AdminUser = "admin",
    [switch]$Me0Dhcp,
    [string]$Me0Ip = "",
    [switch]$NoReboot,
    [int]$BootTimeout = 300,
    [int]$CliTimeout = 240
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$VenvCli = Join-Path $RepoRoot ".venv\Scripts\junos-upgrader.exe"

Write-Host ""
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host "  Junos Switch Emergency Serial Console Password Recovery" -ForegroundColor Cyan
Write-Host "==============================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Locate junos-upgrader & verify pyserial
$PythonExe = $null
if (Test-Path $VenvPython) {
    $PythonExe = $VenvPython
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $PythonExe = (Get-Command python).Source
} else {
    Write-Error "Python / .venv not found. Run '.\setup-windows.ps1 -Fix' first."
    exit 1
}

& $PythonExe -c "import serial" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[*] Installing pyserial for Windows COM port access..." -ForegroundColor Yellow
    & $PythonExe -m pip install --quiet pyserial
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Failed to install pyserial. Install manually with: $PythonExe -m pip install pyserial"
        exit 1
    }
}

# 2. Auto-detect COM port if not explicitly provided
if (-not $Port) {
    $Detected = @()
    try {
        $PnpPorts = Get-CimInstance Win32_PnPEntity -Filter "Name LIKE '%(COM%)'" -ErrorAction SilentlyContinue
        foreach ($item in $PnpPorts) {
            if ($item.Name -match '\((COM\d+)\)') {
                $Detected += [PSCustomObject]@{
                    Port        = $Matches[1]
                    Description = $item.Name
                    IsFtdi      = ($item.Name -match 'FTDI|USB Serial|Prolific|CP210|CH340')
                }
            }
        }
    } catch {
        # Fallback to .NET SerialPort list
        foreach ($p in [System.IO.Ports.SerialPort]::GetPortNames()) {
            $Detected += [PSCustomObject]@{
                Port        = $p
                Description = $p
                IsFtdi      = $true
            }
        }
    }

    if ($Detected.Count -eq 0) {
        Write-Error "No serial COM ports detected. Plug in your FTDI USB-to-RJ45 console cable and retry."
        exit 1
    }

    Write-Host "Detected serial COM port(s):" -ForegroundColor Green
    for ($i = 0; $i -lt $Detected.Count; $i++) {
        $tag = if ($Detected[$i].IsFtdi) { " [USB/FTDI]" } else { "" }
        Write-Host ("  [{0}] {1} - {2}{3}" -f ($i + 1), $Detected[$i].Port, $Detected[$i].Description, $tag)
    }

    $FtdiPorts = @($Detected | Where-Object { $_.IsFtdi })
    if ($Detected.Count -eq 1) {
        $Port = $Detected[0].Port
        Write-Host "[*] Auto-selected $Port" -ForegroundColor Cyan
    } elseif ($FtdiPorts.Count -eq 1) {
        $Port = $FtdiPorts[0].Port
        Write-Host "[*] Auto-selected USB/FTDI port $Port" -ForegroundColor Cyan
    } else {
        $Choice = Read-Host "Enter COM port name (e.g. COM4) or number [1-$($Detected.Count)]"
        if ($Choice -match '^\d+$') {
            $Idx = [int]$Choice - 1
            if ($Idx -lt 0 -or $Idx -ge $Detected.Count) {
                Write-Error "Invalid selection."
                exit 1
            }
            $Port = $Detected[$Idx].Port
        } else {
            $Port = $Choice.Trim().ToUpper()
        }
    }
}

if ($Me0Dhcp -and $Me0Ip) {
    Write-Error "Specify either -Me0Dhcp or -Me0Ip, not both."
    exit 1
}

# 3. Prompt securely for new password (hidden, confirmed, never passed as CLI arg)
Write-Host ""
Write-Host "Target COM port : $Port ($Baud 8N1)" -ForegroundColor White
Write-Host "Admin user      : $AdminUser (plus root)" -ForegroundColor White
if ($Me0Dhcp) { Write-Host "me0.0 config    : DHCP" -ForegroundColor White }
elseif ($Me0Ip) { Write-Host "me0.0 config    : $Me0Ip" -ForegroundColor White }
Write-Host ""

$SecPw1 = Read-Host -Prompt "Enter NEW root/admin password" -AsSecureString
$SecPw2 = Read-Host -Prompt "Confirm NEW root/admin password" -AsSecureString

$Bstr1 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecPw1)
$Bstr2 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecPw2)
try {
    $Plain1 = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($Bstr1)
    $Plain2 = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($Bstr2)
    if (-not $Plain1 -or $Plain1 -ne $Plain2) {
        Write-Error "Passwords did not match or were empty. Aborting."
        exit 1
    }

    $CliArgs = @(
        "-m", "junos_upgrader.cli", "recover-password",
        "--port", $Port,
        "--baud", "$Baud",
        "--password-stdin",
        "--boot-timeout", "$BootTimeout",
        "--cli-timeout", "$CliTimeout"
    )
    if ($AdminUser) {
        $CliArgs += @("--admin-user", $AdminUser)
    }
    if ($Me0Dhcp) {
        $CliArgs += "--me0-dhcp"
    } elseif ($Me0Ip) {
        $CliArgs += @("--me0-ip", $Me0Ip)
    }
    if ($NoReboot) {
        $CliArgs += "--no-reboot"
    }

    Write-Host ""
    Write-Host "READY: When you see 'Listening on serial console', UNPLUG and REPLUG switch power." -ForegroundColor Yellow
    Write-Host "       Leave the console cable connected until 'Recovery succeeded' appears (~4-5 min)." -ForegroundColor Yellow
    Write-Host ""

    $Plain1 | & $PythonExe @CliArgs
    exit $LASTEXITCODE
} finally {
    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($Bstr1)
    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($Bstr2)
    $Plain1 = $null
    $Plain2 = $null
}
