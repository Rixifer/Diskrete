<#
.SYNOPSIS
    Elevated Windows IP_UNICAST_IF live-drop harness (Probe F).
.DESCRIPTION
    Spawns windows_live_drop.exe targeting a real Windows adapter (e.g. a WireGuard/Wintun
    or secondary adapter), waits for READY, disables the adapter mid-flight while sockets
    remain open, waits 3 seconds, and re-enables it to test whether existing
    IP_UNICAST_IF-bound sockets fail closed or leak onto another interface.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\tests\windows_live_drop\run_live_drop.ps1 -AdapterName "vEthernet (WSL (Hyper-V firewall))"
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$AdapterName
)

$ErrorActionPreference = "Stop"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Error "Probe F (Disable-NetAdapter / Enable-NetAdapter) requires an elevated Administrator PowerShell."
    exit 1
}

$manifest = Join-Path $PSScriptRoot "Cargo.toml"
cargo build --manifest-path $manifest
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$exe = Join-Path $PSScriptRoot "target\debug\windows_live_drop.exe"
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $exe
$psi.Arguments = "--live-drop-adapter `"$AdapterName`""
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.UseShellExecute = $false

$proc = [System.Diagnostics.Process]::Start($psi)
while (-not $proc.StandardOutput.EndOfStream) {
    $line = $proc.StandardOutput.ReadLine()
    Write-Output $line
    if ($line -eq "READY") { break }
}

Write-Output "[Harness] Disabling adapter '$AdapterName'..."
Disable-NetAdapter -Name $AdapterName -Confirm:$false
Start-Sleep -Seconds 3
Write-Output "[Harness] Re-enabling adapter '$AdapterName'..."
Enable-NetAdapter -Name $AdapterName -Confirm:$false

$restOut = $proc.StandardOutput.ReadToEnd()
$restErr = $proc.StandardError.ReadToEnd()
$proc.WaitForExit()

if ($restOut) { Write-Output $restOut }
if ($restErr) { Write-Error $restErr }
exit $proc.ExitCode
