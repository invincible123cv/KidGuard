<#
.SYNOPSIS  Removes OpenGuard Kids and restores the original DNS settings. Run in an elevated PowerShell.
.PARAMETER PurgeData  also delete the agent's data folder (usage counters, outbox, keys).
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$PurgeData, [string]$DataDir = "$env:ProgramData\OpenGuardKids", [string]$InstallDir = "$env:ProgramFiles\OpenGuardKids", [string]$Python = "python")
$ErrorActionPreference = "Continue"
$svc = "OpenGuardKids"
$root = Split-Path -Parent $PSScriptRoot
Write-Host "==> Stopping the service (it restores the DNS settings on exit)"
if (Get-Service $svc -ErrorAction SilentlyContinue) { Stop-Service $svc -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }
Write-Host "==> Restoring DNS settings (safe even if already restored)"
$cli = Join-Path $InstallDir "openguard-agent.exe"
if (Test-Path $cli) { & $cli --data-dir $DataDir restore-dns } else { & $Python -m openguard_agent --data-dir $DataDir restore-dns }
if (-not (Get-Process -Name openguard-agent -ErrorAction SilentlyContinue)) { }
Write-Host "==> Removing the service and start-up entry"
if (Get-Service $svc -ErrorAction SilentlyContinue) { & sc.exe delete $svc | Out-Null }
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "OpenGuardKidsTray" -ErrorAction SilentlyContinue
Get-Process -Name "openguard-tray" -ErrorAction SilentlyContinue | Stop-Process -Force
if ($PurgeData) { Write-Host "==> Deleting $DataDir"; Remove-Item $DataDir -Recurse -Force -ErrorAction SilentlyContinue }
if (Test-Path $InstallDir) { Remove-Item $InstallDir -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host "OpenGuard Kids removed. Check: Get-DnsClientServerAddress   (no 127.0.0.1 should be left)" -ForegroundColor Green
