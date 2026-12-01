<#
.SYNOPSIS  One-command install on a TEST VM: creates the standard child user if missing, then installs and pairs the agent.
.EXAMPLE   .\scripts\install_vm.ps1 -Server https://192.168.154.1:8443 -Code ABCD2345 -ServerPin sha256:<hex>
.NOTES     Run in an elevated PowerShell from the unzipped folder. Uses dist\*.exe if present (no Python needed), else
           falls back to -ScriptMode (needs Python). Test VMs only.
#>
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)] [string]$Server,
    [Parameter(Mandatory)] [string]$Code,
    [Parameter(Mandatory)] [string]$ServerPin,
    [string]$ChildUser = "kid1"
)
$ErrorActionPreference = "Stop"
Set-ExecutionPolicy -Scope Process Bypass -Force
$root = Split-Path -Parent $PSScriptRoot

if (-not (Get-LocalUser -Name $ChildUser -ErrorAction SilentlyContinue)) {
    $pw = Read-Host "Choose a password for the new standard test user '$ChildUser'" -AsSecureString
    New-LocalUser -Name $ChildUser -Password $pw -FullName "Test child" -PasswordNeverExpires | Out-Null
    Add-LocalGroupMember -Group "Users" -Member $ChildUser
}
Remove-LocalGroupMember -Group "Administrators" -Member $ChildUser -ErrorAction SilentlyContinue

$args2 = @{ ChildUser = $ChildUser; Server = $Server; Code = $Code; ServerPin = $ServerPin }
if (-not (Test-Path (Join-Path $root "dist\openguard-service.exe"))) {
    Write-Host "No dist\ executables found - using script mode (needs Python)." -ForegroundColor Yellow
    $args2.ScriptMode = $true
}
& (Join-Path $PSScriptRoot "install_service.ps1") @args2
