<#
.SYNOPSIS  Prepares a TEST VM: creates a STANDARD child user and checks the basics. Never use on someone else's PC.
.EXAMPLE   .\scripts\setup_test_vm.ps1 -ChildUser kid1
#>
#Requires -RunAsAdministrator
param([string]$ChildUser = "kid1")
$pw = Read-Host "Password for the new standard user '$ChildUser'" -AsSecureString
if (-not (Get-LocalUser -Name $ChildUser -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name $ChildUser -Password $pw -FullName "Test child" -PasswordNeverExpires | Out-Null
    Add-LocalGroupMember -Group "Users" -Member $ChildUser
    Write-Host "Created standard user $ChildUser"
}
Remove-LocalGroupMember -Group "Administrators" -Member $ChildUser -ErrorAction SilentlyContinue
Write-Host "Administrators: " ((Get-LocalGroupMember -Group Administrators).Name -join ", ")
Write-Host "Port 53 in use by: " -NoNewline
$p = Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue
if ($p) { ($p | ForEach-Object { (Get-Process -Id $_.OwningProcess).ProcessName } | Sort-Object -Unique) -join ", " } else { "nobody (good)" }
Write-Host "TAKE A VM SNAPSHOT NOW (before the first DNS/service experiment)." -ForegroundColor Yellow
