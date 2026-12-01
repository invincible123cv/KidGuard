<#
 Builds the three agent executables with PyInstaller into .\dist :
   openguard-service.exe   (Windows service, LocalSystem)
   openguard-tray.exe      (child-facing window, no console)
   openguard-agent.exe     (command line: enroll / configure / restore-dns ...)
 Run from the repository root in a venv that has:  pip install -r agent\requirements-build.txt
 If PyInstaller + pywin32 give you trouble, use the documented script-based install instead (README, "Script install").
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Push-Location (Join-Path $root "agent")
try {
    $data = Join-Path $root "data"
    $common = @("--noconfirm", "--clean", "--paths", ".", "--add-data", "$data;data", "--distpath", (Join-Path $root "dist"), "--workpath", (Join-Path $root "build"), "--specpath", (Join-Path $root "build"))
    pyinstaller @common --onefile --name openguard-service --hidden-import win32timezone --hidden-import servicemanager --hidden-import win32serviceutil --hidden-import win32service --hidden-import win32event entry_service.py
    pyinstaller @common --onefile --windowed --name openguard-tray entry_tray.py
    pyinstaller @common --onefile --name openguard-agent entry_cli.py
} finally { Pop-Location }
Write-Host "Built:" -ForegroundColor Green
Get-ChildItem (Join-Path $root "dist") -Filter "openguard-*.exe" | ForEach-Object { "  {0}  ({1:N1} MB)" -f $_.Name, ($_.Length / 1MB) }
