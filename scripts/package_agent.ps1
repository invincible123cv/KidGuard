<#
  Builds dist\OpenGuardKids-Agent.zip: the .exe files + install scripts + data lists, in the same layout as the repo,
  so the zip can be unpacked anywhere and  .\scripts\install_service.ps1  works WITHOUT the project (no Python, no pip).
  Run  .\scripts\build_agent.ps1  first.
#>
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root "dist"
$exes = "openguard-agent.exe", "openguard-service.exe", "openguard-tray.exe"
foreach ($f in $exes) {
    if (-not (Test-Path (Join-Path $dist $f))) { throw "Missing dist\$f - run .\scripts\build_agent.ps1 first" }
}
$stage = Join-Path ([IO.Path]::GetTempPath()) ("ogk-pack-" + [guid]::NewGuid().ToString("N"))
$pkg = Join-Path $stage "OpenGuardKids-Agent"
New-Item -ItemType Directory -Path "$pkg\scripts", "$pkg\dist", "$pkg\data" | Out-Null
foreach ($f in $exes) { Copy-Item (Join-Path $dist $f) "$pkg\dist" }
foreach ($s in "install_service.ps1", "uninstall_service.ps1", "restore_dns.ps1") {
    $p = Join-Path $PSScriptRoot $s
    if (-not (Test-Path $p)) { throw "Missing scripts\$s" }
    Copy-Item $p "$pkg\scripts"
}
Copy-Item (Join-Path $root "data\*") "$pkg\data"
$kids = Join-Path $root "docs\PRIVACY_kids.md"
if (Test-Path $kids) { Copy-Item $kids $pkg }
@"
OpenGuard Kids - agent installer (no Python needed)

1. Unpack this folder anywhere on the CHILD'S computer.
2. In the parent's dashboard open the child's page and click "Create pairing code" (the code lives 10 minutes).
3. Open PowerShell AS ADMINISTRATOR in this folder and run (put in your own values):

   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\scripts\install_service.ps1 -ChildUser <standard Windows account of the child> -Server https://<server>:8443 -Code "<CODE>" -ServerPin "sha256:<PIN>"

The child must use a STANDARD Windows account (not an administrator).
Tell the child what the program does (PRIVACY_kids.md). Do not install it secretly.
Remove it:  .\scripts\uninstall_service.ps1
"@ | Set-Content -Path "$pkg\README-INSTALL.txt" -Encoding ascii
$zip = Join-Path $dist "OpenGuardKids-Agent.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path $pkg -DestinationPath $zip
Remove-Item $stage -Recurse -Force
Write-Host "Built: $zip" -ForegroundColor Green
Add-Type -AssemblyName System.IO.Compression.FileSystem
$z = [IO.Compression.ZipFile]::OpenRead($zip)
$z.Entries | ForEach-Object { "{0,12}  {1}" -f $_.Length, $_.FullName }
$z.Dispose()
(Get-FileHash $zip -Algorithm SHA256).Hash
