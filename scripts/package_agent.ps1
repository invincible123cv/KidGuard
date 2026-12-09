<#
  Builds dist\OpenGuardKids-Agent.zip: the .exe files + install scripts + data lists, in the same layout as the repo,
  so the zip can be unpacked anywhere on the CHILD'S computer and installed with a double-click on Cai-dat.cmd
  (or  .\scripts\install_service.ps1 ...) WITHOUT the project: no Python, no pip.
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
foreach ($s in "install_service.ps1", "uninstall_service.ps1", "restore_dns.ps1", "Cai-dat.ps1") {
    $p = Join-Path $PSScriptRoot $s
    if (-not (Test-Path $p)) { throw "Missing scripts\$s" }
    Copy-Item $p "$pkg\scripts"
}
$launcher = Join-Path $PSScriptRoot "Cai-dat.cmd"
if (-not (Test-Path $launcher)) { throw "Missing scripts\Cai-dat.cmd" }
Copy-Item $launcher $pkg                      # the double-click file sits at the top of the unpacked folder
Copy-Item (Join-Path $root "data\*") "$pkg\data"
$kids = Join-Path $root "docs\PRIVACY_kids.md"
if (Test-Path $kids) { Copy-Item $kids $pkg }
$readme = @"
OpenGuard Kids - bộ cài cho máy tính của con (không cần Python)

1. Giải nén thư mục này trên MÁY TÍNH CỦA CON (chuột phải vào file zip, chọn Extract All).
2. Trên bảng điều khiển của phụ huynh, mở trang của con, bấm "Kết nối máy tính" và sao chép "mã kết nối" (bắt đầu bằng OGK1-).
   Mã chỉ dùng một lần và hết hạn sau 10 phút.
3. Trong thư mục vừa giải nén, bấm đúp vào  Cai-dat.cmd  (bấm Yes khi Windows hỏi quyền).
4. Dán mã kết nối, chọn tài khoản Windows của con (tài khoản thường, không phải admin), làm theo hướng dẫn.

Hãy nói với con về chương trình này (đọc PRIVACY_kids.md). Không cài lén. Không có chế độ ẩn.
Gỡ cài đặt: PowerShell chạy bằng quyền Administrator, gõ  .\scripts\uninstall_service.ps1

Dành cho người dùng nâng cao (một dòng lệnh thay cho bước 3 và 4), trong PowerShell Administrator tại thư mục này:
   Set-ExecutionPolicy -Scope Process Bypass -Force
   .\scripts\install_service.ps1 -ChildUser <tài khoản của con> -Server https://<máy-chủ>:8443 -Code "<mã>" -ServerPin "sha256:<pin>"
"@
[IO.File]::WriteAllText("$pkg\README-INSTALL.txt", $readme, (New-Object System.Text.UTF8Encoding $true))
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
