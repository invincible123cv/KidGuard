<#
  Cai-dat.ps1 - guided installer for the CHILD'S computer (run through Cai-dat.cmd).
  It asks only what a parent can answer: the connection code from the dashboard and which Windows account is the child's.
  Then it calls install_service.ps1 with the right parameters.  -DryRun checks everything and installs NOTHING.
#>
param(
    [switch]$DryRun,
    [string]$ConnectCode,
    [string]$ChildUser,
    [ValidateSet("C", "K")][string]$WebsiteFilter,
    [switch]$ChildInformed
)
$ErrorActionPreference = "Stop"
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

function Read-ConnectCode([string]$Text) {
    $damaged = "Mã kết nối bị hỏng. Hãy sao chép lại đầy đủ từ trang Kết nối trên bảng điều khiển."
    $Text = ($Text + "").Trim()
    if (-not $Text.StartsWith("OGK1-")) { throw "Đây không phải mã kết nối của OpenGuard. Mã kết nối bắt đầu bằng OGK1-." }
    $b64 = $Text.Substring(5).Replace("-", "+").Replace("_", "/")
    $b64 = $b64.PadRight($b64.Length + ((4 - $b64.Length % 4) % 4), "=")
    try {
        $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64))
        $d = $json | ConvertFrom-Json
    } catch { throw $damaged }
    if ($null -eq $d -or (@($d.PSObject.Properties.Name | Sort-Object) -join ",") -ne "c,p,s") { throw $damaged }
    $server = [string]$d.s; $code = ([string]$d.c).ToUpper(); $pin = ([string]$d.p).ToLower()
    if ($server -notmatch '^https://[^\s"''<>]+$') { throw "Mã kết nối không có địa chỉ máy chủ https hợp lệ." }
    if ($code -notmatch '^[A-Z0-9]{8}$' -or $pin -notmatch '^sha256:[0-9a-f]{64}$') { throw $damaged }
    [pscustomobject]@{ Server = $server.TrimEnd("/"); Code = $code; Pin = $pin }
}
# Plain lower-case text for comparing answers: accents never matter ("có" = "co", "KHÔNG" = "khong").
# The accented letters are replaced one by one (no dependence on Windows' Unicode normalisation).
function ConvertTo-PlainAnswer([string]$Text) {
    $t = ($Text + "").Trim().ToLowerInvariant()
    $t = $t -replace '[óòỏõọôốồổỗộơớờởỡợ]', 'o' -replace '[ýỳỷỹỵ]', 'y' -replace '[íìỉĩị]', 'i' -replace '[áàảãạâấầẩẫậăắằẳẵặ]', 'a'
    $t -replace '\p{Mn}', ''
}
# "co", "có", "c", "y", "yes" = yes.
function Test-Yes([string]$Text) { (ConvertTo-PlainAnswer $Text) -in @("co", "c", "y", "yes") }
# "C"/"có"/"y" -> "C", "K"/"không"/"n" -> "K", anything else -> "".
function Get-Choice([string]$Text) {
    $t = ConvertTo-PlainAnswer $Text
    if ($t -in @("c", "co", "y", "yes")) { return "C" }
    if ($t -in @("k", "khong", "n", "no")) { return "K" }
    return ""
}

function Test-Admin {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Enabled, real, NON-administrator accounts: the only ones that make sense for a child.
function Get-ChildAccounts {
    $adminGroup = (Get-LocalGroup -SID "S-1-5-32-544").Name
    $admins = @(Get-LocalGroupMember -Group $adminGroup | ForEach-Object { $_.SID.Value })
    @(Get-LocalUser | Where-Object { $_.Enabled -and ($admins -notcontains $_.SID.Value) -and ($_.SID.Value -notmatch '-50[0-3]$') -and ($_.Name -ne "WDAGUtilityAccount") })
}

function Main {
    Write-Host ""
    Write-Host "OpenGuard Kids - cài đặt trên máy tính của con" -ForegroundColor Cyan
    Write-Host "Chương trình giúp con dùng máy an toàn. Con sẽ thấy biểu tượng cái khiên và biết mọi điều nó ghi lại. Không có chế độ ẩn."
    Write-Host ""
    if ($DryRun) { Write-Host "[CHẠY THỬ] Chỉ kiểm tra, chưa cài gì." -ForegroundColor Yellow }
    elseif (-not (Test-Admin)) { throw "Cần quyền quản trị. Hãy đóng cửa sổ này rồi bấm đúp vào Cai-dat.cmd." }

    # 1. connection code
    $info = $null
    for ($i = 1; $i -le 3 -and -not $info; $i++) {
        $text = $ConnectCode
        if (-not $text) { $text = Read-Host "Bước 1/3. Dán mã kết nối (bắt đầu bằng OGK1-) rồi nhấn Enter" }
        try { $info = Read-ConnectCode $text }
        catch { Write-Host $_.Exception.Message -ForegroundColor Red; if ($ConnectCode) { break } }
    }
    if (-not $info) { throw "Không đọc được mã kết nối. Hãy quay lại bảng điều khiển, tạo mã mới và thử lại." }

    # 2. the child's Windows account
    $accounts = @(Get-ChildAccounts)
    if ($accounts.Count -eq 0) {
        throw "Máy này chưa có tài khoản Windows thường (không phải admin) cho con. Hãy tạo ở Settings > Accounts > Other users, rồi chạy lại."
    }
    $user = $null
    if ($ChildUser) {
        if ($accounts.Name -notcontains $ChildUser) { throw "'$ChildUser' không phải tài khoản thường đang bật của máy này." }
        $user = $ChildUser
    } else {
        Write-Host ""
        Write-Host "Bước 2/3. Chọn tài khoản Windows của con:"
        for ($n = 0; $n -lt $accounts.Count; $n++) { Write-Host ("  {0}. {1}" -f ($n + 1), $accounts[$n].Name) }
        $pick = 0
        if (-not [int]::TryParse((Read-Host "Nhập số"), [ref]$pick) -or $pick -lt 1 -or $pick -gt $accounts.Count) { throw "Lựa chọn không hợp lệ." }
        $user = $accounts[$pick - 1].Name
    }

    # 3. consent + website filtering
    if (-not $ChildInformed) {
        Write-Host ""
            $yes = Read-Host "Bước 3/3. Bạn đã nói với con về chương trình này chưa? Gõ CO (hoặc Y) rồi nhấn Enter để tiếp tục; gõ KHONG để dừng"
            if (-not (Test-Yes $yes)) { throw "Đã dừng vì bạn chưa xác nhận. Hãy nói chuyện với con trước, rồi chạy lại." }
    }
    $filter = $WebsiteFilter
    if (-not $filter) {
        $filter = Get-Choice (Read-Host "Bật chặn website trên máy này? Gõ C (có) hoặc K (không). Chọn K nếu đây là máy bạn đang dùng để thử")
        if (-not $filter) { throw "Lựa chọn không hợp lệ. Hãy gõ C (có) hoặc K (không)." }
    }

    $params = @{ ChildUser = $user; Server = $info.Server; Code = $info.Code; ServerPin = $info.Pin }
    if ($filter -eq "K") { $params.NoDns = $true }
    if ($DryRun) {
        Write-Host ""
        Write-Host ("Máy chủ : {0}" -f $info.Server)
        Write-Host ("Tài khoản của con : {0}" -f $user)
        Write-Host ("Chặn website : {0}" -f $(if ($filter -eq "C") { "có" } else { "không" }))
        Write-Host ("Mã ghép đôi : {0}******" -f $info.Code.Substring(0, 2))
        Write-Host "[CHẠY THỬ] Mọi thứ hợp lệ. Chưa cài gì." -ForegroundColor Green
        return
    }
    & (Join-Path $PSScriptRoot "install_service.ps1") @params
    Write-Host ""
    Write-Host "Đã cài xong." -ForegroundColor Green
    Write-Host "Lần đăng nhập tới của $user, con sẽ thấy thông báo và cửa sổ OpenGuard Kids. Máy sẽ hiện trên bảng điều khiển sau khoảng một phút."
}

if ($MyInvocation.InvocationName -ne ".") {
    try { Main } catch {
        Write-Host ""
        Write-Host ("Lỗi: " + $_.Exception.Message) -ForegroundColor Red
        Write-Host "Chưa có gì bị hỏng. Nếu mã kết nối đã dùng hoặc hết hạn, hãy tạo mã mới trên bảng điều khiển."
        exit 1
    }
}
