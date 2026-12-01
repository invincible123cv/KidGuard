<# Emergency: if the internet is gone because DNS still points at 127.0.0.1, run this as Administrator. #>
#Requires -RunAsAdministrator
Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
    Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses
    Write-Host "Reset DNS (DHCP) on $($_.Name)"
}
Clear-DnsClientCache
Write-Host "Done. If you used static DNS servers before, set them again in the adapter settings." -ForegroundColor Yellow
