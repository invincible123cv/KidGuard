<#
.SYNOPSIS
  Installs OpenGuard Kids on THIS computer (run in an elevated PowerShell).

.DESCRIPTION
  * refuses to install if the child account is an administrator (an admin child could simply remove it)
  * copies the program (PyInstaller exes from .\dist, or runs from Python with -ScriptMode)
  * pairs with the parent's server using the 8-character code (this is the recorded parental consent)
  * locks the data folder to SYSTEM + Administrators, registers the Windows service with restart-on-failure,
    adds the visible tray program to every user's start-up, and starts everything
  * there is NO hidden mode: the tray window is always visible and the child gets a start-up notification.

  ONLY INSTALL ON A COMPUTER YOU OWN OR ADMINISTER, FOR A CHILD YOU ARE RESPONSIBLE FOR, WITH THE CHILD KNOWING (see README, "Lawful use").

.EXAMPLE
  .\scripts\install_service.ps1 -ChildUser minh -Server https://192.168.56.1:8443 -Code ABCD2345 -ServerPin sha256:3f9a...
.EXAMPLE
  .\scripts\install_service.ps1 -ChildUser minh -LocalOnly      # no server: uses data\policy.json
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$ChildUser,
    [string]$Server = "",
    [string]$Code = "",
    [string]$ServerPin = "",
    [switch]$TrustOnFirstUse,
    [switch]$LocalOnly,
    [switch]$ScriptMode,
    [string]$Python = "python",
    [string]$InstallDir = "$env:ProgramFiles\OpenGuardKids",
    [string]$DataDir = "$env:ProgramData\OpenGuardKids",
    [switch]$NoDns
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$svc = "OpenGuardKids"

function Step($m) { Write-Host "==> $m" -ForegroundColor Cyan }

# ---- 0. sanity ---------------------------------------------------------------------------------------------
Step "Checking the child account '$ChildUser'"
$u = Get-LocalUser -Name $ChildUser -ErrorAction SilentlyContinue
if (-not $u) { throw "There is no local user '$ChildUser'. Create a STANDARD (non-admin) account for the child first (scripts\setup_test_vm.ps1 can do it)." }
$admins = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue | ForEach-Object { $_.Name.Split('\')[-1].ToLower() }
if ($admins -contains $ChildUser.ToLower()) { throw "'$ChildUser' is an administrator. A child with admin rights can remove any control. Make the account a standard user first." }
if (-not $LocalOnly -and (-not $Server -or -not $Code)) { throw "Give -Server and -Code (from the dashboard pairing page), or use -LocalOnly." }
if (-not $LocalOnly -and -not $ServerPin -and -not $TrustOnFirstUse) { throw "Give -ServerPin sha256:<hex> (shown on the pairing page) or, in the lab only, -TrustOnFirstUse." }

# ---- 1. program files ------------------------------------------------------------------------------------------
$dist = Join-Path $root "dist"
if (-not $ScriptMode -and (Test-Path (Join-Path $dist "openguard-service.exe"))) {
    Step "Copying executables to $InstallDir"
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item (Join-Path $dist "openguard-*.exe") $InstallDir -Force
    $cli     = Join-Path $InstallDir "openguard-agent.exe"
    $svcExe  = Join-Path $InstallDir "openguard-service.exe"
    $trayCmd = "`"$(Join-Path $InstallDir 'openguard-tray.exe')`""
    $runCli  = { param($a) & $cli @a }
    $installSvc = { & $svcExe --startup auto install }
} else {
    Step "Script mode: running from Python ($Python)"
    $agentDir = Join-Path $root "agent"
    # Always (re)install the agent from THIS folder so the installed copy always matches the bundle being run
    # (a stale or damaged copy in site-packages would otherwise be silently reused).
    $prevEap = $ErrorActionPreference; $ErrorActionPreference = "Continue"   # PS 5.1 turns native stderr into a terminating error under "Stop"
    & $Python -m pip install --quiet --force-reinstall --no-deps "$agentDir" *> $null
    $pipRc = $LASTEXITCODE
    if ($pipRc -eq 0) { & $Python -m pip install --quiet "$agentDir" *> $null; $pipRc = $LASTEXITCODE }   # pulls dependencies
    & $Python -c "import openguard_agent.store.acl, openguard_agent.cli" *> $null
    $importRc = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($pipRc -ne 0) { throw "pip install of the agent failed (is there internet access? run: $Python -m pip install `"$agentDir`")" }
    if ($importRc -ne 0) { throw "The agent was installed but does not import - run: $Python -c `"import openguard_agent.cli`" to see why" }
    $pyw = (& $Python -c "import sys,os;print(os.path.join(os.path.dirname(sys.executable),'pythonw.exe'))").Trim()
    $trayCmd = "`"$pyw`" -m openguard_agent tray"
    $runCli  = { param($a) & $Python -m openguard_agent @a }
    $installSvc = { & $Python -m openguard_agent.service --startup auto install }
}

# ---- 2. data folder + block lists ------------------------------------------------------------------------------
Step "Preparing $DataDir"
New-Item -ItemType Directory -Force -Path "$DataDir\lists", "$DataDir\public" | Out-Null
Copy-Item (Join-Path $root "data\*") "$DataDir\lists" -Force
if ($LocalOnly -and -not (Test-Path "$DataDir\policy.json")) {
    $src = Join-Path $root "data\sample_policy.json"
    if (Test-Path $src) { Copy-Item $src "$DataDir\policy.json" }
}

# ---- 3. configure + enroll -----------------------------------------------------------------------------------------

Step "Writing configuration"
$trayArg = if ($trayCmd -match '^"([^"]+)"$') { $Matches[1] } else { $trayCmd }
$cfgArgs = @("--data-dir", $DataDir, "configure", "--managed-user", $ChildUser, "--tray-command", $trayArg)
if ($NoDns) { $cfgArgs += "--no-manage-dns" }
& $runCli $cfgArgs | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Writing the configuration failed (see the message above). Nothing was started." }

if (-not $LocalOnly) {
    Step "Pairing with $Server (this is the parent's recorded consent)"
    $enroll = @("--data-dir", $DataDir, "enroll", "--server", $Server, "--code", $Code)
    if ($ServerPin) { $enroll += @("--pin", $ServerPin) } else { $enroll += "--tofu" }
    & $runCli $enroll
    if ($LASTEXITCODE -ne 0) { throw "Enrollment failed (see the message above)." }
} else {
    & $runCli @("--data-dir", $DataDir, "configure") | Out-Null
}
& $runCli @("--data-dir", $DataDir, "lockdown") | Out-Null

# ---- 4. service + recovery options --------------------------------------------------------------------------------------
Step "Registering the Windows service"
if (Get-Service $svc -ErrorAction SilentlyContinue) { Stop-Service $svc -Force -ErrorAction SilentlyContinue; & sc.exe delete $svc | Out-Null; Start-Sleep 2 }
& $installSvc
& sc.exe description $svc "Parental screen-time control, visible to the child. Not hidden." | Out-Null
& sc.exe config $svc start= auto | Out-Null
& sc.exe failure $svc reset= 86400 actions= restart/5000/restart/5000/restart/60000 | Out-Null
& sc.exe failureflag $svc 1 | Out-Null

# ---- 5. visible tray for every user ---------------------------------------------------------------------------------------
Step "Adding the tray program to start-up (all users) - the child always sees it"
New-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "OpenGuardKidsTray" -Value $trayCmd -PropertyType String -Force | Out-Null

# ---- 6. start ---------------------------------------------------------------------------------------------------------------
Step "Starting the service"
Start-Service $svc
$ok = $false
foreach ($i in 1..20) { if (Test-Path "$DataDir\public\ipc.json") { $ok = $true; break }; Start-Sleep 1 }
if (-not $ok) { Write-Warning "The service did not report ready. Check $DataDir\agent.log and the Application event log." }

Write-Host ""
Write-Host "OpenGuard Kids is installed." -ForegroundColor Green
Write-Host "  * The child sees a start-up notification and the OpenGuard window after the next sign-in."
Write-Host "  * Tell the child what it does (docs\PRIVACY_kids.md). Do not install it secretly."
Write-Host "  * Uninstall: .\scripts\uninstall_service.ps1   (or the parent button in the tray window)"
