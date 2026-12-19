# OpenGuard Kids

A **transparent** parental screen-time control system for Windows, built for the *Computer Networks* course
(team of 2, 6 weeks). A parent sets rules on a web dashboard; a small agent on the child's PC enforces them
(daily time quota, weekly schedule, blocked apps, DNS-level website filtering) and **tells the child about every
rule and every block**. Nothing is hidden, nothing is secretly recorded.

| Part | What it is | Where |
|---|---|---|
| **Agent** | Windows service + visible tray window. Counts real usage, locks the session, runs a local DNS proxy, controls apps, syncs with the server | `agent/` |
| **Server** | FastAPI + SQLite (SQLAlchemy). Parent/child accounts, versioned signed policies, commands, events, reports, audit log | `server/` |
| **Dashboard** | Server-rendered Jinja2 + HTMX pages for the parent (and a read-only child view). **The pages are in Vietnamese**; this README gives the Vietnamese label next to the English meaning | `dashboard/` |
| **Contract** | The binding wire protocol both sides implement and test against | `docs/protocol.md` |

The tray window the child sees is in English; the guided installer (`Cai-dat`) is in Vietnamese.

---

## 1. Lawful and ethical use (read this first)

OpenGuard Kids is meant for **a parent or legal guardian supervising their own minor child, with the child told that it is
installed.** It is deliberately **not** a surveillance tool:

* **No hidden mode.** The tray window and a start-up notification are always shown. If the tray cannot be displayed the
  agent stops enforcing itself (the "self-stop rule") instead of running invisibly. There is no switch to hide it.
* **No keystrokes, no screenshots, no full URLs, no page content, no webcam or microphone.** Only the seven event fields in
  `docs/protocol.md` §2 (timestamp, ids, event type, one short subject such as an app name or a bare domain, duration, policy id).
* **No third-party sharing.** Data goes only to the parent's own server. No analytics, no cloud service, no ads.
* **The child can see everything the parent can see** about their own use, and a log of every rule change.
* **Do not install it on an adult's computer or on anyone's device without their knowledge.** Monitoring another adult without
  consent may be a crime (stalking / unlawful interception) in your country. The threat model
  (`docs/THREATMODEL.md`, "misuse as stalkerware") explains what the design does to make that hard and what it cannot prevent.
* Test bypass techniques only on **your own** computer or VM.
* The shipped block lists contain no adult-content domains; none of the test data does either. If you import a real list
  (`tools/import_blocklist.py`) keep it out of your repository and your test sets.

---

## 2. What has actually been tested (honest status)

The code was written and checked in a Linux sandbox (Python 3.12) **without Windows**. Status of each area:

| Area | Status |
|---|---|
| Agent logic (time engine, trusted clock, schedule, DNS codec/proxy/blocklist, app-rule matching, store/outbox, sync client against a protocol-faithful fake TLS server with pinning, IPC, tray view-model) | **Tested** - 135 tests pass (`agent/tests`) |
| Server: signing, crypto, security helpers, schemas, policy logic, connect code, template rendering, **and the HTTP API** (FastAPI, SQLAlchemy, Alembic migration parity) | **Tested** - 134 tests pass (`server/tests`) |
| Contract cross-check (everything the real agent emits is validated by the real server schemas; server-signed policies and commands are verified by the agent) **and 10 end-to-end tests** (real agent code against the real server over HTTP) | **Tested** - 20 tests pass (`tests/integration`) |
| Server start-up as described in section 4.1 (`gen_certs.py` -> `initdb` -> `seed` -> `print-pin` -> `run`, parent login, "Create pairing code" page, connect-code contents) | **Run once** on Linux over HTTPS with the self-signed certificate |
| Windows-only code: WTS session APIs, locking, `CreateProcessAsUser` tray launch, DPAPI, `icacls` ACLs, DNS change via PowerShell, the Windows service wrapper, the tkinter tray window | **Written, compile-checked only.** Needs your Windows VM |
| PowerShell scripts (`Cai-dat`, `install_service`, `install_vm`, `setup_test_vm`, `build_agent`, `package_agent`, `uninstall_service`, `restore_dns`), PyInstaller build | **Not run** (read and cross-checked against the code only) |
| Dashboard JavaScript/HTMX behaviour in a real browser | **Not run** |
| All network measurements (M3-M5 results), Wireshark captures, test-run screenshots, demo video | **Not produced** - templates, tools and `TO BE FILLED` markers are provided; you run them on your VM |

Expect a few small fixes when the untested parts first meet a real Windows machine. The most valuable first hour is: install
the server, run the tests (section 5), then install the agent on a VM.

---

## 3. Prerequisites

* **Windows 10/11** for the agent (a VM is recommended: VirtualBox/Hyper-V/VMware). **No Python is needed on the child's PC** if you use the
  compact bundle (section 4.3.2, Option A). Python **3.11+ (64-bit)** with `pip` is needed on the machine that builds the bundle, on the
  server, and on the VM only for script mode (Option B).
* The **server** runs anywhere with Python 3.11+ (Windows, Linux, macOS) - on the same VM for a quick demo, or on the host
  PC (then use a host-only/bridged network and give the VM the host's IP).
* An **administrator** PowerShell on the VM for installing the service.
* A **standard (non-admin) Windows account** for the child (`kid1` in this README). **It must already exist when you install**:
  the guided installer and `install_service.ps1` only *use* an existing account. Only the repository scripts `install_vm.ps1` and
  `setup_test_vm.ps1` can create it (section 4.3.2). The installer refuses an administrator child account because an admin child can remove any control.
* Optional: Wireshark (report M1), `pystray` + `Pillow` (`agent\requirements-optional.txt`) for a notification-area icon (the window works without them).

Port notes: the agent's DNS proxy needs **UDP/TCP 53** on 127.0.0.1 (the installer sets the child's adapters to use it).
Nothing else may be using port 53 (Windows "Internet Connection Sharing" and some VPN/Docker tools do).
`scripts\setup_test_vm.ps1` prints who is using it.

---

## 4. Install in about 15 minutes

All commands are PowerShell, run from the repository root (the folder containing this README) unless stated otherwise;
the agent bundle in 4.3 is run from inside its own unzipped folder. In PowerShell an environment variable is set with
`$env:NAME = "value"` (not `set NAME=value`, which is cmd syntax). **New to this? Read 4.3.0 first** (which computer and which account does what).

### 4.1 Server (parent's computer, or the same VM)

```powershell
cd server
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt            # add -r requirements-dev.txt to run the tests
cd ..
python tools\gen_certs.py --host 192.168.56.1   # lab certificate -> certs\server.crt/.key, prints the PIN (sha256:...)
cd server
python -m openguard_server.manage initdb
python -m openguard_server.manage seed     # prints the DEMO LOGINS once - see section 4.2
python -m openguard_server.manage run --host 0.0.0.0 --port 8443
```

* `gen_certs.py`: `--host` can be repeated and adds the address (IP or name) that the VM will use to reach the server; localhost,
  127.0.0.1 and the computer name are always included. It refuses to overwrite an existing certificate unless you add `--force` - and
  a **new certificate means a new pin**, so agents paired earlier stop trusting the server. `.\tools\gen_certs.ps1 -ExtraHost <ip>` is a wrapper for the same script.
* `manage run`: the default `--host` is `127.0.0.1` (this computer only); use `--host 0.0.0.0` so the VM can connect. The port
  defaults to **8443** when `certs\server.crt` and `certs\server.key` exist (HTTPS), otherwise 8000 (plain HTTP, see below).
* Other `manage` commands: `print-pin` (shows the pin again at any time), `migrate` (Alembic upgrade to head), `purge [--days N]`
  (delete data older than the retention period), `create-admin <email>` (an administrator account that only sees totals, never any family's data).
* The server generates its own secret keys on first start in `server\.secrets\` (git-ignored, permissions 0600). In production set
  `OPENGUARD_MASTER_KEY`, `OPENGUARD_TOKEN_KEY` and `OPENGUARD_PEPPER` (base64, 32 bytes each, e.g.
  `python -c "import base64,os;print(base64.b64encode(os.urandom(32)).decode())"` once per key). Other settings: `OPENGUARD_DB_URL`,
  `OPENGUARD_DATA_DIR` (default `server\data`), `OPENGUARD_ALLOW_REGISTRATION` (default on), `OPENGUARD_RETENTION_DAYS` (default 90).
* If the VM must reach the server, allow it through the host firewall (administrator PowerShell on the host):
  `New-NetFirewallRule -DisplayName "OpenGuard server" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow`

**Open the dashboard at the address the child's PC will use**, for example `https://192.168.56.1:8443/` (not `localhost`) - the pairing
code in 4.3.1 copies the address from your browser's address bar. The browser warns about the self-signed lab certificate; accept it for
the dashboard only. If server and child's PC are the same machine, `https://localhost:8443/` is fine.

*Plain HTTP for dashboard development only:* delete `certs\` and run `$env:OPENGUARD_DEV_INSECURE_COOKIES = "1"` before `manage run`.
Without a certificate the **pairing page cannot create a connect code** and agents cannot be paired (they require HTTPS with a pinned certificate).

### 4.2 Demo logins

No password is stored in the repository. `manage seed` creates the demo accounts and **prints the generated passwords once**:

```
Parent : demo.parent@example.com  /  <printed once>
Child  : demokid                  /  <printed once>   (read-only view)
```

To choose your own, set the variables before running `seed` (passwords must be at least 10 characters and not equal to the login):

```powershell
$env:OPENGUARD_DEMO_PASSWORD = "your-parent-password"
$env:OPENGUARD_DEMO_CHILD_PASSWORD = "your-child-view-password"
```

If the demo data already exists, `seed` does nothing and prints nothing. You can also just use **Tạo tài khoản phụ huynh** ("Create parent account")
on the login page to create a parent account. After too many wrong passwords an account is locked for 15 minutes.

**Forgot the parent password?** There is no "forgot password" button and no reset script. Choices:

* Create a new parent account on the login page - but children, paired computers and policies belong to the old account and are not moved.
* **Start completely over** (this erases accounts, children and pairings): stop the server, delete `server\data\openguard.db*`, run
  `initdb` and `seed` again (new demo passwords are printed once) and re-pair the VM (last item of 4.6). Keep `certs\` so the pin stays the same.

The same applies if you lose the two-step (authenticator) code.

### 4.3 Install the agent on the child's computer

#### 4.3.0 Read this first - two computers, two kinds of accounts

Most confusion comes from mixing these up. In the usual test setup there are **two machines**, and each has its own accounts:

| Where | What you use there | Account |
|---|---|---|
| **Your own computer (the host)** - runs the server | A browser at `https://<server-ip>:8443` | The **parent login** of the dashboard (e.g. `demo.parent@example.com`) |
| **The Windows VM (the "child's PC")** - runs the agent | The Windows desktop, inside the VM window | **An administrator account** (e.g. `Tabi`): used only to install, repair and uninstall |
| | | **A standard (non-admin) child account** (e.g. `kid1`): the account the agent limits and reports on |

Three rules that follow from this:

1. The agent is installed **on the whole VM** (as a Windows service), but it only enforces rules on the **one account you name** (the
   child account you pick in the installer, or `-ChildUser`). Every other account - including the administrator you installed from - is left alone, and the dashboard shows
   the computer as **"Chưa được quản lý"** (unmanaged). That is normal, not an error.
2. The child account **must not be an administrator**: an admin child could simply stop or remove the agent. You cannot "install it on your own
   admin account and be monitored" - use a separate standard account.
3. "Signing in" to the child means signing in to **Windows inside the VM** as the child account (section 4.4) - not to the dashboard.
   (The dashboard also has a read-only child login, `demokid`; that is a different thing and is not used to sign in to Windows.)

#### 4.3.1 Create a connect code (on your computer, in the dashboard)

Open the dashboard **at the server address the VM can reach** (section 4.1), open the child ("Demo Kid"), choose **Điều khiển từ xa**
("Remote control") in the side menu, and under **Máy tính** ("Computers") click **Tạo mã ghép nối** ("Create pairing code").
The page **Kết nối máy tính của Bé ...** ("Connect the child's computer") shows:

* the **connect code** (starts with `OGK1-`): one string that packs the server address, the 8-character pairing code and the
  certificate pin. The guided installer takes this string. Copy it completely (click the box, `Ctrl+A`, `Ctrl+C`);
* the 8-character **pairing code** (also inside the connect code);
* a red warning **if you opened the dashboard through `localhost` / `127.0.0.1`**: the address inside the code is then
  `https://localhost:8443`, which only works on the server's own computer. Reopen the dashboard by the server's IP address and create the code again;
* under "Dành cho người dùng nâng cao" ("For advanced users"): a ready-made `install_service.ps1` command with server, code and pin filled in (replace `kid1`).

The code is **single-use and expires in 10 minutes**, so create it just before installing. Entering it on the child's PC is the parent's
**recorded consent** (it appears in the audit log, "Nhật ký thay đổi").

#### 4.3.2 Install (on the VM, as administrator)

Both options need the **server address as the VM sees it** (never `localhost`, see "Test VM networking" below) and a connect code from 4.3.1.

**Option A - compact bundle, no Python and no project folder on the VM (recommended).**

On a Windows machine that has the repository and Python 3.11+ (once, or whenever the agent code changes):

```powershell
cd agent
py -3.11 -m venv ..\.venv-build ; ..\.venv-build\Scripts\Activate.ps1
pip install -r requirements-build.txt
cd ..
.\scripts\build_agent.ps1        # PyInstaller -> dist\openguard-service.exe, openguard-tray.exe, openguard-agent.exe
.\scripts\package_agent.ps1      # -> dist\OpenGuardKids-Agent.zip
```

`OpenGuardKids-Agent.zip` unpacks to a folder `OpenGuardKids-Agent` containing:

```
Cai-dat.cmd            double-click launcher for the guided installer
README-INSTALL.txt     short install guide (in Vietnamese)
PRIVACY_kids.md        what to tell the child
dist\                  the 3 exe files
scripts\               Cai-dat.ps1, install_service.ps1, uninstall_service.ps1, restore_dns.ps1
data\                  block lists and sample policy
```

`install_vm.ps1` and `setup_test_vm.ps1` are **not** in the bundle (they exist only in the repository).

Copy **only** `dist\OpenGuardKids-Agent.zip` to the VM and unzip it anywhere (right-click -> Extract All). Then make sure the child's
**standard account exists**. In an administrator PowerShell on the VM (or Settings -> Accounts -> Other users):

```powershell
net user kid1 * /add          # asks for a password; nothing is shown while you type. Write the password down - you need it in 4.4
```

*Option A1 - guided installer (double-click).* In the unzipped folder double-click **`Cai-dat.cmd`** and click **Yes** when Windows asks for
permission (it re-launches itself as administrator). It asks, in Vietnamese:

1. **Bước 1/3** - paste the connect code (`OGK1-...`). You get 3 tries; a damaged or wrong code is explained in red.
2. **Bước 2/3** - pick the child's Windows account from a numbered list. Only **enabled, non-administrator** accounts are listed; if there are none it
   stops and tells you to create one.
3. **Bước 3/3** - confirm that you have told your child (type `CO` or `Y`, then Enter; anything else cancels), then choose website
   filtering: **C** (yes) changes the computer's DNS to the agent's filter; **K** (no) installs without touching DNS (the same as `-NoDns`).
   Choose K if this is the computer you are using yourself to try the program.

It then runs `install_service.ps1` with the server, code and pin from the connect code and ends with **"Đã cài xong."** ("Installed.") plus the
green line "OpenGuard Kids is installed." from the installer. Notes:

* `Cai-dat.cmd` must stay at the top of the unzipped folder, next to `scripts\`. It does not work from the repository's `scripts\` folder.
* No prompts / dry run (from an elevated PowerShell in the unzipped folder; `-DryRun` installs nothing and needs no administrator rights):

  ```powershell
  Set-ExecutionPolicy -Scope Process Bypass -Force
  .\scripts\Cai-dat.ps1 -DryRun                                   # asks the questions, checks the answers, installs nothing
  .\scripts\Cai-dat.ps1 -ConnectCode "OGK1-..." -ChildUser kid1 -WebsiteFilter C -ChildInformed
  ```

*Option A2 - one command, no wizard.* In an **administrator** PowerShell inside the unzipped `OpenGuardKids-Agent` folder (take the values from the "advanced"
box on the pairing page):

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\scripts\install_service.ps1 -ChildUser kid1 -Server https://<server-ip>:8443 -Code ABCD2345 -ServerPin "sha256:<pin>"
```

**Option B - from the full repository (script mode, needs Python 3.11+ on the VM).**

Copy the whole repository to the VM. In an **administrator** PowerShell from the repository root, either let a wrapper create the child account too:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\scripts\install_vm.ps1 -Server https://<server-ip>:8443 -Code ABCD2345 -ServerPin "sha256:<pin>"      # -ChildUser kid1 is the default
```

or create the account yourself and call the installer directly (`setup_test_vm.ps1` only prepares the account and the checks, it does not install):

```powershell
.\scripts\setup_test_vm.ps1 -ChildUser kid1
.\scripts\install_service.ps1 -ChildUser kid1 -Server https://<server-ip>:8443 -Code ABCD2345 -ServerPin "sha256:<pin>" -ScriptMode
```

(`.\scripts\Cai-dat.ps1` works from the repository too, in an elevated PowerShell, with the same wizard as A1.)

* `-ScriptMode` runs the agent from Python (it `pip install`s `agent\` and needs internet) - the fallback when PyInstaller and pywin32 do not
  cooperate. Without `-ScriptMode` the installer uses `dist\*.exe` if they exist (after `build_agent.ps1`) and otherwise falls back to script mode on its own.
* `install_vm.ps1` uses `dist\*.exe` when present, otherwise script mode. It asks **"Choose a password for the new standard test user 'kid1'"** only when `kid1` does not exist yet.
  `setup_test_vm.ps1` asks **"Password for the new standard user 'kid1'"** **every time**, but uses the password only if it has to create the account.
  Both scripts also **remove the account from the Administrators group** (even if it already existed) and are for **test VMs only**.

> **The password prompt.** **Nothing is shown while you type** (no dots, no stars) - that is normal. **Write the password down: you need it to sign in as the child (4.4).**
> It is not stored anywhere you can look it up. If you forgot it, sign in as the administrator and run
> `net user kid1 NewPassword123!` in an administrator PowerShell (replace `kid1` if you used another name).

**Installer options** (`install_service.ps1`). The pairing code may be typed with or without the dash (`ABCD-2345` = `ABCD2345`).
`-ServerPin` is required unless you use `-TrustOnFirstUse` (accepts whatever certificate the server shows first; lab only, weaker).
`-LocalOnly` installs without any server, using `data\sample_policy.json` (handy for testing the agent alone).
`-NoDns` skips changing the adapters' DNS. `-InstallDir` / `-DataDir` change the defaults (`%ProgramFiles%\OpenGuardKids`,
`%ProgramData%\OpenGuardKids`). `-Python` names the Python to use in script mode (default `python`).

What the installer does, in order: refuses a missing or administrator child account, copies the exes (or pip-installs the agent), copies the block lists, writes the
configuration, pairs with the server (consent), locks the data folder to SYSTEM + Administrators, registers the `OpenGuardKids`
Windows service (auto-start, restart on failure), adds the visible tray program to every user's start-up (`HKLM ... \Run`), and starts the service.
It ends with the green line **"OpenGuard Kids is installed."**

**Test VM networking.** `<server-ip>` is the address of the machine running the server *as the VM sees it* - never `localhost`.
VMware NAT: the host's `VMnet8` address; host-only: `VMnet1`; bridged: the host's LAN address. Start the server with
`--host 0.0.0.0`, allow TCP 8443 through the host firewall (4.1) and open the dashboard by that same address (4.3.1). Check from the VM:
`Test-NetConnection <server-ip> -Port 8443`. The agent verifies the certificate **pin**, not the host name, so the same `certs\server.crt`
works for any of these addresses.

### 4.4 Sign in as the child and check that it works

Right after installing, the dashboard already lists the computer (so pairing worked) but shows **Trạng thái "Chưa được quản lý"** (unmanaged) and
**Đã dùng hôm nay** ("Used today") **0 min** as long as the administrator account is the one in use. To switch it on:

1. **In the VM**, sign out of the administrator account (Start -> profile icon -> **Sign out**; or Ctrl+Alt+Del -> Sign out - in VMware use
   Ctrl+Alt+Insert, in Hyper-V the toolbar's "Ctrl+Alt+Delete" button).
2. On the Windows login screen choose the child account (`kid1`, bottom-left corner) and type the password you chose in 4.3.2.
   The first sign-in takes about a minute while Windows builds the profile.
3. You should see a **start-up notification** and the **OpenGuard Kids** window: the time left (for example "Time left until 21:00:"), a progress bar and the buttons
   "Ask for more time", "I think a page was blocked by mistake", "What changed? (rules log)" and "What does this program know about me?".
4. **On your computer**, refresh the child's page in the dashboard after about a minute: the state changes from "Chưa được quản lý" to active,
   **Đã dùng hôm nay** starts counting and **Liên lạc lần cuối** ("Last contact") keeps updating.

Quick behaviour tests (as the child): set a 3-minute quota on the **Ứng dụng & Khung giờ** ("Apps & time slots") page and watch the warning and lock, or browse to a
blocked-category site and read the block page (more in section 6). Only a few fields are ever collected - time, event type, one short subject such as an
app name or bare domain, duration, policy id; never URLs, screenshots or keystrokes (dashboard page **Dữ liệu được ghi lại**, "What is recorded").

Checks from an administrator PowerShell in the VM:

```powershell
Get-Service OpenGuardKids                                   # Status should be Running
Get-Content C:\ProgramData\OpenGuardKids\agent.log -Tail 30 # recent agent log
# exe mode (bundle):
& "C:\Program Files\OpenGuardKids\openguard-agent.exe" --data-dir "C:\ProgramData\OpenGuardKids" status
# script mode:
python -m openguard_agent --data-dir C:\ProgramData\OpenGuardKids status
```

Still "unmanaged" while the child is signed in? Check that the account you picked (or `-ChildUser`) is spelled exactly like the Windows account name
(`Get-LocalUser`), and look at `agent.log`.

### 4.5 Keep the server running (what happens when it is off)

The server is the program you started with `manage run`; it lives in that terminal window on your computer. Closing the window, signing out, or
turning the computer off stops it - and in the VM setup, turning your computer off also turns off the VM.

| Server is off | What happens |
|---|---|
| Dashboard | Not reachable (it is part of the server) |
| Rule changes and quick actions (lock, +15 min, pause) | Cannot be sent until the server is back |
| The agent on the child's PC | **Keeps running** and keeps enforcing the last signed policy (quota, schedule, blocked apps, DNS blocking) |
| Usage data | Stored locally and uploaded when the server returns |
| Limit | After `offline_expiry_days` (default 14) the agent stops enforcing (fail-open) and shows a visible notice |

For real use, run the server on something that stays on (a home mini-PC, a Raspberry Pi, a small VPS) with a proper TLS certificate.

### 4.6 Troubleshooting

* *Dashboard says "Chưa được quản lý" (unmanaged)*: normal while the administrator (or any account other than the one you picked/`-ChildUser`) is signed in. Sign in as the child (4.4).
* *Pairing page says the server has no TLS certificate* ("không có chứng chỉ TLS"): run `python tools\gen_certs.py` and restart the server.
* *Pairing page shows a red warning about the address*: you opened the dashboard through `localhost`. Reopen it by the server's IP address and create a new code (4.3.1).
* *`Cai-dat.cmd` closes at once, or `scripts\Cai-dat.ps1` is not found*: run it from the unzipped `OpenGuardKids-Agent` folder, not from the repository's `scripts\` folder (use `.\scripts\Cai-dat.ps1` there).
* *Cai-dat says there is no standard Windows account yet*: only enabled, non-administrator accounts are listed. Create one (`net user kid1 * /add`) and run it again.
* *"Mã kết nối không hợp lệ" / code damaged*: copy the whole `OGK1-...` string again; a code is single-use and lasts 10 minutes - create a new one if it was used or expired.
* *Cannot sign in as the child / forgot its password*: sign in as the administrator, run `net user kid1 NewPassword123!` in an administrator
  PowerShell, then sign in with that password. `Get-LocalUser` lists the exact account names.
* *`CERTIFICATE PIN MISMATCH - not enrolled`*: the pin does not match the server's certificate (for example `gen_certs.py --force` created a new one). Run `manage print-pin`, create a new code and install again.
* *`Cannot reach the server`*: wrong address, server not started with `--host 0.0.0.0`, or the host firewall blocks TCP 8443 (check with `Test-NetConnection`).
* *Login shows "cross-origin request refused" (403)*: the server rejects form POSTs whose `Origin` header is not the page's own host.
  The `Referrer-Policy` header must be `same-origin` (a `no-referrer` policy makes browsers send `Origin: null`). Already set in
  `server/openguard_server/main.py`.
* *`'<user>' is an administrator`*: the child account must be a standard Windows account on the machine being managed, not your own admin.
* *`There is no local user '<name>'`*: create the standard account first (4.3.2).
* *`Permission denied ... config.json` during pairing*: the data-folder lockdown must not use `icacls ... /T` with `(OI)(CI)` grants
  (it strips every ACE from existing files). Fixed in `agent/openguard_agent/store/acl.py`. If an earlier run left a locked folder:
  `takeown /f C:\ProgramData\OpenGuardKids /r /d y; icacls C:\ProgramData\OpenGuardKids /reset /t /c; Remove-Item C:\ProgramData\OpenGuardKids -Recurse -Force`
  and generate a new code (codes are single-use; a failed enrollment can still consume one - remove the stray computer in the dashboard with **Gỡ**).
* *`python.exe : Python was not found`*: you are in script mode. Install Python 3.11+ from python.org with "Add to PATH" and open a new PowerShell, or use the no-Python bundle (Option A).
* *"running scripts is disabled on this system"*: run `Set-ExecutionPolicy -Scope Process Bypass -Force` in that PowerShell window first (`Cai-dat.cmd` does this itself).
* *`Missing dist\openguard-*.exe` from `package_agent.ps1`*: run `.\scripts\build_agent.ps1` first.
* *The VM stopped syncing after you deleted the server data* (section 4.2): the agent is still paired to a device the new database does not know.
  Run `.\scripts\uninstall_service.ps1 -PurgeData` in the VM, create a new code and install again.

If `pywin32` complains about missing DLLs, run `python Scripts\pywin32_postinstall.py -install` once from the venv/Python folder.

### 4.7 Uninstall / restore

* The **"Parent..."** button at the bottom of the child's tray window ("Parent: remove OpenGuard Kids"; asks the parent's email + password, is written to the
  activity log and is visible to the child), or `.\scripts\uninstall_service.ps1` in an elevated PowerShell (`-PurgeData` also deletes `%ProgramData%\OpenGuardKids`;
  in script mode add `-Python <path>` if `python` is not on PATH). The bundle contains this script too. It stops the service, restores the DNS settings, removes the service, the
  start-up entry and the install folder.
* If DNS ever looks wrong (no internet and DNS still points at 127.0.0.1): `.\scripts\restore_dns.ps1` (also in the bundle; it resets every active adapter to automatic DNS - set static servers
  again afterwards if you used them), or `openguard-agent.exe restore-dns` / `python -m openguard_agent restore-dns`.

---

## 5. Running the tests

Install everything in one environment (a venv is fine). On Windows, `pywin32` is installed by the agent requirements; on other systems it is skipped.

```powershell
# agent (pure Python, runs on any OS)
cd agent
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest                            # expect: 135 passed

# server (including the HTTP API and migration tests)
cd ..\server
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest                            # expect: 134 passed

# integration, from the repository root (agent and server requirements installed in the same environment)
cd ..
python -m pytest tests\integration -v       # expect: 20 passed (10 contract cross-check + 10 end-to-end)
```

These are the counts when this README was written (Linux, Python 3.12); they change as tests are added. If the API or end-to-end modules are **skipped**,
a requirement (FastAPI, SQLAlchemy, uvicorn, httpx) is missing - install the server requirements. **Please run all three on your Windows machine and save
screenshots into `tests/results/`** (required by the plan). `tests/vectors/signing_vectors.json` holds golden HMAC vectors that both the agent and server
suites check, so the two implementations cannot silently drift apart.

---

## 6. Trying it out (demo checklist)

| What | How |
|---|---|
| Quota lock with warnings (10/5/1 min) | Set a 3-minute weekday quota on the **Ứng dụng & Khung giờ** page (or `python -m openguard_agent run --quota-minutes 3` for a no-server dev run) |
| Schedule lock | Same page -> schedule grid or a preset; lock happens within 5 s of a blocked slot starting |
| App block, renamed `.exe` | Add an app rule by SHA-256 (`python -m openguard_agent hash C:\Windows\notepad.exe`, or `openguard-agent.exe hash ...`), copy notepad to `calc2.exe`, run it |
| DNS block with reason page | Browse to a blocked category site; the block page explains which rule and who set it |
| Dashboard change within 60 s / urgent in 5 s | Edit quota; use **Thao tác nhanh** ("Quick actions": lock, +15 min, pause); the table **Lệnh đến máy nhanh thế nào** shows latencies |
| Child request and parent approval | Child window -> "Ask for more time"; parent answers under **Yêu cầu** ("Requests") |
| Offline mode | Stop the server: the agent keeps enforcing the cached signed policy (fail-static for `offline_expiry_days`, default 14) |
| Transparency | Child window: "What does this program know about me?" and "What changed? (rules log)"; dashboard **Dữ liệu được ghi lại** page |
| Clock tamper | `python tools\clock_tamper_test.py` (simulation) or `--live --yes-this-is-my-test-machine` on the VM |

Dev run without Windows or a server (any OS): `cd agent && python -m openguard_agent run --quota-minutes 3 --dns-port 5353 -v`
then `nslookup -port=5353 www.facebook.com 127.0.0.1` (social sites are blocked by the default local policy).

---

## 7. Measurement and report tools (`tools/`)

Run them from the repository root; they put `agent/` on the import path themselves.

| Tool | Purpose (report section) |
|---|---|
| `dns_acceptance.py` | 50 blocked / 20 education domain acceptance test against a running proxy (`--server`, `--port`, default 127.0.0.1:53) |
| `dns_latency.py` | DNS latency p50/p95, cold/warm/blocked, with and without the agent (M4) |
| `measure_perf.py` | Agent CPU/RAM idle and under DNS load, 30 samples each (M4) |
| `measure_latency.py` | Dashboard-to-agent command/policy latency (M4); run on the VM, needs `--server`, `--email`, `--child-id` (add `--insecure-lab-cert` for the self-signed certificate) |
| `clock_tamper_test.py` | Clock back 3 h etc. - simulation by default, `--live` on a VM (M6) |
| `gen_certs.py` / `.ps1` | Lab TLS certificate and pin |
| `import_blocklist.py` | Merge a hosts/domain list into `data/categories.csv` (`--input`, `--category`) |
| `build_netreport_pdf.py`, `build_baocao.py` | Build `BaoCaoKyThuatMang.pdf` / `BaoCao.docx` (see `docs/netreport/README.md`) |

Results are written to `docs/netreport/captures/`.

---

## 8. Repository map

```
agent/        Windows agent (openguard_agent/: engine, clock, screentime, dns/, enforcer/, sync/, ipc/, tray/, store/)
server/       FastAPI server (openguard_server/: routers/, services/, models, signing, crypto, security) + Alembic migrations
dashboard/    Jinja2 templates (Vietnamese), CSS, HTMX glue
data/         categories.csv (276 entries, 6 categories), default profile, exempt domains, DoH list, test domain sets, sample policy
scripts/      PowerShell: Cai-dat.cmd/.ps1 (guided installer), install_service, install_vm, setup_test_vm, build_agent,
              package_agent (-> dist\OpenGuardKids-Agent.zip), uninstall_service, restore_dns
tools/        measurement and helper scripts (section 7), certificate generator, report builders
tests/        integration tests, signing golden vectors, results/ (put your screenshots here)
docs/         protocol.md, THREATMODEL.md, PRIVACY.md, PRIVACY_kids.md, AI_USAGE.md, netreport/ (M1-M6)
demo/         demo video storyboard and captions
BaoCao.docx, BaoCaoKyThuatMang.pdf   the written reports
```

## 9. Known limits (also discussed in the report)

* DNS-level filtering is bypassable by a determined child (own DoH/VPN, hard-coded IPs, Safe Mode, booting another OS).
  The design detects and reports some of these (DNS setting changes, DoH canary) but does not claim to stop them.
* Policies and commands are signed with a per-device **symmetric** HMAC key (compromise of the device key allows forging for
  that device only). Public-key signatures would remove this; see THREATMODEL residual risks.
* Offline rule: fail-static, then fail-open with a visible notice after `offline_expiry_days` - a deliberate, documented trade-off
  (`docs/protocol.md` §9).
* Lab TLS uses a self-signed certificate pinned by the agent; a real deployment needs a proper certificate and key management.
* There is no password-reset feature for parent accounts (see 4.2).

Licence/academic note: coursework project; AI assistance is declared in `docs/AI_USAGE.md`.