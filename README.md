# OpenGuard Kids

A **transparent** parental screen-time control system for Windows, built for the *Computer Networks* course
(team of 2, 6 weeks). A parent sets rules on a web dashboard; a small agent on the child's PC enforces them
(daily time quota, weekly schedule, blocked apps, DNS-level website filtering) and **tells the child about every
rule and every block**. Nothing is hidden, nothing is secretly recorded.

| Part | What it is | Where |
|---|---|---|
| **Agent** | Windows service + visible tray window. Counts real usage, locks the session, runs a local DNS proxy, controls apps, syncs with the server | `agent/` |
| **Server** | FastAPI + SQLite (SQLAlchemy). Parent/child accounts, versioned signed policies, commands, events, reports, audit log | `server/` |
| **Dashboard** | Server-rendered Jinja2 + HTMX pages for the parent (and a read-only child view) | `dashboard/` |
| **Contract** | The binding wire protocol both sides implement and test against | `docs/protocol.md` |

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

The code was written and checked in a Linux build sandbox **without Windows and without the ability to install
FastAPI/SQLAlchemy**. So:

| Area | Status |
|---|---|
| Agent logic (time engine, trusted clock, schedule, DNS codec/proxy/blocklist, app-rule matching, store/outbox, sync client against a protocol-faithful fake TLS server with pinning, IPC, tray view-model) | **Tested** - 132 tests pass (`agent/tests`) |
| Server core without a web framework (signing, crypto, security helpers, schemas, policy logic, template rendering) | **Tested** - 64 tests pass (`server/tests`) |
| Contract cross-check: everything the real agent emits validated by the real server schemas, and server-signed policies/commands verified by the agent | **Tested** - 10 tests pass (`tests/integration/test_contract_crosscheck.py`) |
| Server HTTP API (FastAPI, SQLAlchemy, Alembic), ~30 API tests, 10 end-to-end tests (real agent against real server) | **Written but NOT run yet.** They skip automatically until you `pip install` the server requirements. **Run them first** - see section 5 |
| Windows-only code: WTS session APIs, locking, `CreateProcessAsUser` tray launch, DPAPI, `icacls` ACLs, DNS change via PowerShell, the Windows service wrapper, the tkinter tray window | **Written, compile-checked only.** Needs your Windows VM |
| PowerShell scripts, PyInstaller build | **Not run** |
| Dashboard JavaScript/HTMX behaviour in a real browser | **Not run** |
| All network measurements (M3-M5 results), Wireshark captures, test-run screenshots, demo video | **Not produced** - templates, tools and `TO BE FILLED` markers are provided; you run them on your VM |

Expect a few small fixes when the untested parts first meet a real Windows machine. The most valuable first hour is: install
the server, run `pytest` on the server and `tests/integration`, then install the agent on a VM.

---

## 3. Prerequisites

* **Windows 10/11** for the agent (a VM is recommended: VirtualBox/Hyper-V/VMware). **No Python is needed on the child's PC** if you use the
  compact bundle (section 4.3.2, Option A). Python **3.11+ (64-bit)** with `pip` is needed on the machine that builds the bundle, on the
  server, and on the VM only for script mode (Option B).
* The **server** runs anywhere with Python 3.11+ (Windows, Linux, macOS) - on the same VM for a quick demo, or on the host
  PC (then use a host-only/bridged network and give the VM the host's IP).
* An **administrator** PowerShell on the VM for installing the service.
* A **standard (non-admin) Windows account** for the child. `scripts\setup_test_vm.ps1` can create one (`kid1`).
  The installer refuses an administrator child account because an admin child can remove any control.
* Optional: Wireshark (report M1), `pystray` + `Pillow` for a system-tray icon (the window works without them).

Port notes: the agent's DNS proxy needs **UDP/TCP 53** on 127.0.0.1 (the installer sets the child's adapters to use it).
Nothing else may be using port 53 (Windows "Internet Connection Sharing" and some VPN/Docker tools do).

---

## 4. Install in about 15 minutes

All commands are PowerShell, run from the repository root (the folder containing this README) unless stated otherwise;
the agent bundle in 4.3 is run from inside its own unzipped folder. **New to this? Read 4.3.0 first** (which computer and which account does what).

### 4.1 Server (parent's computer, or the same VM)

```powershell
cd server
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt            # add -r requirements-dev.txt to run the tests
cd ..
py tools\gen_certs.py                      # lab certificate -> certs\server.crt/.key, prints the PIN (sha256:...)
#   (use  py tools\gen_certs.py --host 192.168.56.1  if the agent will reach the server by that IP)
cd server
python -m openguard_server.manage initdb
python -m openguard_server.manage seed     # prints the DEMO LOGINS - see section 4.2
python -m openguard_server.manage run --host 0.0.0.0 --port 8443
```

The server finds `certs\server.crt` and serves **HTTPS on 8443**. It generates its own secret keys on first start in
`server\.secrets\` (git-ignored, permissions 0600); in production set `OPENGUARD_MASTER_KEY`, `OPENGUARD_TOKEN_KEY` and
`OPENGUARD_PEPPER` (base64, 32 bytes each). Print the pin again at any time with
`python -m openguard_server.manage print-pin`.

Open **https://localhost:8443/** - the browser warns about the self-signed lab certificate; accept it for the dashboard only.
(For plain HTTP development without certificates: `set OPENGUARD_DEV_INSECURE_COOKIES=1` and delete `certs\`.)

### 4.2 Demo logins

No password is stored in the repository. `manage seed` creates the demo accounts and **prints the generated passwords once**:

```
Parent : demo.parent@example.com  /  <printed once>
Child  : demokid                  /  <printed once>   (read-only view)
```

To choose your own, set `OPENGUARD_DEMO_PASSWORD` and `OPENGUARD_DEMO_CHILD_PASSWORD` before running `seed`
(passwords must be at least 10 characters and not equal to the login). You can also just use **Register** on the login page to
create a parent account.

**Forgot the parent password?** The server has no "forgot password" button. With the server **stopped**, run from the repository root:

```powershell
py tools\reset_parent_password.py demo.parent@example.com      # asks for a new password (min. 10 characters)
```

It re-hashes the password, clears any login lock-out and leaves children, paired computers and policies untouched
(`--db <path>` if the database is not `server\data\openguard.db`; `--disable-totp` if you also lost the two-step code; run it with a wrong name to list
the existing logins). **Starting completely over** (this erases accounts, children and pairings): stop the server, delete
`server\data\openguard.db*`, run `initdb` and `seed` again (new demo passwords are printed once) and re-pair the VM (see 4.6, last item). Keep `certs\` so the pin stays the same.

### 4.3 Install the agent on the child's computer

#### 4.3.0 Read this first - two computers, two kinds of accounts

Most confusion comes from mixing these up. In the usual test setup there are **two machines**, and each has its own accounts:

| Where | What you use there | Account |
|---|---|---|
| **Your own computer (the host)** - runs the server | A browser at `https://localhost:8443` | The **parent login** of the dashboard (e.g. `demo.parent@example.com`) |
| **The Windows VM (the "child's PC")** - runs the agent | The Windows desktop, inside the VM window | **An administrator account** (e.g. `Tabi`): used only to install, repair and uninstall |
| | | **A standard (non-admin) child account** (e.g. `kid1`, shown as "Test child"): the account the agent limits and reports on |

Three rules that follow from this:

1. The agent is installed **on the whole VM** (as a Windows service), but it only enforces rules on the **one account you name with `-ChildUser`**.
   Every other account - including the administrator you installed from - is left alone, and the dashboard shows the computer as
   **"unmanaged"**. That is normal, not an error.
2. The child account **must not be an administrator** (the installer refuses it): an admin child could simply stop or remove the agent.
   You cannot "install it on your own admin account and be monitored" - use a separate standard account.
3. "Signing in" to the child means signing in to **Windows inside the VM** as the child account (section 4.4) - not to the dashboard.
   (The dashboard also has a read-only child login, `demokid`; that is a different thing and is not used to sign in to Windows.)

#### 4.3.1 Create a pairing code (on your computer, in the dashboard)

Open the child ("Demo Kid") and click **Create pairing code**. The code is single-use and expires in 10 minutes, so create it just before
installing. Entering it on the child's PC is the parent's **recorded consent** (it appears in the audit log). The pairing page also prints
a ready-made install command with the code and the server pin filled in.

#### 4.3.2 Install (on the VM, in PowerShell **as administrator**)

Pick one of the two ways below. Both need the **server address as the VM sees it** (`<server-ip>`, section "Test VM networking" below)
and the pin printed by `gen_certs.py`.

**Option A - compact bundle, no Python and no project folder on the VM (recommended).**

On a Windows machine that has the repository and Python 3.11+ (once, or whenever the agent code changes):

```powershell
cd agent
py -3.11 -m venv ..\.venv-build ; ..\.venv-build\Scripts\Activate.ps1
pip install -r requirements-build.txt
cd ..
.\scripts\build_agent.ps1        # PyInstaller -> dist\openguard-service.exe, openguard-tray.exe, openguard-agent.exe
.\scripts\package_agent.ps1      # -> dist\OpenGuardKids-Agent.zip (3 exes + install, install_vm, setup_test_vm, uninstall and restore-dns scripts + data lists)
```

Copy **only** `dist\OpenGuardKids-Agent.zip` to the VM and unzip it anywhere. Then, in an **administrator** PowerShell inside the unzipped
`OpenGuardKids-Agent` folder (it also contains a short `README-INSTALL.txt`):

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\scripts\install_service.ps1 -ChildUser kid1 -Server https://<server-ip>:8443 -Code ABCD2345 -ServerPin "sha256:<pin from gen_certs>"
```

`install_service.ps1` needs the child account to **already exist** and be a standard user. On a **test VM** use the wrapper instead - it does
both steps (create the account if missing, then install and pair):

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\scripts\install_vm.ps1 -Server https://<server-ip>:8443 -Code ABCD2345 -ServerPin "sha256:<pin from gen_certs>"
```

> **The password prompt.** If the account `kid1` does not exist yet, `install_vm.ps1` (and `setup_test_vm.ps1`) stop and ask
> **"Choose a password for the new standard test user 'kid1'"** *before* the long `==>` install output. **Nothing is shown while you type**
> (no dots, no stars) - that is normal. **Write this password down: you will need it to sign in as the child (section 4.4).**
> The password is not stored anywhere you can look it up. If you forgot it, sign in as the administrator and run
> `net user kid1 NewPassword123!` in an administrator PowerShell (replace `kid1` if you used another name). If the account already
> existed, the script reuses it and does not ask.

**Option B - from the full repository (script mode, needs Python 3.11+ on the VM).**

Copy the whole repository to the VM. First time only, create the standard child account: `.\scripts\setup_test_vm.ps1 -ChildUser kid1`
(it asks for the password - see the box above). Then:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\scripts\install_service.ps1 -ChildUser kid1 -Server https://<server-ip>:8443 -Code ABCD2345 -ServerPin "sha256:<pin from gen_certs>" -ScriptMode
```

* `-ScriptMode` runs the agent from Python (it pip-installs `agent\`) - the fallback when PyInstaller and pywin32 do not cooperate.
  Without `-ScriptMode` the installer uses `dist\*.exe` if they exist (after `build_agent.ps1`) and otherwise falls back to script mode.
* **One-command wrapper:** `.\scripts\install_vm.ps1 -Server https://<server-ip>:8443 -Code <code> -ServerPin sha256:<pin>` creates the
  standard `kid1` account if it is missing (asks for its password), then runs `install_service.ps1` (uses `dist\*.exe` if present,
  otherwise script mode). It is included in the Option A bundle as well. Test VMs only.

**Installer options (both ways).** The code may be typed with or without the dash (`ABCD-2345` = `ABCD2345`).
`-TrustOnFirstUse` instead of `-ServerPin` accepts whatever certificate the server shows first (lab only, weaker).
`-LocalOnly` installs without any server, using `data\sample_policy.json` (handy for testing the agent alone).
`-NoDns` skips changing the adapters' DNS. `-InstallDir` / `-DataDir` change the defaults (`%ProgramFiles%\OpenGuardKids`,
`%ProgramData%\OpenGuardKids`).

What the installer does, in order: refuses an administrator child account, copies the exes (or pip-installs the agent), writes the
configuration, pairs with the server (consent), locks the data folder to SYSTEM + Administrators, registers the `OpenGuardKids`
Windows service (auto-start, restart on failure), adds the visible tray program to every user's start-up, and starts the service.
It ends with the green line **"OpenGuard Kids is installed."**

**Test VM networking.** `<server-ip>` is the address of the machine running the server *as the VM sees it* - never `localhost`.
VMware NAT: the host's `VMnet8` address; host-only: `VMnet1`; bridged: the host's LAN address. Start the server with
`--host 0.0.0.0` and allow TCP 8443 through the host firewall. Check from the VM: `Test-NetConnection <server-ip> -Port 8443`.
The agent verifies the certificate **pin**, not the host name, so the same `certs\server.crt` works for any of these addresses.

### 4.4 Sign in as the child and check that it works

Right after installing, the dashboard already lists the computer (so pairing worked) but shows **State: "unmanaged"**, **Used today: 0 min**
as long as the administrator account is the one in use. To switch it on:

1. **In the VM**, sign out of the administrator account (Start -> profile icon -> **Sign out**; or Ctrl+Alt+Del -> Sign out - in VMware use
   Ctrl+Alt+Insert, in Hyper-V the toolbar's "Ctrl+Alt+Delete" button).
2. On the Windows login screen choose the child account (**"Test child"** = `kid1`, bottom-left corner) and type the password you chose in 4.3.2.
   The first sign-in takes about a minute while Windows builds the profile.
3. You should see a **start-up notification** and the **OpenGuard Kids** window ("Today I used...", rules, what is recorded, "Ask for more time").
4. **On your computer**, refresh the child's page in the dashboard after about a minute: the state changes from "unmanaged" to active, **Used today**
   starts counting and **Last contact** keeps updating.

Quick behaviour tests (as the child): set a 3-minute quota in the dashboard and watch the warning and lock, or browse to a blocked-category site
and read the block page (more in section 6). Only a few fields are ever collected - time, event type, one short subject such as an app name
or bare domain, duration, policy id; never URLs, screenshots or keystrokes (dashboard page **What is recorded**).

Checks from an administrator PowerShell in the VM:

```powershell
Get-Service OpenGuardKids                                   # Status should be Running
Get-Content C:\ProgramData\OpenGuardKids\agent.log -Tail 30 # recent agent log
# script mode:
python -m openguard_agent --data-dir C:\ProgramData\OpenGuardKids status
# exe mode:
& "C:\Program Files\OpenGuardKids\openguard-agent.exe" --data-dir "C:\ProgramData\OpenGuardKids" status
```

Still "unmanaged" while the child is signed in? Check that `-ChildUser` was spelled exactly like the Windows account name, and look at `agent.log`.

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

* *Dashboard says "unmanaged"*: normal while the administrator (or any account other than `-ChildUser`) is signed in. Sign in as the child (4.4).
* *Cannot sign in as the child / forgot its password*: sign in as the administrator, run `net user kid1 NewPassword123!` in an administrator
  PowerShell, then sign in with that password. `Get-LocalUser` lists the exact account names.
* *Login shows "cross-origin request refused" (403)*: the server rejects form POSTs whose `Origin` header is not the page's own host.
  The `Referrer-Policy` header must be `same-origin` (a `no-referrer` policy makes browsers send `Origin: null`). Already fixed in
  `server/openguard_server/main.py`.
* *`'<user>' is an administrator`*: `-ChildUser` must be a standard Windows account on the machine being managed, not your own admin.
* *`Permission denied ... config.json` during pairing*: the data-folder lockdown must not use `icacls ... /T` with `(OI)(CI)` grants
  (it strips every ACE from existing files). Fixed in `agent/openguard_agent/store/acl.py`. If an earlier run left a locked folder:
  `takeown /f C:\ProgramData\OpenGuardKids /r /d y; icacls C:\ProgramData\OpenGuardKids /reset /t /c; Remove-Item C:\ProgramData\OpenGuardKids -Recurse -Force`
  and generate a new pairing code (codes are single-use; a failed enrollment can still consume one - remove the stray computer in the dashboard).
* *`python.exe : Python was not found`*: you are in script mode. Install Python 3.11+ from python.org with "Add to PATH" and open a new PowerShell, or use the no-Python bundle (Option A).
* *"running scripts is disabled on this system"*: run `Set-ExecutionPolicy -Scope Process Bypass -Force` in that PowerShell window first.
* *`Missing dist\openguard-*.exe` from `package_agent.ps1`*: run `.\scripts\build_agent.ps1` first.
* *The VM stopped syncing after you deleted the server data* (section 4.2): the agent is still paired to a device the new database does not know.
  Run `.\scripts\uninstall_service.ps1 -PurgeData` in the VM, create a new pairing code and install again.

If `pywin32` complains about missing DLLs, run `python Scripts\pywin32_postinstall.py -install` once from the venv/Python folder.

### 4.7 Uninstall / restore

* Parent button in the child's tray window ("Uninstall", asks the parent's email + password, logged and visible to the child), or
  `.\scripts\uninstall_service.ps1` (elevated; `-PurgeData` also deletes `%ProgramData%\OpenGuardKids`). The bundle contains this script too.
* If DNS ever looks wrong: `.\scripts\restore_dns.ps1` (also in the bundle; also available as `openguard-agent.exe restore-dns` or `python -m openguard_agent restore-dns`).

---

## 5. Running the tests

```powershell
# agent (pure Python, runs on any OS; psutil + cryptography installed by requirements)
cd agent
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q                         # expect: 132 passed

# server (needs the server requirements; API tests skip themselves until FastAPI/SQLAlchemy/httpx are present)
cd ..\server
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q                         # core tests passed here; the API/migration modules are the ones to watch

# integration, from the repository root
cd ..
python -m pytest tests\integration -v       # contract cross-check (10) + live server end-to-end (10, need fastapi/uvicorn/httpx)
```

Counts in the build sandbox: agent 132 passed; server 64 passed and 4 API modules skipped (not installable there); integration
10 passed and the end-to-end module skipped. **Please run all three on your machine and save screenshots into `tests/results/`**
(required by the plan). `tests/vectors/signing_vectors.json` holds golden HMAC vectors that both the agent and server suites
check, so the two implementations cannot silently drift apart.

---

## 6. Trying it out (demo checklist)

| What | How |
|---|---|
| Quota lock with warnings (10/5/1 min) | Set a 3-minute weekday quota in the dashboard (or `python -m openguard_agent run --quota-minutes 3` for a no-server dev run) |
| Schedule lock | Policy page -> schedule grid or a preset; lock happens within 5 s of a blocked slot starting |
| App block, renamed `.exe` | Add an app rule by SHA-256 (`python -m openguard_agent hash C:\Windows\notepad.exe`), copy notepad to `calc2.exe`, run it |
| DNS block with reason page | Browse to a blocked category site; the block page explains which rule and who set it |
| Dashboard change within 60 s / urgent in 5 s | Edit quota; use quick actions (lock, +15 min, pause); the command log shows latencies |
| Child request and parent approval | Child window -> "Ask for more time"; parent approves under *Requests* |
| Offline mode | Stop the server: the agent keeps enforcing the cached signed policy (fail-static for `offline_expiry_days`, default 14) |
| Transparency | Child window: what is recorded, rule-change log; dashboard *What is recorded* page |
| Clock tamper | `python tools\clock_tamper_test.py` (simulation) or `--live --yes-this-is-my-test-machine` on the VM |

Dev run without Windows or a server (any OS): `cd agent && python -m openguard_agent run --quota-minutes 3 --dns-port 5353 -v`
then `nslookup -port=5353 www.facebook.com 127.0.0.1`.

---

## 7. Measurement and report tools (`tools/`)

| Tool | Purpose (report section) |
|---|---|
| `dns_acceptance.py` | 50 blocked / 20 education domain acceptance test against a running proxy |
| `dns_latency.py` | DNS latency p50/p95, cold/warm/blocked, with and without the agent (M4) |
| `measure_perf.py` | Agent CPU/RAM idle and under DNS load, 30 samples each (M4) |
| `measure_latency.py` | Dashboard-to-agent command/policy latency (M4) |
| `clock_tamper_test.py` | Clock back 3 h etc. - simulation by default, `--live` on a VM (M6) |
| `gen_certs.py` / `.ps1` | Lab TLS certificate and pin |
| `reset_parent_password.py` | Reset a forgotten parent dashboard password (server stopped; section 4.2) |
| `import_blocklist.py` | Merge a hosts/domain list into `data/categories.csv` |
| `build_netreport_pdf.py`, `build_baocao.py` | Build `BaoCaoKyThuatMang.pdf` / `BaoCao.docx` (see `docs/netreport/README.md`) |

Results are written to `docs/netreport/captures/`.

---

## 8. Repository map

```
agent/        Windows agent (openguard_agent/: engine, clock, screentime, dns/, enforcer/, sync/, ipc/, tray/, store/)
server/       FastAPI server (openguard_server/: routers/, services/, models, signing, crypto, security) + Alembic migrations
dashboard/    Jinja2 templates, CSS, HTMX glue
data/         categories.csv (278 entries, 6 categories), default profile, exempt domains, DoH list, test domain sets
scripts/      PowerShell: build_agent, package_agent (-> dist\OpenGuardKids-Agent.zip), install_service, install_vm, uninstall_service, restore_dns, setup_test_vm
tools/        measurement and helper scripts (section 7), incl. reset_parent_password.py
tests/        integration tests, signing golden vectors, results/ (put your screenshots here)
docs/         protocol.md, THREATMODEL.md, PRIVACY.md, PRIVACY_kids.md, AI_USAGE.md, netreport/ (M1-M6)
demo/         demo video storyboard and captions
```

## 9. Known limits (also discussed in the report)

* DNS-level filtering is bypassable by a determined child (own DoH/VPN, hard-coded IPs, Safe Mode, booting another OS).
  The design detects and reports some of these (DNS setting changes, DoH canary) but does not claim to stop them.
* Policies and commands are signed with a per-device **symmetric** HMAC key (compromise of the device key allows forging for
  that device only). Public-key signatures would remove this; see THREATMODEL residual risks.
* Offline rule: fail-static, then fail-open with a visible notice after `offline_expiry_days` - a deliberate, documented trade-off
  (`docs/protocol.md` §9).
* Lab TLS uses a self-signed certificate pinned by the agent; a real deployment needs a proper certificate and key management.

Licence/academic note: coursework project; AI assistance is declared in `docs/AI_USAGE.md`.