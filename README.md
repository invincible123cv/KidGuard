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

* **Windows 10/11** for the agent (a VM is recommended: VirtualBox/Hyper-V/VMware). Python **3.11+ (64-bit)** with `pip`.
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

All commands are PowerShell, run from the repository root (the folder containing this README).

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

### 4.3 Pair a child's computer

1. In the dashboard open the child ("Demo Kid") -> **Pairing** -> *Generate code*. The code is single-use and expires in 10 minutes.
   Entering it on the child's PC is the parent's **recorded consent** (it appears in the audit log).
2. On the child's Windows VM, as administrator (first time only: `.\scripts\setup_test_vm.ps1 -ChildUser kid1`):

```powershell
.\scripts\install_service.ps1 -ChildUser kid1 -Server https://<server-ip>:8443 -Code ABCD-2345 -ServerPin "sha256:<pin from gen_certs>" -ScriptMode
```

* `-ScriptMode` runs the agent from Python (pip-installs `agent\`) - the documented fallback when PyInstaller and pywin32 do not
  cooperate. To use the compiled executables instead: `.\scripts\build_agent.ps1` first, then omit `-ScriptMode`.
* `-TrustOnFirstUse` instead of `-ServerPin` accepts whatever certificate the server shows first (lab only, weaker).
* `-LocalOnly` installs without any server, using `data\sample_policy.json` (handy for testing the agent alone).
* `-NoDns` skips changing the adapters' DNS.

**One-command wrapper.** `.\scripts\install_vm.ps1 -Server https://<server-ip>:8443 -Code <code> -ServerPin sha256:<pin>` creates the
standard `kid1` account if it is missing, then runs the installer (uses `dist\*.exe` if present - no Python needed - otherwise falls
back to `-ScriptMode`). Run it elevated, from the unzipped folder. Test VMs only.

**Test VM networking.** `<server-ip>` is the address of the machine running the server *as the VM sees it* - never `localhost`.
VMware NAT: the host's `VMnet8` address; host-only: `VMnet1`; bridged: the host's LAN address. Start the server with
`--host 0.0.0.0` and allow TCP 8443 through the host firewall. Check from the VM: `Test-NetConnection <server-ip> -Port 8443`.
The agent verifies the certificate **pin**, not the host name, so the same `certs\server.crt` works for any of these addresses.

**Troubleshooting**

* *Login shows "cross-origin request refused" (403)*: the server rejects form POSTs whose `Origin` header is not the page's own host.
  The `Referrer-Policy` header must be `same-origin` (a `no-referrer` policy makes browsers send `Origin: null`). Already fixed in
  `server/openguard_server/main.py`.
* *`'<user>' is an administrator`*: `-ChildUser` must be a standard Windows account on the machine being managed, not your own admin.
* *`Permission denied ... config.json` during pairing*: the data-folder lockdown must not use `icacls ... /T` with `(OI)(CI)` grants
  (it strips every ACE from existing files). Fixed in `agent/openguard_agent/store/acl.py`. If an earlier run left a locked folder:
  `takeown /f C:\ProgramData\OpenGuardKids /r /d y; icacls C:\ProgramData\OpenGuardKids /reset /t /c; Remove-Item C:\ProgramData\OpenGuardKids -Recurse -Force`
  and generate a new pairing code (codes are single-use; a failed enrollment can still consume one - remove the stray computer in the dashboard).
* *`python.exe : Python was not found`*: install Python 3.11+ from python.org with "Add to PATH" (script mode only) and open a new PowerShell.

If `pywin32` complains about missing DLLs, run `python Scripts\pywin32_postinstall.py -install` once from the venv/Python folder.

3. Sign in as `kid1`. You will see a start-up notification and the **OpenGuard Kids** window ("Today I used...", rules, privacy text,
   request more time). Within 60 seconds the dashboard shows the device as online.

### 4.4 Uninstall / restore

* Parent button in the child's tray window ("Uninstall", asks the parent's email + password, logged and visible to the child), or
  `.\scripts\uninstall_service.ps1`.
* If DNS ever looks wrong: `.\scripts\restore_dns.ps1` (also available as `python -m openguard_agent restore-dns`).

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
scripts/      PowerShell: build_agent, install_service, uninstall_service, restore_dns, setup_test_vm
tools/        measurement and helper scripts (section 7)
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
