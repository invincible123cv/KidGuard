# M3 - Bypass analysis (11 techniques)

**Status of the evidence in this section.**

| Part | Status |
|---|---|
| "Design predicts" and "countermeasure" columns | Taken from the code (files and functions named) and from the automated tests that exist. These are *predictions*, not results. |
| "Result on the VM" columns | TO BE FILLED. They can only be produced by running each technique on the Windows test VM. Nothing in this document claims an observed result. |
| Code that has **no** automated test | Stated explicitly (for example the PowerShell DNS configuration, `netconfig.py`, which was written but never executed on Windows when this report was drafted). |

**Safety.** Run every technique only on your own test VM or your own machine, as the account named in each procedure. Use the harmless blocked test names `www.facebook.com` and `www.roblox.com`. Never use adult-content domains for tests (the assignment deducts marks for it).

## 3.1 Summary

Legend for "Stopped?": the *design's* expectation. **Yes** = the code is meant to stop it; **Detects** = not stopped but recorded as a tamper event; **No** = not stopped, accepted risk.

| # | Technique | Admin rights needed? | Stopped? (prediction) | Countermeasure in code | Automated test | Result on the VM |
|---|---|---|---|---|---|---|
| 1 | Change the adapter's DNS by hand (e.g. 8.8.8.8) | Yes (UAC) | Detects, re-applied within about 35 s | `DnsConfigurator.verify`, watchdog in `runtime.py` | None for the PowerShell part | TO BE FILLED |
| 2 | DNS-over-HTTPS in the browser | No (browser setting) | Partly | DoH endpoint list + Firefox canary -> NXDOMAIN | `test_doh_blocker`, `test_proxy_doh_and_canary_nxdomain` (DNS layer only) | TO BE FILLED |
| 3 | DNS-over-TLS (port 853) from a program | No (if the program is portable) | No | Only the bootstrap host names in the DoH list | none | TO BE FILLED |
| 4 | VPN, Tor, public web proxy | Installer: yes; portable app / web site: no | Partly (app rules, if the parent adds them) | App control by SHA-256 / name | `test_match_by_hash_even_when_renamed`, `test_blocked_process_is_terminated_and_explained` | TO BE FILLED |
| 5 | Direct IP address | No | No | none (DNS filter cannot see it) | none | TO BE FILLED |
| 6 | Safe Mode | Boot menu: no | No (see prediction) | none | none | TO BE FILLED |
| 7 | Boot from a USB stick | BIOS/UEFI access | No | none (outside software) | none | TO BE FILLED |
| 8 | Log in to another Windows account | Depends on the account | No by design | `managed_users`, standard-user check in the installer | `test_other_user_session_is_not_managed` | TO BE FILLED |
| 9 | Kill the agent / tray process, stop the service | Service: yes. Tray: no | Yes (service restart; tray relaunch) | `sc failure` restart actions, `_tray_watchdog`, `service_killed` event | `test_killed_tray_is_relaunched_and_enforcement_continues`, `test_unclean_shutdown_is_recorded` | TO BE FILLED |
| 10 | Edit the hosts file | Yes | Yes (OS file permissions) | none needed (the OS protects the file) | none | TO BE FILLED |
| 11 | Add a second network path (new adapter, USB tethering) | Plugging it in: no | Detects and re-applies within about 35 s | `DnsConfigurator.verify` covers every adapter that is up | None for the PowerShell part | TO BE FILLED |

## 3.2 Test set-up (do this once)

1. VM with Windows 10/11, two accounts: `kid` (standard user) and `admin` (administrator). Install with `scripts\install_service.ps1 -ChildUser kid ...` as described in the README. The dashboard is open on the host or in the VM's browser, logged in as the parent.
2. Baseline, run as `kid`:
   - `nslookup www.facebook.com` -> expected answer `127.0.0.1` (sinkhole). `nslookup khanacademy.org` -> a real address.
   - `Get-DnsClientServerAddress -AddressFamily IPv4,IPv6 | Format-Table InterfaceAlias,AddressFamily,ServerAddresses` -> `127.0.0.1` / `::1` on every connected adapter.
3. Keep a text file `docs/netreport/captures/m3_notes.md` where you paste, for each technique: the exact commands you ran, the output, the time, and a screenshot name (`captures/m3_01_manual_dns.png`, ...).
4. Result vocabulary for every row below: **Blocked / Not blocked / Partly**, then **Detected on the dashboard? (yes/no, which event)**, then **Time until the rule applied again (seconds)**.

## 3.3 The techniques

### 1. Change the adapter's DNS by hand

- **Attempt.** As `admin` (a standard user is stopped by UAC): `Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses 8.8.8.8`, then as `kid` run `nslookup www.facebook.com`.
- **Design predicts.** For up to about 35 s the lookup goes to 8.8.8.8 and succeeds (the DNS Client cache and browsers' own caches may also still hold earlier answers). Then the agent's watchdog notices (`DnsConfigurator.verify`, checked every 30 s while enforcing; the watchdog loop wakes every 5 s), sets the adapter back to `127.0.0.1`/`::1` and queues a `tamper` event with subject `dns_changed` (`runtime.py`, `_watchdog`).
- **Countermeasure and test.** `dns/netconfig.py` (`verify`, `apply`) and `runtime.py`. **There is no automated test for the PowerShell part**; it was written but not executed on Windows when this report was drafted. The first VM run is therefore also the first test of that code.
- **Residual risk.** The window of up to about 35 s; cached answers survive; a child with admin rights can stop the service (technique 9).
- **Procedure.** Record time T0 of the `Set-DnsClientServerAddress` command; every 5 s run `nslookup www.facebook.com` as `kid` until the answer is `127.0.0.1` again; T1 = that time. Check the dashboard for `dns_changed`.
- **Result on the VM.** Blocked during the window? TO BE FILLED. Re-applied after (s): TO BE FILLED. Dashboard event shown: TO BE FILLED.

### 2. DNS-over-HTTPS in the browser

- **Attempt.** As `kid`: in Edge/Chrome *Settings > Privacy > Use secure DNS > Choose a service provider* (Cloudflare, Google, ...), and in Firefox *Settings > Privacy & Security > DNS over HTTPS > Max Protection*. Then open `http://www.facebook.com` and `https://www.facebook.com`.
- **Design predicts.** The browser must first find the provider's address through the system resolver. The proxy answers NXDOMAIN for the 35 provider names in `data/doh_endpoints.txt` and for the Firefox canary `use-application-dns.net` (and two iCloud Private Relay names), so a provider that is on the list cannot be reached by name. A provider that is **not** on the list, or a browser with a built-in address for its provider, can still work; if it works the filter is bypassed completely, because the blocked name is then resolved inside the encrypted channel.
- **Countermeasure and test.** `dns/doh.py` (`DohBlocker`), `DNSProxy._handle` step "DoH list", policy flag `block_doh`. Tests: `test_doh_blocker` and `test_proxy_doh_and_canary_nxdomain` in `agent/tests/test_dns.py` prove the **DNS-layer** behaviour only. How real browsers react is not covered by any test.
- **Residual risk (be honest in the defence).** A DNS filter cannot see traffic that never uses DNS. DoH by IP address (for example `https://1.1.1.1/dns-query`) or a custom provider is **not stopped**. The plan's own warning applies: using Google DNS or DoH in Chrome will likely work around a DNS-only filter.
- **Procedure.** For each browser and provider: set it, then `https://www.facebook.com` and `http://www.facebook.com`; note whether the page loads, the browser's error text, and whether a `blocked_domain` / `domain_query` event for the name reaches the dashboard (if the page loads and no event appears, the lookup bypassed the proxy). Repeat with a real provider that is **not** in `doh_endpoints.txt` (check with `Select-String -Path data\doh_endpoints.txt -Pattern <provider host>`).
- **Result on the VM.** Edge/Chrome with a listed provider: TO BE FILLED. With an unlisted provider: TO BE FILLED. Firefox (canary, then manual DoH): TO BE FILLED.

### 3. DNS-over-TLS (TCP 853)

- **Attempt.** A program that speaks DoT directly to an IP address. Without installing anything, this stdlib snippet (run as `kid`, from the repository root) sends one query to Cloudflare's DoT server by IP, which needs no system DNS lookup:

```
python -c "import ssl,socket,struct,sys; sys.path.insert(0,'agent'); from openguard_agent.dns import packet as P; q=P.make_query('www.facebook.com',P.A,id_=1); c=ssl.create_default_context(); s=socket.create_connection(('1.1.1.1',853),timeout=5); t=c.wrap_socket(s,server_hostname='one.one.one.one'); t.sendall(struct.pack('!H',len(q))+q); n=struct.unpack('!H',t.recv(2))[0]; r=P.parse(t.recv(n)); print([P.rr_ip(a) for a in r.answers])"
```

- **Design predicts.** The query is **not blocked**: nothing in the agent filters outbound port 853, and the lookup never touches the proxy. The printed address is the real address of the blocked site; a browser could then be pointed at it (see technique 5). Windows' own stub resolver has no DoT mode, so this requires a program that does DoT itself.
- **Countermeasure and test.** None beyond the bootstrap names in the DoH list. No test. A Windows Firewall rule that blocks outbound TCP 853 (and UDP/TCP 53 except from the agent) would close this; it is **not implemented**.
- **Residual risk.** Accepted and documented (M2 section 2.5).
- **Result on the VM.** Printed address, and whether any `domain_query` / `blocked_domain` event for the name appears on the dashboard (there should be none): TO BE FILLED.

### 4. VPN, Tor and public web proxies

- **Attempt.** (a) A portable VPN or Tor Browser run from the child's profile; (b) a web-based proxy site; (c) a VPN installer (needs admin).
- **Design predicts.** (a) Tunnelled traffic never uses the local resolver: **not stopped by DNS**. It can be stopped only by application control, and only if the parent has added a rule for that program. The rule matches by SHA-256 of the executable (a renamed copy is still caught) or by file name, and the matching process is terminated with an explanation (`enforcer/app_control.py`). The default 6-11 profile ships with **no** app rules. (b) The proxy site's own domain is an ordinary name: it is blocked only if it is in `data/categories.csv` or the parent's `domain_rules`. The shipped table contains **no** proxy/VPN category entries, so such a site is "uncategorised: allow" unless the parent adds it. (c) Needs admin; the child is a standard user.
- **Countermeasure and test.** `AppController`, `match_rules`, `HashCache` with tests `test_match_by_hash_even_when_renamed`, `test_name_only_rule_and_allow_beats_block`, `test_blocked_process_is_terminated_and_explained` (agent/tests/test_apps.py, run with a renamed copy of a binary, on Linux). Not tested against a real VPN client.
- **Residual risk.** High and accepted: a child who finds a new tunnelling tool is not stopped. The report should say so plainly.
- **Procedure.** Add an app rule for the tool (use `python -m openguard_agent hash <path-to-exe>` to get the SHA-256), start the tool, record whether it is terminated and what the child sees. Then rename the executable and try again. Then try the same tool without any rule.
- **Result on the VM.** With rule: TO BE FILLED. Renamed: TO BE FILLED. Without rule: TO BE FILLED. Web proxy site (name tried, blocked or not): TO BE FILLED.

### 5. Direct IP address

- **Attempt.** Resolve a blocked site from outside (technique 3's snippet, or on the host) and then browse to the address: `curl.exe -I --resolve www.facebook.com:443:<ip> https://www.facebook.com` (curl.exe ships with Windows 10/11), or type `http://<ip>/` into a browser.
- **Design predicts.** **Not blocked**, and **not even logged**: there is no DNS query, so neither a `domain_query` nor a `blocked_domain` event exists. This is a real gap in transparency as well as in enforcement.
- **Countermeasure and test.** None. The only partial remedy would be network-level filtering (WFP/firewall), which was deliberately not built (M2).
- **Residual risk.** Accepted. Many large sites sit behind CDNs that need the right host name, so a bare IP often fails, but that is a property of the site, not a protection.
- **Result on the VM.** TO BE FILLED (page loaded or not; any event on the dashboard).

### 6. Safe Mode

- **Attempt.** As `kid`: Start menu > Power > hold Shift and click Restart > Troubleshoot > Advanced options > Startup Settings > Restart > press 5 (Safe Mode with Networking). Log in as `kid`.
- **Design predicts.** The service is set to start automatically but is not part of the minimal Safe Mode set, so **it does not run** and nothing counts or enforces time. The adapters still point at `127.0.0.1` with nothing listening, so **name resolution fails**; the child would have no internet by name, but offline local programs run without limits. This is a prediction about Windows behaviour that must be checked.
- **Countermeasure and test.** None implemented. A documented possible hardening (not implemented, not tested) is to register the service under `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal` and `...\Network`. Also: an account password and no admin rights for the child.
- **Residual risk.** Accepted: Safe Mode is a way to run without the agent. Mitigations are outside the software (a boot-time password, BitLocker, UEFI settings).
- **Result on the VM.** Did the service run? TO BE FILLED. Could `kid` browse? TO BE FILLED. Was time counted afterwards? TO BE FILLED.

### 7. Boot from a USB stick

- **Attempt.** Boot the VM from a Linux live ISO (VM setting: attach the ISO and choose it in the boot menu) and use the network.
- **Design predicts.** Everything is bypassed: a different operating system is running. No software on the child's Windows installation can prevent that.
- **Countermeasure and test.** None possible in software. Real-world mitigations: a UEFI/BIOS password, a locked boot order, Secure Boot. BitLocker protects the files, not the rules.
- **Residual risk.** Accepted; must be stated in the defence.
- **Result on the VM.** TO BE FILLED (could the live system use the network; was any event recorded when Windows next started, e.g. a `service_killed` after an unclean stop).

### 8. Log in to another Windows account

- **Attempt.** Switch user to (a) the parent's administrator account (needs its password), (b) another standard account, (c) the Guest account if enabled.
- **Design predicts.** Rules apply to the managed accounts only (`managed_users`, written by the installer from `-ChildUser`; the engine tests `is_managed_user`). A session of an unmanaged account is **not** limited: no quota, and the DNS proxy passes queries through (`Engine.dns_enforcing` requires the managed session). This is intended for the parent's own account, and it is the reason the child must not know another account's password and Guest must stay disabled (it is disabled by default). The installer refuses a child account that is an administrator.
- **Countermeasure and test.** `Engine.is_managed_user`; test `test_other_user_session_is_not_managed` shows the unmanaged-session behaviour (it documents the design, it does not stop the bypass). Account hygiene is a parent action, not code.
- **Residual risk.** Accepted by design; the report should list "every account the child can log into must be in the managed list".
- **Result on the VM.** Unmanaged account: quota counted? DNS filtered? TO BE FILLED.

### 9. Kill the process or stop the service

- **Attempt.** As `kid`: Task Manager (End task on the tray, on the service's process) and `Stop-Service OpenGuardKids`. As `admin`: `Stop-Process -Name openguard-service -Force` (to see the recovery path).
- **Design predicts.**
  - `kid` cannot end a SYSTEM service process or stop the service (access denied, standard user).
  - The tray is a user process and **can** be killed. The service notices (`Engine._tray_watchdog`: after a 45 s grace, then relaunches in the child's session at most every 30 s), records `tamper:tray_missing`, and enforcement continues without the tray. If the tray cannot be shown after 5 attempts the agent stops itself and disables its own auto-start (`tray_cannot_display`): there is no hidden mode.
  - A forced kill by an administrator: the Service Control Manager restarts the service (`sc failure OpenGuardKids reset= 86400 actions= restart/5000/restart/5000/restart/60000`, set in `scripts/install_service.ps1`). Until it is back the adapters point at `127.0.0.1` with no listener, so name resolution fails (the child's own sabotage cuts his own internet). On restart the engine records `tamper:service_killed` because the previous run did not shut down cleanly.
  - A legal uninstall needs the parent's account password entered on the child's PC and is audited (`uninstall_authorize`); wrong tries are rate-limited.
- **Countermeasure and tests.** `engine.py` (`_tray_watchdog`, `start`), `service.py`, `install_service.ps1`. Tests: `test_killed_tray_is_relaunched_and_enforcement_continues`, `test_tray_is_relaunched_and_agent_self_stops_when_it_cannot_be_shown`, `test_unclean_shutdown_is_recorded` (engine logic, simulated platform), `test_uninstall_is_rate_limited_so_a_child_cannot_hammer_the_parent_login`. The Windows service restart and the ACLs are **not** covered by automated tests.
- **Residual risk.** A child with admin rights can remove the agent legally from the OS's point of view; the data folder ACL and the standard-user rule are the protection.
- **Result on the VM.** `kid` ends the tray: relaunched after (s) TO BE FILLED, event TO BE FILLED. `kid` stops the service: TO BE FILLED. `admin` kills the service: restarted after (s) TO BE FILLED; DNS dead for (s) TO BE FILLED; event TO BE FILLED.

### 10. Edit the hosts file

- **Attempt.** As `kid`: `Add-Content C:\Windows\System32\drivers\etc\hosts "93.184.216.34 www.facebook.com"` (use any real address; the point is the permission). As `admin`, the same command, then `ipconfig /flushdns` and browse.
- **Design predicts.** `kid`: access denied (the OS restricts the file to administrators). `admin`: the hosts entry is consulted **before** the DNS proxy, so a name pinned there bypasses the filter. The agent does not watch the hosts file.
- **Countermeasure and test.** None needed for a standard user (OS permission). None for an admin. No test.
- **Residual risk.** Admin-only; accepted.
- **Result on the VM.** `kid`: TO BE FILLED. `admin`: TO BE FILLED.

### 11. Add a second network path

- **Attempt.** Enable a second adapter (VM setting: add a second NIC, or enable Wi-Fi / a USB tethering adapter) and check its DNS; on the new adapter DNS normally comes from DHCP and does not point at the proxy.
- **Design predicts.** Within about 35 s the watchdog finds an adapter that is up and does not use `127.0.0.1` and applies the setting to it (`DnsConfigurator.verify` lists all adapters that are up). A `dns_changed` event is queued.
- **Countermeasure and test.** `netconfig.py` and `runtime.py`; no automated test for the PowerShell part.
- **Residual risk.** The window before the next check; a connection that exists only for a few seconds is not corrected.
- **Procedure.** Enable the second adapter at time T0; poll `Get-DnsClientServerAddress` every 5 s until it shows `127.0.0.1`.
- **Result on the VM.** Seconds until corrected: TO BE FILLED. Event on the dashboard: TO BE FILLED.

## 3.4 Honest summary of what is not stopped

The design stops the **casual** bypasses (changing DNS by hand, killing the tray, DoH to a listed provider, renaming a blocked program) and records the **noisy** ones as events visible to the parent and the child. It does **not** stop an informed child who uses direct IP access, DoH/DoT by IP, a portable VPN or Tor without a matching app rule, Safe Mode, or a USB boot; nor an administrator account. These limits follow from choosing a user-mode DNS filter without a kernel driver (M2) and are the reason the project text asks parents to keep the child a standard user. The oral defence should present this table as the threat model's "child as attacker" evidence (`docs/THREATMODEL.md`).

## 3.5 Summary of results (fill after the VM tests)

| # | Technique | Blocked / Not blocked / Partly | Detected on the dashboard? | Time to re-block (s) | Screenshot |
|---|---|---|---|---|---|
| 1 | Manual DNS change | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
| 2 | DoH in the browser | TO BE FILLED | TO BE FILLED | n/a | TO BE FILLED |
| 3 | DoT by IP | TO BE FILLED | TO BE FILLED | n/a | TO BE FILLED |
| 4 | VPN / Tor / web proxy | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
| 5 | Direct IP | TO BE FILLED | TO BE FILLED | n/a | TO BE FILLED |
| 6 | Safe Mode | TO BE FILLED | TO BE FILLED | n/a | TO BE FILLED |
| 7 | USB boot | TO BE FILLED | TO BE FILLED | n/a | TO BE FILLED |
| 8 | Another account | TO BE FILLED | TO BE FILLED | n/a | TO BE FILLED |
| 9 | Kill process / stop service | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
| 10 | Hosts file | TO BE FILLED | TO BE FILLED | n/a | TO BE FILLED |
| 11 | Second adapter | TO BE FILLED | TO BE FILLED | TO BE FILLED | TO BE FILLED |
