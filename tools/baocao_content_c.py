"""BaoCao.docx content, part C: data model, API summary, scenario walkthroughs, development process, evidence checklist, test catalogue."""
from baocao_lib import MARK, bullets, code, numbered, para, table


def data_model(d):
    d.add_heading("4.7 Server data model", 2)
    para(d, "One parent owns n children; a child has m enrolled devices (one per managed computer). Every child-owned table carries `child_id`, and "
            "one shared query helper filters by owner, so a request for another parent's row looks exactly like a request for a row that does not exist (404).")
    table(d, ["Table", "Key fields", "Purpose"], [
        ["parent", "login, display_name, role (parent/child/admin), password_hash, failed_logins, locked_until, totp_secret_enc, owner_id/child_id", "Accounts; a child login is a read-only account linked to its parent"],
        ["web_session", "id = SHA-256(cookie), parent_id, csrf_token, expires_at, ip", "Server-side dashboard sessions (12 h)"],
        ["child", "name, age, parent_id", "A supervised child"],
        ["device", "child_id, hostname, os, fingerprint, policy_key_enc, refresh_hash, enrolled_at/by, revoked_at, last_seen_at, last_state, last_used/remaining_seconds, last_policy_version, clock_suspect, clock_drift_sec", "A paired computer; sealed signing key; hashed refresh token; live status"],
        ["policy", "child_id, version, content_json, created_by", "Immutable versions; signed per device when served"],
        ["enrollment_code", "code_hash, expires_at, used_at, used_by_device", "Single-use pairing"],
        ["event, event_batch", "seven event fields; batch_id, device_id, received_at", "Activity record; idempotent upload ledger"],
        ["daily_rollup, usage_day", "child_id, day, type, subject, count, seconds; used_seconds", "Aggregates for charts"],
        ["request", "kind, subject, requested_seconds, status, decided_by, reply", "Child asks, parent decides"],
        ["command", "cmd, minutes, issued_at, expires_at, sent_at, acked_at, applied_at_agent", "Remote commands and the latency log"],
        ["notice, audit, revoked_token", "text; actor, action, old/new value, visible_to_child; token_hash", "Messages to the child; accountability; token revocation"],
    ], widths_cm=[3, 8, 5.4], size=8.5, caption="Table 4.2 - Server tables (full field list in docs/PRIVACY.md)")


def api_summary(d):
    d.add_heading("4.8 REST API summary", 2)
    para(d, "Agent endpoints use a bearer access token (15 minutes). Parent endpoints use the session cookie and, for writes, a CSRF token. "
            "Ownership failures return 404. Interactive documentation is served at `/docs`.")
    table(d, ["Endpoint", "Who", "Purpose"], [
        ["POST /api/v1/enroll", "agent", "Exchange a pairing code for identity, policy key, first policy, tokens (rate-limited)"],
        ["POST /api/v1/token/refresh", "agent", "Rotate the refresh token; a reused token revokes the device"],
        ["POST /api/v1/heartbeat", "agent", "State in; commands, server time and policy version out"],
        ["GET /api/v1/policy, /rule-changes", "agent", "Signed policy (304 if unchanged); child-readable rule-change list"],
        ["POST /api/v1/events", "agent", "Idempotent batch upload; strict schema"],
        ["POST /api/v1/agent/uninstall-authorize", "agent", "Parent credentials entered on the child's PC; revokes the device and audits the uninstall"],
        ["WS /api/v1/ws", "agent", "Instant command push and acknowledgement"],
        ["POST /api/v1/parent/auth/register, login, logout; GET /me; /totp/*", "parent", "Accounts, sessions, optional 2FA"],
        ["/api/v1/parent/children[/{id}] (GET, POST, PATCH, DELETE)", "parent", "Children; devices list; pairing code; child login; delete all data"],
        ["GET/PUT /api/v1/parent/children/{id}/policy", "parent", "Read and write the policy (creates a new version, audit row, policy_changed command)"],
        ["GET/POST /api/v1/parent/children/{id}/commands", "parent", "Lock, unlock, add_minutes, pause, resume, wipe_cache; command log with latencies"],
        ["GET /api/v1/parent/children/{id}/reports/usage|apps|domains|blocks, export.csv", "parent, child", "Charts and export"],
        ["GET /api/v1/parent/children/{id}/requests; POST /requests/{id}/decision", "parent", "Approve or deny the child's requests"],
        ["GET /api/v1/parent/children/{id}/audit", "parent, child", "Who changed what; child sees rows marked visible"],
    ], widths_cm=[6.8, 1.9, 7.7], size=8.5, caption="Table 4.3 - REST API (see /docs on a running server)")


def scenarios(d):
    d.add_heading("5.6 End-to-end scenarios", 2)
    d.add_heading("Scenario 1 - Pairing a child's computer", 3)
    numbered(d, [
        "The parent opens the child's page and generates a pairing code. The server stores only its SHA-256 and sets a 10-minute expiry.",
        "On the child's PC the installer calls `enroll` with the server address, the code and the certificate pin. The agent connects with pinning, so a wrong certificate is refused before anything is sent.",
        "The server validates and consumes the code, creates the device, generates a 32-byte policy key (stored AES-GCM sealed), signs the first policy and writes an audit row naming the parent as the person who gave consent.",
        "The agent stores the secrets sealed, verifies the policy signature, starts enforcing and shows the start-up notification and tray window.",
    ])
    d.add_heading("Scenario 2 - The quota runs out", 3)
    numbered(d, [
        "While the managed child is active and unlocked, the engine adds counted seconds each tick.",
        "At 10, 5 and 1 minute remaining a notification is shown (the last one is the 60-second grace) and a `quota_warning` event is queued.",
        "At zero the session is locked through the WTS API, a `locked` event with subject `quota` is queued and the tray explains why and when time returns. If the child unlocks Windows again, the engine re-locks within 5 seconds.",
        "The child presses 'ask for more time'; the request becomes an `unlock_request` event; the parent approves; an `add_minutes` command arrives within seconds over the WebSocket (or at the next heartbeat) and the bonus pool grows.",
    ])
    d.add_heading("Scenario 3 - A blocked website", 3)
    numbered(d, [
        "The browser asks the Windows resolver, which is configured to use the agent's proxy on 127.0.0.1:53.",
        "The proxy decides 'block' (category social is off), answers with 127.0.0.1 / ::1 and queues a `blocked_domain` event with only the bare domain.",
        "The browser connects to the local block page, which says which group blocked the site and who set the rule; the tray also shows a notification.",
        "An allowed name takes the other branch: the proxy forwards to the upstream resolver (the ones that were configured before the agent took over) and caches the answer for its TTL.",
    ])
    d.add_heading("Scenario 4 - The server disappears", 3)
    numbered(d, [
        "Heartbeats fail; the agent shows an offline state and retries after 10, 20, 40, then every 60 seconds.",
        "Enforcement continues from the verified cached policy; events accumulate in the outbox with a stable batch id.",
        "When the server returns, the identical batch is re-sent; if the first response had been lost, the server answers `duplicate: true` and no event is stored twice.",
        "If the outage exceeds `offline_expiry_days`, enforcement is suspended with a visible notice until the next contact.",
    ])
    d.add_heading("Scenario 5 - A tampered policy", 3)
    para(d, "A child edits the cached policy file or a network attacker modifies a response. The HMAC no longer matches, so the agent refuses the policy, "
            "keeps the previous verified one, queues `tamper:policy_rejected` and the parent sees it. A policy with a lower version or for another child is "
            "refused for the same reason. These cases are covered by `test_tampered_policy_is_rejected_and_old_one_kept`, `test_policy_rollback_refused`, "
            "`test_policy_for_other_child_refused` and `test_stored_policy_modified_on_disk_is_refused_at_start`.")


def process(d):
    d.add_heading("Appendix D. Development process and phase summary", 1)
    para(d, "Work followed the plan's ten phases, contract first. Each phase's 'done when' criteria were turned into automated tests wherever possible.")
    table(d, ["Phase", "Deliverable", "Done-when evidence", "State"], [
        ["0 Setup and contracts", "`docs/protocol.md`, repository layout, golden vectors, data files", "Vectors checked by both suites", "Done"],
        ["1 Time engine", "`clock.py`, `screentime.py`, `schedule.py`", "3-minute quota test, schedule lock within 5 s, clock-back test", "Done in simulation; VM stopwatch and live clock test needed"],
        ["2 DNS and app control", "`dns/*`, `enforcer/app_control.py`, data lists", "50/20-domain acceptance, renamed-exe test", "Done on Linux; Windows run needed"],
        ["3 Service, tray, store", "`service.py`, `winplat.py`, `tray/*`, `store/*`", "Restart keeps usage; tray relaunch; ACL commands", "Logic done; Windows run needed"],
        ["4 Server core", "models, routers, services, dashboard", "Ownership, idempotent ingest, audit", f"Written; API tests {MARK} (first run)"],
        ["5 Sync protocol", "`sync/*`, heartbeat, commands, WebSocket", "Policy in 60 s, urgent in 5 s, offline replay, tampered policy", "Agent side tested; latency numbers need VM"],
        ["6 Dashboard", "templates, charts, requests, child view", "Template rendering tests; manual demo", "Written; browser run needed"],
        ["7 Hardening", "AES-GCM, ACLs, uninstall flow, threat model, privacy docs", "Threat model 14 rows; cross-account tests", "Docs done; cross-account tests not yet run"],
        ["8 Network testing", "tools, M1-M6", "Real numbers, screenshots", f"Tools and templates done; measurements {MARK}"],
        ["9 Packaging and docs", "installer scripts, README, this report, demo storyboard", "15-minute clean install", f"Written; clean-VM install {MARK}"],
    ], widths_cm=[2.9, 4.6, 4.6, 4.3], size=8.5)


def evidence(d):
    d.add_heading("Appendix E. Evidence to collect before submission", 1)
    table(d, ["Evidence", "How", "Saved as", "Done"], [
        ["Unit and integration test screenshots", "run the three suites (Appendix A / README)", "`tests/results/*.png`", MARK],
        ["3-minute quota test", "`python -m openguard_agent run --quota-minutes 3` or dashboard policy", "screenshot or short clip", MARK],
        ["Schedule lock within 5 s", "set the next 30-minute slot as blocked and time the lock", "stopwatch note", MARK],
        ["Usage counting accuracy (+/-30 s per hour)", "stopwatch vs tray over a real hour", "table in M4", MARK],
        ["Renamed notepad test", "hash rule, copy notepad to another name", "screenshot", MARK],
        ["50-domain and 20-education tests on Windows", "`tools/dns_acceptance.py`", "`docs/netreport/captures/`", MARK],
        ["nslookup and browser SafeSearch check", "`nslookup www.google.com`, browser results", "screenshot", MARK],
        ["Policy-in-60 s and urgent-in-5 s latency", "`tools/measure_latency.py`, command log", "`captures/latency_*`", MARK],
        ["Clock back 3 h", "`tools/clock_tamper_test.py --live`", "`captures/clock_tamper_live_*`", MARK],
        ["Bypass tests M3 (>= 7 techniques)", "procedures in M3", "`captures/m3_*.png`", MARK],
        ["Fault-tolerance runs M5", "three scenarios with stopwatch", "table in M5", MARK],
        ["Clean-VM install in 15 minutes", "follow README only; note undocumented steps", "time log", MARK],
        ["Secret grep and adult-content grep", "search the repository before submitting", "console screenshot", MARK],
        ["Demo video 5-7 minutes", "`demo/STORYBOARD.md`", "video file", MARK],
    ], widths_cm=[4.6, 5.4, 3.8, 2.6], size=8.5)


def test_catalogue(d):
    d.add_heading("Appendix F. Selected tests and what they prove", 1)
    table(d, ["Test", "File", "Proves"], [
        ["test_quota_3_minutes_locks_at_the_right_time", "test_screentime", "Quota arithmetic and lock moment"],
        ["test_sleep_gap_is_not_counted / test_idle_over_5_minutes_is_not_counted", "test_engine", "Only real use is counted"],
        ["test_clock_back_3_hours_is_detected_...", "test_clock", "Tamper detection; trusted time does not move back"],
        ["test_persisted_last_prevents_start_in_the_past", "test_clock", "Reboot cannot roll time back"],
        ["test_match_by_hash_even_when_renamed", "test_apps", "SHA-256 app control"],
        ["50-domain / 20-domain, subdomain and label-boundary tests", "test_dns", "Blocklist accuracy, no false positives"],
        ["test_tampered_policy_is_rejected_and_old_one_kept", "test_sync", "Signature enforcement over the wire"],
        ["test_forged_command_over_the_wire_is_ignored", "test_sync", "Command authenticity"],
        ["test_offline_events_replay_without_duplicates_even_if_the_response_is_lost", "test_sync", "Idempotent upload"],
        ["test_wrong_pin_refuses_connection_and_sends_nothing", "test_sync", "Certificate pinning"],
        ["test_device_revoked_unenrolls_and_stops_enforcing", "test_sync", "Revocation"],
        ["test_offline_fail_static_then_fail_open_then_recover", "test_engine", "Offline rule"],
        ["test_tray_is_relaunched_and_agent_self_stops_when_it_cannot_be_shown", "test_engine", "No hidden mode"],
        ["test_token_required_and_host_checked", "test_ipc", "Localhost IPC hardening"],
        ["test_every_event_the_agent_emits_is_accepted_by_the_server_schema", "test_contract_crosscheck", "Agent and server agree on the wire format"],
        ["test_idor_parent_b_cannot_touch_parent_a_child", "test_api_auth_security", "Cross-account access fails (not yet run)"],
        ["test_01 ... test_10", "test_end_to_end", "Real agent against the real server (not yet run)"],
    ], widths_cm=[7.2, 3.4, 5.8], size=8.5)


def deployment(d):
    d.add_heading("3.5 Deployment and installation", 2)
    para(d, "`scripts/install_service.ps1` (administrator PowerShell) performs the whole agent installation and is the part a lecturer runs on a clean VM:")
    numbered(d, [
        "Checks that the child account exists and is a **standard user** (it refuses an administrator account).",
        "Installs either the PyInstaller executables (`scripts/build_agent.ps1`) or, with `-ScriptMode`, runs the agent from Python (the documented fallback if PyInstaller and pywin32 do not cooperate).",
        "Copies the block lists to `%ProgramData%\\OpenGuardKids`, writes the configuration (managed user, tray command) and enrolls with the server using the pairing code and a pin or, for the lab only, trust-on-first-use.",
        "Locks down the data folder with ACLs (SYSTEM and Administrators only), registers the Windows service with automatic start and recovery actions (`sc failure ... restart/5000/restart/5000/restart/60000`).",
        "Adds the tray program to the all-users start-up key so the child always sees it, starts the service and waits until the agent reports ready.",
    ])
    para(d, "`uninstall_service.ps1` and the parent button in the tray window reverse these steps; `restore_dns.ps1` restores the adapters' original DNS if anything goes wrong. "
            "The server needs only Python and `pip install -r requirements.txt`, a lab certificate from `tools/gen_certs.py`, and `manage.py initdb/seed/run`.")
    d.add_heading("3.6 Dashboard pages", 2)
    table(d, ["Page", "Audience", "Content"], [
        ["Login / register / account", "parent", "Sign-in, 5-fail lockout message, optional TOTP set-up"],
        ["Overview", "parent", "All children, device status (online, state, remaining time, clock warning)"],
        ["Child page", "parent", "Devices, quick actions (lock, unlock, +15 min, pause, resume), command log with latencies, pairing, child login, delete all data"],
        ["Policy", "parent", "Quota, 7x48 schedule grid, presets and the default 6-11 profile, app rules, categories, domain rules, SafeSearch"],
        ["Reports", "parent, child", "Usage per day, top apps, domains, blocks, CSV export"],
        ["Requests", "parent", "Child's requests with approve/deny and an optional reply"],
        ["Audit", "parent, child", "Who changed which rule, when; rows marked visible are shown to the child"],
        ["Child home, 'What is recorded'", "child (read-only)", "Today's use, the same reports, the rule-change log and the plain-language privacy page"],
        ["Admin", "admin", "Run the retention purge; no access to child data"],
    ], widths_cm=[4, 2.6, 9.8], size=8.5, caption="Table 3.4 - Dashboard pages")


def defense_notes(d):
    d.add_heading("5.7 Design discussion: fail-static, fail-open and fail-closed", 2)
    para(d, "Three failure policies were considered for the case where the agent cannot reach the server.")
    table(d, ["Policy", "Behaviour", "Problem"], [
        ["Fail-closed", "Lock everything when the server is unreachable", "A parent's server outage, a school Wi-Fi block or a wrong cable locks the child out of homework; the system punishes the wrong party"],
        ["Fail-open at once", "Stop enforcing when the server is unreachable", "Unplugging the network cable would remove every rule - the most obvious bypass"],
        ["**Fail-static, then fail-open (chosen)**", "Keep enforcing the last verified policy for `offline_expiry_days` (default 14), then suspend with a visible notice", "A child waiting two weeks gains freedom, but the parent sees `offline_expired` events and the delay is long compared with a cable pull; the value is configurable (1-60)"],
    ], widths_cm=[3.4, 5.6, 7.4], size=8.5)
    para(d, "The same philosophy applies to the DNS proxy: if it crashes the watchdog restarts it, and if the restart fails the original DNS settings are "
            "restored so that the child still has internet access (fail-open for connectivity) while enforcement of time limits continues.")


def qa(d):
    d.add_heading("Appendix G. Questions to prepare for the oral defense", 1)
    table(d, ["Question", "Short answer (details in the report)"], [
        ["Why a DNS proxy and not an HTTP proxy or WFP?", "Sees only host names (privacy), handles subdomains, no TLS interception, moderate cost; limits (DoH, VPN, IP literals) are documented in M2 and M3"],
        ["How do you stop the child changing the clock?", "Monotonic trusted clock, 5 s tolerance, 200 ppm slew, server comparison each heartbeat, persisted last time; simulated and live tests (M6)"],
        ["Why HMAC and not public-key signatures?", "Simplicity and testability; residual risk is a stolen device key forging rules for that device; Ed25519 is the future-work answer"],
        ["What happens when the server is down for a month?", "Enforced for 14 days (configurable), then fail-open with a notice and a recorded event; resumes at the next contact"],
        ["Can the child kill the service?", "A standard user cannot stop a SYSTEM service; an admin can - the child must be a standard user and the installer enforces it; recovery actions restart the service (M5)"],
        ["Could this be used as stalkerware?", "Design makes it unsuitable: no hidden mode, consent on the monitored PC, seven coarse fields, child sees everything, self-stop without the tray; code can still be forked (threat model T5)"],
        ["How do you avoid duplicate events after a lost response?", "Stable `batch_id` assigned once and re-sent unchanged; the server stores each id once"],
        ["What is not tested?", "See section 7.4 and docs/AI_USAGE.md: the web stack's first run, all Windows-specific code, scripts and measurements"],
        ["How is an IDOR prevented?", "One ownership helper in every query; foreign rows give 404; tests with two parents (written, to be run)"],
        ["What does the agent send about a DNS query?", "Only a bare domain in a `domain_query` event (switchable off); no URL, no path, no client data; exempt helplines are never logged"],
    ], widths_cm=[5.6, 10.8], size=8.5)
