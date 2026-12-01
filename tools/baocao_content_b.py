"""BaoCao.docx content, part B: algorithms, security/privacy, testing, network summary, limits, team, AI statement, appendices."""
from baocao_lib import MARK, bullets, code, figure, page_break, para, table


def algorithms(d, assets):
    d.add_heading("5. Key algorithms", 1)
    d.add_heading("5.1 Usage counting", 2)
    para(d, "The engine ticks once per second (`TICK_SECONDS = 1`). A tick adds its elapsed monotonic time to today's usage only if all of the "
            "following hold: the session belongs to a managed user, it is active (not disconnected), the screen is unlocked, and the last input "
            "was at most 300 s ago (`IDLE_LIMIT_SECONDS`). A gap longer than 5 s between ticks (sleep, hibernate, suspend) is never counted "
            "(`MAX_TICK_DELTA`). The service reads session, lock and idle state itself through the WTS APIs; the tray's reports are not trusted.")
    para(d, "**Worked example.** Weekday quota 60 min, parent adds 15 min: quota = 75 min = 4500 s. After 3900 s of counted use the remaining time is 600 s "
            "and the 10-minute warning fires; at 4440 s (60 s left) the 1-minute warning, which is also the grace period, fires; at 4500 s the session is "
            "locked. If the child unlocks Windows manually the engine re-locks it (at most once every 5 s, `RELOCK_MIN_INTERVAL`). The tests "
            "`test_quota_3_minutes_locks_at_the_right_time` and `test_lock_happens_within_2_seconds_of_the_deadline` check this arithmetic, and "
            "`test_counting_error_is_far_below_30_seconds_per_hour` compares counted and true time over a simulated hour.")
    d.add_heading("5.2 Decision order", 2)
    para(d, "Every tick `UsageTracker.evaluate` returns a Decision: *locked_parent* > *paused* > *locked_schedule* (outside an allowed 30-minute "
            "slot of the 7x48 grid, evaluated in the policy time zone) > *locked_quota* > *ok* with the remaining seconds and what limits them "
            "(quota or the next blocked slot). Warnings are marked per day so that each of 10/5/1 minutes fires once, and stale marks are skipped so a "
            "short quota does not produce a misleading '5 minutes' message.")
    d.add_heading("5.3 Trusted clock", 2)
    code(d, "trusted_now = anchor_wall + (monotonic_now - anchor_mono)\n"
            "drift       = os_wall - trusted_now\n"
            "|drift| <= 5 s    -> follow the OS clock by at most 200 ppm (0.2 s per 1000 s)\n"
            "|drift| >  5 s    -> suspect = true, tamper event clock_backward / clock_forward\n"
            "heartbeat: |server_time + rtt/2 - trusted_now| > 120 s -> tamper event + re-anchor to server\n"
            "start:     anchor_wall = max(os_wall, persisted_last)   # reboot cannot move time back")
    para(d, "Quota and schedule use `trusted_now`, so setting the clock back does not add time and setting it forward does not start a new "
            "day. A simulation with the real classes shows: clock set back 3 h - remaining time 3480 s before and 3470 s after (not increased), event "
            "`clock_backward` 10800 s; forward 1 day - no day reset; creeping clock (+4 s per second) - detected after 2 s; a 2 s step is tolerated. "
            "These are simulation results on Linux; the Windows VM run is in the network report (M6).")
    figure(d, assets / "m6_trusted_clock.png", 13.5, "Figure 5.1 - Trusted clock versus the OS clock in a simulated 3-hour set-back")
    d.add_heading("5.4 DNS decision and proxy", 2)
    para(d, "The proxy is a hand-written RFC 1035 implementation (UDP and TCP, compression pointers, EDNS passthrough, TTL cache). For each query it "
            "applies, in order: not-a-query/unsupported -> relay unchanged; not enforcing -> forward; exempt list -> forward, never logged; "
            "DoH canary or known DoH endpoint -> NXDOMAIN; blocklist decision (longest suffix, allow wins ties, then category) -> sinkhole "
            "(127.0.0.1 / ::1, HTTPS/SVCB answered empty) and a `blocked_domain` event; SafeSearch names -> CNAME to the enforcing host; otherwise forward "
            "and cache. Label boundaries are respected: `facebook.com` blocks `a.b.facebook.com` but not `notfacebook.com`. A local HTTP block page "
            "tells the child which group blocked the site and who set the rule. An acceptance run against the proxy on Linux gave 50 of 50 blocked test "
            "domains, 0 of 20 education domains blocked, subdomains blocked and the DoH canary answered NXDOMAIN.")
    figure(d, assets / "m1_decision_pipeline.png", 13.5, "Figure 5.2 - Order of checks in the DNS proxy (drawn from the code)")
    d.add_heading("5.5 Application control", 2)
    para(d, "The controller lists processes (psutil), hashes each executable with SHA-256 (cached by path and modification time) and matches rules: "
            "allow by hash or name, then block, then group budgets. A blocked process is terminated and the child receives a message that names "
            "the rule; protected system processes and unmanaged users are never touched. Because matching is by hash, renaming `notepad.exe` to "
            "another name does not help (`test_match_by_hash_even_when_renamed`).")


def security(d):
    d.add_heading("6. Security and privacy", 1)
    para(d, "The full analysis is in `docs/THREATMODEL.md` (14 STRIDE rows including 'the child as attacker' and 'misuse as stalkerware', plus an ASVS "
            "checklist) and `docs/PRIVACY.md` (field-by-field table). This chapter lists the controls and the evidence behind each.")
    table(d, ["Control", "Implementation", "Evidence"], [
        ["Signed, versioned policy", "HMAC-SHA256 over canonical JSON, per-device key; rollback and wrong-child refusal", "golden vectors (both suites); `test_policy_rollback_refused`, `test_tampered_policy_rejected_and_previous_kept`"],
        ["Signed, expiring commands", "7 signed fields, 5-minute expiry, persisted replay ids", "`test_bad_signature_expired_wrong_device_and_replay_rejected`"],
        ["TLS pinning", "sha256 of the DER certificate; plain HTTP refused unless the dev flag is set", "`test_wrong_pin_refuses_connection_and_sends_nothing`, `test_plain_http_refused_unless_dev_flag`"],
        ["Secrets at rest", "AES-GCM with AAD = field name; DPAPI machine key on the agent; tokens and codes stored as hashes", "`test_aes_gcm_seal_roundtrip_aad_and_tamper`, `test_secrets_are_encrypted_in_the_database`"],
        ["Authentication", "Argon2id (scrypt fallback), min 10 characters, 5-fail 15-minute lockout, optional TOTP", "`test_lockout_after_five_failures_for_fifteen_minutes`; API tests not yet run"],
        ["Sessions and CSRF", "Server-side sessions (id = SHA-256 of cookie), HttpOnly/Secure/SameSite=Lax, CSRF token + Origin check", "`test_csrf_and_origin_checks`; API tests not yet run"],
        ["Access control", "One ownership helper; foreign rows give 404; child login read-only; admin owns no children", "`test_idor_...`, e2e `test_08` - written, not yet run"],
        ["Rate limiting", "Sliding window per IP and endpoint; IPC and uninstall limits", "`test_rate_limiter_sliding_window`, `test_uninstall_is_rate_limited_...`"],
        ["Local hardening", "ACLs by SID on `%ProgramData%`, standard-user child, service recovery, tray relaunch", "command construction tested; effect needs Windows VM"],
        ["Transparency", "Start-up notice, tray window, block reasons, rule-change log, child-visible audit, self-stop if the tray cannot be shown", "`test_startup_notification_nt1`, `test_tray_is_relaunched_and_agent_self_stops_when_it_cannot_be_shown`"],
        ["Minimal data", "Seven event fields; URLs stripped; exempt helplines never logged; 90-day purge; delete-all", "`test_outbox_rows_are_exactly_the_schema`, `test_domain_events_deduplicated_and_never_urls`, cross-check test"],
    ], widths_cm=[3.2, 7, 6.2], size=8.5, caption="Table 6.1 - Controls and evidence")
    d.add_heading("6.1 Child as attacker", 2)
    para(d, "A child with a standard account cannot stop a SYSTEM service or edit ACL-protected files; killing the tray causes a relaunch; editing the "
            "cached policy is detected by the HMAC; changing the clock is detected and does not help. A child **can** attempt to bypass DNS filtering "
            "(own DNS, DoH, VPN) - the agent detects adapter changes and blocks known DoH endpoints but cannot prevent every route - and a child who "
            "can boot another operating system, use Safe Mode or obtain administrator rights defeats any user-space tool. We state this rather than hide it.")
    d.add_heading("6.2 Misuse as stalkerware", 2)
    para(d, "The product is made unsuitable for covert use: there is no hidden mode, pairing happens on the monitored PC (consent is audited), only "
            "coarse data is collected, and the monitored person sees everything the parent sees. Open source code can be forked, which cannot be "
            "prevented; the lawful-use statement and the design choices are the mitigation.")
    d.add_heading("6.3 Privacy", 2)
    para(d, "`PRIVACY.md` lists every stored field with purpose, retention and viewers and was written from the actual models; `PRIVACY_kids.md` "
            "repeats it in child-level language and matches the text in `tray/strings.py` and the dashboard partial. Activity data is purged after 90 days; "
            "the audit trail is kept 365 days; the parent can delete all of a child's data, which also wipes the agent's local cache by a signed command.")


def testing(d):
    d.add_heading("7. Testing", 1)
    d.add_heading("7.1 Strategy", 2)
    para(d, "Logic that does not depend on Windows or a web framework is implemented as plain Python and tested directly with a fake clock and a fake "
            "platform. The agent's sync client is tested against a protocol-faithful fake TLS server with real certificate pinning. The two sides of "
            "the wire are tied together by golden HMAC vectors and a cross-check test. A set of live end-to-end tests starts the real server and runs the "
            "real agent code against it.")
    d.add_heading("7.2 Results recorded in the build environment", 2)
    table(d, ["Suite", "Files", "Tests", "Result"], [
        ["Agent (`agent/tests`)", "11", "132", "132 passed"],
        ["Server core (`server/tests`: logic, schemas, security, signing/crypto, template rendering)", "5", "64", "64 passed"],
        ["Server API (`test_api_*`, migration parity)", "4", "about 30", "skipped - FastAPI/SQLAlchemy not installable in the build environment"],
        ["Contract cross-check (`tests/integration/test_contract_crosscheck.py`)", "1", "10", "10 passed"],
        ["Live end-to-end (`tests/integration/test_end_to_end.py`)", "1", "10", "skipped (needs FastAPI, SQLAlchemy, uvicorn, httpx); not yet run"],
    ], widths_cm=[8.2, 1.4, 1.8, 5], size=9, caption="Table 7.1 - Test counts (unit >= 15 and integration >= 5 are met by tests that ran)")
    table(d, ["Agent test file", "Tests", "Covers"], [
        ["test_clock.py", "7", "tamper detection, slew, server re-anchor, reboot rollback"],
        ["test_screentime.py", "12", "quota, warnings, idle/lock/sleep, schedule"],
        ["test_engine.py", "29", "commands, policy accept/rollback, offline rule, tray watchdog, clock tamper, restart"],
        ["test_dns.py", "18", "codec, blocklist, subdomains, SafeSearch, DoH, TCP, cache, block page"],
        ["test_apps.py", "7", "hash match, renamed exe, budgets, protected processes"],
        ["test_store.py", "11", "sealed secrets, outbox batches, persistence, wipe, ACL commands"],
        ["test_sync.py", "18", "enroll, pinning, token refresh, replay, offline replay, revoke, uninstall"],
        ["test_events.py / test_ipc.py / test_runtime.py / test_tray_viewmodel.py", "12 / 7 / 4 / 7", "schema, IPC security, runtime smoke, child texts"],
    ], widths_cm=[7, 2.5, 6.9], size=8.5, caption="Table 7.2 - Agent tests")
    d.add_heading("7.3 Bugs found by testing", 2)
    bullets(d, [
        "A 3-minute quota produced a misleading '5 minutes left' warning - fixed by skipping stale warning marks.",
        "The proxy's TCP path failed when the upstream spoke UDP only - added a TCP-to-UDP fallback.",
        "An empty-day usage row was persisted before the first tick - the store now skips it.",
        "The first draft of the cross-check test used a wrong app-rule shape; running it showed that the two implementations already agreed with the protocol.",
    ])
    d.add_heading("7.4 What was not run, and what the students must run", 2)
    para(d, "The server's HTTP layer (FastAPI, SQLAlchemy, Alembic), the end-to-end tests, all Windows-specific code, the PowerShell scripts, the PyInstaller "
            "build and the dashboard in a browser were written but could not be executed in the build environment. The students must run them, fix what "
            "breaks and save screenshots into `tests/results/`.")
    code(d, "cd agent  && pip install -r requirements.txt -r requirements-dev.txt && python -m pytest -q\n"
            "cd ..\\server && pip install -r requirements.txt -r requirements-dev.txt && python -m pytest -q\n"
            "cd .. && python -m pytest tests\\integration -v")
    d.add_heading("7.5 Manual test plan on the Windows VM", 2)
    para(d, "Automated tests cover logic; these manual checks cover the Windows behaviour that could not be executed in the build environment.")
    table(d, ["Check", "Steps", "Expected result"], [
        ["Install", "Run `setup_test_vm.ps1`, then `install_service.ps1` as administrator", "Service `OpenGuardKids` running; start-up notice and tray window appear at the child's next sign-in; dashboard shows the device online within 60 s"],
        ["Child is standard user", "`Get-LocalGroupMember Administrators`", "Child account absent; installer refuses an admin child"],
        ["ACLs", "`icacls \"$env:ProgramData\\OpenGuardKids\"` as the child, then try to open `agent.db`", "Access denied for the child"],
        ["Quota lock", "Set a 3-minute quota; use the PC", "Warnings, then lock with a reason; unlocking Windows re-locks within 5 s"],
        ["Idle and sleep", "Leave the PC idle 6 min; put it to sleep", "Idle and sleep time not counted"],
        ["App block", "Hash rule for notepad; copy it to another name and run", "Process terminated, explanation shown"],
        ["DNS block and SafeSearch", "Open a blocked category site; `nslookup www.google.com`", "Block page with reason; CNAME to the SafeSearch host"],
        ["DNS recovery", "Stop the proxy process or run `restore_dns.ps1`", "Watchdog restarts it; the adapters' DNS is restored if not"],
        ["Tray kill", "End the tray task", "Relaunched; enforcement uninterrupted"],
        ["Service kill", "`Stop-Process` on the service python as admin", "SCM restarts the service; `service_killed` recorded"],
        ["Clock tamper", "`clock_tamper_test.py --live --yes-this-is-my-test-machine`", "Remaining time not increased; `clock_backward` event"],
        ["Uninstall", "Parent button in the tray window; wrong then right password", "Wrong refused; right one logs an audit row and removes the service; DNS restored"],
    ], widths_cm=[2.8, 6.4, 7.2], size=8.5, caption="Table 7.4 - Manual test plan")
    table(d, ["Suite", "Command run on the student machine", "Passed / failed / skipped", "Screenshot"], [
        ["Agent", "`python -m pytest -q` in agent/", MARK, f"tests/results/agent.png {MARK}"],
        ["Server", "`python -m pytest -q` in server/", MARK, f"tests/results/server.png {MARK}"],
        ["Integration", "`python -m pytest tests\\integration -v`", MARK, f"tests/results/integration.png {MARK}"],
    ], widths_cm=[2.6, 6.2, 3.8, 3.8], size=9, caption="Table 7.3 - TEST RUN ON STUDENT MACHINE")


def network(d):
    d.add_heading("8. Network evaluation (summary)", 1)
    para(d, "The full technical network report (sections M1 to M6, with diagrams, procedures and result tables) is the separate file "
            "`BaoCaoKyThuatMang.pdf`, built from `docs/netreport/`. This chapter summarises it.")
    table(d, ["Section", "Content", "State"], [
        ["M1 Packet flow", "Browser -> stub resolver -> agent proxy -> decision -> upstream or sinkhole; allowed vs blocked; real loopback transcript and pcap from the sandbox", f"Analysis + loopback demo done; Windows Wireshark capture {MARK}"],
        ["M2 Blocking methods", "hosts file vs DNS proxy vs HTTP(S) proxy vs WFP on 5 criteria; choice of DNS proxy", "Analysis done"],
        ["M3 Bypass analysis", "11 techniques with countermeasure, residual risk and a test procedure", f"Procedures done; results {MARK}"],
        ["M4 Performance", "CPU/RAM idle and load, DNS latency p50/p95 with/without agent, dashboard-to-agent latency, >= 30 samples each", f"Tools and method done; numbers {MARK}"],
        ["M5 Fault tolerance", "Network down, server down, agent killed: expected behaviour from code and tests", f"Expected done; actual and recovery times {MARK}"],
        ["M6 Time sync", "Monotonic trusted clock, thresholds, simulation results", f"Simulation done; Windows live run {MARK}"],
    ], widths_cm=[3.2, 8.2, 5], size=8.5)
    d.add_heading("8.1 Measured results", 2)
    para(d, f"Measured numbers are deliberately not reproduced here because they must come from the students' VM: {MARK}. The table is filled from "
            "the files written by the tools in `docs/netreport/captures/`.")
    table(d, ["Metric", "Without agent", "With agent", "Method / tool"], [
        ["DNS latency p50 (cold)", MARK, MARK, "`tools/dns_latency.py`, 50 queries"],
        ["DNS latency p95 (cold)", MARK, MARK, "`tools/dns_latency.py`"],
        ["DNS latency p50 (warm, cached)", MARK, MARK, "`tools/dns_latency.py`"],
        ["Blocked-name answer time p50", "n/a", MARK, "`tools/dns_latency.py`"],
        ["Agent CPU % idle / under DNS load", "n/a", f"{MARK} / {MARK}", "`tools/measure_perf.py`, 30 samples"],
        ["Agent RSS MiB idle / under load", "n/a", f"{MARK} / {MARK}", "`tools/measure_perf.py`"],
        ["Dashboard-to-agent: policy (s) p50 / p95", "n/a", f"{MARK} / {MARK}", "`tools/measure_latency.py --mode policy`"],
        ["Dashboard-to-agent: urgent command (s) p50 / p95", "n/a", f"{MARK} / {MARK}", "`tools/measure_latency.py --mode command`"],
    ], widths_cm=[5.2, 3, 3.6, 4.6], size=8.5, caption="Table 8.1 - Performance summary")


def limits(d):
    d.add_heading("9. Limitations and future work", 1)
    bullets(d, [
        "**DNS-only filtering** is bypassable by DoH inside a browser with a custom resolver, a VPN or proxy, or an IP literal. The agent detects adapter changes and blocks known DoH endpoints; a WFP filter could close more routes.",
        "**Symmetric HMAC** means a compromised device key lets someone forge rules for that device. Public-key signatures (Ed25519) would remove this.",
        "**Physical access:** Safe Mode, booting from USB, a second OS or an administrator account defeat any software control.",
        "**Offline fail-open** after `offline_expiry_days` is a policy choice with a visible notice, not a guarantee.",
        "**At-rest encryption of activity data** relies on disk encryption; only secrets are sealed field by field.",
        "**Audit log** has no hash chain; an operator with file access could alter it.",
        "**Not validated on Windows yet:** session locking, DPAPI, ACLs, service recovery, DNS reconfiguration, PyInstaller build - the first VM run will reveal fixes.",
        "Future work: signed installers, a proper CA certificate flow, WFP-based enforcement, mobile companion, localisation of child texts (Vietnamese), breach-password check.",
    ])


def team(d):
    d.add_heading("10. Team split and contributions", 1)
    para(d, "The plan assigns Student A everything on the child's PC (agent, DNS, app control, tray, performance and bypass testing) and Student B the "
            "server, dashboard, database and most documents; both write tests for their own parts and review each other's work.")
    table(d, ["Work package", "Owner (plan)", "Student A %", "Student B %", "Notes"], [
        ["Phase 0 setup, contracts", "A", MARK, MARK, MARK],
        ["Phase 1 time engine, clock", "A", MARK, MARK, MARK],
        ["Phase 2 DNS proxy, app control", "A", MARK, MARK, MARK],
        ["Phase 3 service, tray, local store", "A", MARK, MARK, MARK],
        ["Phase 4 server core", "B", MARK, MARK, MARK],
        ["Phase 5 sync protocol", "A + B", MARK, MARK, MARK],
        ["Phase 6 dashboard", "B", MARK, MARK, MARK],
        ["Phase 7 security, privacy, threat model", "A + B", MARK, MARK, MARK],
        ["Phase 8 network testing (M1-M6)", "A (B assists)", MARK, MARK, MARK],
        ["Phase 9 packaging, documents, demo", "A + B", MARK, MARK, MARK],
        ["**Total**", "", MARK, MARK, "must add up to 100% across both students"],
    ], widths_cm=[5.6, 2.6, 2.2, 2.2, 3.8], size=9, caption="Table 10.1 - Contribution split (to be agreed and signed by both students)")
    para(d, f"Signatures: Student A {MARK}    Student B {MARK}")


def ai_statement(d):
    d.add_heading("11. Statement on AI assistance", 1)
    para(d, "An AI model (Claude, Anthropic) generated most of the code, tests and draft documents from the project plan inside a Linux sandbox. "
            "`docs/AI_USAGE.md` lists what the AI did, what was verified (agent 132 tests, server core 64 tests, 10 cross-check tests, a runtime smoke "
            "test, a DNS loopback demonstration, a clock-tamper simulation) and what was **not** verified (the web stack, all Windows-specific code, "
            "scripts, browser behaviour, every network measurement). The students are responsible for running, understanding and defending the work.")


def appendix(d):
    d.add_heading("Appendix A. How to run", 1)
    para(d, "See `README.md` for the 15-minute install. In short:")
    code(d, "# server\n"
            "cd server && py -3.11 -m venv .venv && .venv\\Scripts\\Activate.ps1 && pip install -r requirements.txt\n"
            "cd .. && py tools\\gen_certs.py            # prints the certificate PIN\n"
            "cd server && python -m openguard_server.manage initdb && python -m openguard_server.manage seed\n"
            "python -m openguard_server.manage run --host 0.0.0.0 --port 8443\n"
            "\n"
            "# agent (administrator PowerShell on the child's VM)\n"
            ".\\scripts\\setup_test_vm.ps1 -ChildUser kid1\n"
            ".\\scripts\\install_service.ps1 -ChildUser kid1 -Server https://<ip>:8443 -Code ABCD-2345 -ServerPin sha256:<pin> -ScriptMode")
    para(d, "Demo logins are generated by `manage seed` and printed once; none is stored in the repository.")
    d.add_heading("Appendix B. Repository layout", 1)
    table(d, ["Path", "Content"], [
        ["`agent/`", "Windows agent package, entry points, tests"], ["`server/`", "FastAPI server, Alembic migrations, tests"],
        ["`dashboard/`", "Jinja2 templates, CSS, HTMX glue"], ["`data/`", "categories.csv (276 entries), default profile, exempt domains, DoH list, test sets"],
        ["`scripts/`", "PowerShell installers and helpers"], ["`tools/`", "Measurement tools, certificate generator, report builders"],
        ["`tests/`", "Integration tests, signing vectors, results/ for screenshots"], ["`docs/`", "protocol, threat model, privacy, AI usage, network report"],
        ["`demo/`", "Demo video storyboard"],
    ], widths_cm=[3.6, 12.8], size=9)
    d.add_heading("Appendix C. Glossary", 1)
    table(d, ["Term", "Meaning"], [
        ["Agent", "Windows service and tray program that enforce the rules on the child's PC"],
        ["Fail-static / fail-open", "Keep enforcing the last good rules / stop enforcing"],
        ["Sinkhole", "Answering a blocked name with a local address so the browser reaches the block page"],
        ["Monotonic clock", "A timer that only moves forward and cannot be set by the user"],
        ["HMAC", "Keyed hash used to authenticate policies and commands"],
        ["Idempotent upload", "Re-sending the same batch cannot create duplicates"],
        ["STRIDE / ASVS", "Threat categories (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation) / OWASP Application Security Verification Standard"],
        ["DoH / DoT", "DNS over HTTPS / over TLS - encrypted DNS that can bypass a local DNS filter"],
        ["WFP", "Windows Filtering Platform - kernel packet filtering API"],
    ], widths_cm=[4, 12.4], size=9)
