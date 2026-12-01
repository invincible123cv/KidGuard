"""BaoCao.docx content, part A: cover, introduction, requirements coverage, architecture, protocol."""
from baocao_lib import MARK, bullets, code, figure, numbered, page_break, para, table, toc
from docx.shared import Pt


def cover(d):
    for _ in range(5):
        para(d, "", after=12)
    para(d, "OpenGuard Kids", bold=True, size=34, align="center", after=4)
    para(d, "A transparent parental screen-time control system for Windows", size=16, align="center", after=30)
    para(d, "Project report", bold=True, size=14, align="center", after=18)
    table(d, ["Item", "Value"], [
        ["Course", "Computer Networks"],
        ["Team", "Team of 2"],
        ["Student A (agent, DNS, app control, network testing)", f"[STUDENT A NAME / ID] {MARK}"],
        ["Student B (server, dashboard, database, documents)", f"[STUDENT B NAME / ID] {MARK}"],
        ["Lecturer", f"[LECTURER] {MARK}"],
        ["Submission date", f"[DATE] {MARK}"],
    ], widths_cm=[7.5, 8.5], size=10)
    para(d, "Stack: Python 3.11+, FastAPI, Uvicorn, SQLite + SQLAlchemy, pywin32, psutil, Jinja2 + HTMX.", align="center", size=10)
    para(d, f"Yellow text marked {MARK} is a value, name or result that the students must supply from their own Windows VM tests.",
         italic=True, align="center", size=9)
    page_break(d)
    d.add_heading("Table of contents", 1)
    toc(d)
    page_break(d)


def introduction(d):
    d.add_heading("1. Introduction", 1)
    d.add_heading("1.1 Problem and goal", 2)
    para(d, "Parents of young children need a way to limit screen time and block unsuitable content on a Windows computer. Most commercial tools "
            "are opaque: they run hidden, collect more than they need and give the child no way to understand the rules. OpenGuard Kids is a "
            "parental-control system designed around the opposite principle: **the child is always told what is enforced, what is recorded and why**.")
    para(d, "The parent sets rules on a web dashboard. A small agent on the child's computer enforces them: a daily time quota, a weekly "
            "schedule, application control by file hash, and website filtering through a local DNS proxy. The agent and the server exchange "
            "signed, versioned policies and a small set of privacy-minimal events.")
    d.add_heading("1.2 Scope", 2)
    table(d, ["In scope", "Out of scope (and why)"], [
        ["Daily quota (weekday/weekend), 7x48 weekly schedule, warnings, remote lock/unlock/add time/pause", "Mobile apps and other operating systems (course scope: Windows)"],
        ["App control by SHA-256 and by name; per-group time budgets", "Content inspection of web pages, HTTPS interception (privacy rules, cost)"],
        ["Local DNS proxy with 6 categories, subdomain matching, SafeSearch, DoH canary", "Preventing a determined, privileged child from removing the software (not possible in user space; documented)"],
        ["Versioned signed policy, commands, idempotent event upload, offline operation", "Location tracking, keystroke or screen capture, camera/microphone (forbidden by the plan)"],
        ["Dashboard for parent and read-only view for the child, audit log, 90-day retention", "Multi-tenant hosting at scale"],
    ], widths_cm=[8.2, 8.2])
    d.add_heading("1.3 Statement of lawful and ethical use", 2)
    para(d, "OpenGuard Kids is intended only for a parent or legal guardian supervising their own minor child, **with the child informed**. "
            "There is deliberately no hidden mode: a start-up notification and a visible tray window are always shown, and if the tray cannot be "
            "displayed the agent stops enforcing instead of running invisibly. No keystrokes, screenshots, full URLs, page content, camera or "
            "microphone data are collected, and nothing is shared with third parties. Installing it on another adult's computer without "
            "their knowledge may be unlawful. Bypass tests were performed only on the students' own virtual machines.")
    d.add_heading("1.4 Design principles", 2)
    bullets(d, [
        "**Transparency first** - every block has a reason screen; the child sees the same reports and the rule-change log.",
        "**Data minimisation** - an event has exactly seven fields; subjects are bare app names or domains.",
        "**Contract first** - `docs/protocol.md` is the binding specification; both sides test against shared golden vectors.",
        "**Fail-static, then fail-open** - cutting the network does not free the child, but a vanished server cannot strand the child forever.",
        "**Honesty about limits** - DNS filtering is not a wall; the report states what is detected and what is not.",
    ])


REQS = [
    # requirement, phase, where, evidence, status
    ["Daily quota, weekday/weekend", "1", "`screentime.py`, `policy.py`", "`test_quota_3_minutes_locks_at_the_right_time`", "Implemented + tested (Linux)"],
    ["7x48 weekly schedule, lock in 5 s", "1", "`schedule.py`, `screentime.py`", "`test_outside_allowed_slot_locks_within_5_seconds`", "Implemented + tested (Linux)"],
    ["Real usage counting, +/-30 s per hour", "1", "`screentime.py` (idle, lock, sleep gaps)", "`test_counting_error_is_far_below_30_seconds_per_hour` (simulated time); stopwatch comparison on VM", "Tested (Linux); VM stopwatch evidence needed"],
    ["Warnings 10/5/1 min with 60 s grace", "1", "`screentime.py` `_warnings`", "`test_screentime.py` (12 tests)", "Implemented + tested (Linux)"],
    ["Anti clock tampering", "1, 8 (M6)", "`clock.py`, `engine.py`", "`test_clock.py` (7), `tools/clock_tamper_test.py` simulation; live run on VM", "Tested (simulation); VM evidence needed"],
    ["App control by SHA-256", "2", "`enforcer/app_control.py`", "`test_match_by_hash_even_when_renamed`", "Logic tested; real process kill needs Windows VM"],
    ["Kill process and show reason", "2, 3", "`app_control.py`, `engine.notify`", "`test_blocked_process_is_terminated_and_explained` (fake platform)", "Logic tested; Windows VM needed"],
    ["Local DNS proxy with subdomains", "2", "`dns/proxy.py`, `dns/blocklist.py`", "`test_dns.py` (18); `tools/dns_acceptance.py` 50/50 blocked, 0/20 false positives (loopback, Linux)", "Implemented + tested (Linux)"],
    ["6-category classification, 200+ entries", "2", "`data/categories.csv`", "276 entries: education 59, entertainment 45, games 55, social 42, age-inappropriate 31 (gambling + `.example` placeholders), uncategorised 44", "Done"],
    ["SafeSearch enforcement", "2", "`dns/safesearch.py`", "`test_dns.py`; loopback demo; browser check on VM", "Tested (Linux); VM check needed"],
    ["Event schema, minimal fields", "0, 3, 4", "`events.py`, `schemas_core.Event`", "`test_events.py` (12), `test_contract_crosscheck.py`", "Implemented + tested (Linux)"],
    ["Parent dashboard charts and requests", "6", "`dashboard/templates`, `routers/dashboard.py`", "`test_templates_render.py` (18); API/browser run needed", "Written; templates render-tested; API and browser not yet run"],
    ["Child view of same reports", "6", "`child_home.html`, `what_is_recorded.html`", "same as above; read-only child login in API tests", "Written; not yet run in a browser"],
    ["90-day retention and delete-all", "4, 7", "`services/retention.py`, `Store.wipe_cache`", "`test_retention_job_...`, `test_delete_all_data_...` (API tests), `test_wipe_cache_...` (agent)", "Agent side tested; server side written, not yet run"],
    ["1 parent : n children : m devices", "4", "`models.py`", "API tests", "Written, not yet run"],
    ["Policy in 60 s, urgent in 5 s", "5", "`sync/client.py`, `sync/ws.py`, `commands`", "Agent sync tests pass against a fake TLS server; latency log + `tools/measure_latency.py`; e2e `test_09`", "Protocol tested; latency numbers need VM"],
    ["Versioned, signed policy", "4, 5", "`signing.py`, `policy.py`", "golden vectors in both suites; `test_tampered_policy_is_rejected_and_old_one_kept`", "Implemented + tested (Linux)"],
    ["Audit log visible to child", "4, 6", "`services/audit.py`", "API tests", "Written, not yet run"],
    ["Auth, sessions, CSRF, TLS pinning", "4, 5, 7", "`security.py`, `routers/auth.py`, `sync/pinning.py`", "`test_core_security.py` (9), `test_wrong_pin_refuses_connection_and_sends_nothing`; API tests", "Core + pinning tested; HTTP layer not yet run"],
    ["AES-GCM, DPAPI/env key", "7", "`crypto.py`, `agent/secure.py`", "`test_aes_gcm_seal_roundtrip_aad_and_tamper`, `test_secret_box_roundtrip_and_aad_binding`", "AES-GCM tested; DPAPI needs Windows"],
    ["RBAC and IDOR protection", "4, 7", "`services/access.py`", "`test_idor_parent_b_cannot_touch_parent_a_child`, e2e `test_08`", "Written, not yet run"],
    ["STRIDE 8+ threats incl. child and stalkerware", "7", "`docs/THREATMODEL.md`", "14 threats + ASVS checklist", "Done"],
    ["Network report M1-M6", "8", "`docs/netreport/`, `BaoCaoKyThuatMang.pdf`", "M1/M2/M6 analysis + simulation; M3-M5 results", f"Drafted; measurements {MARK}"],
    ["15 unit + 5 integration tests", "All", "`agent/tests`, `server/tests`, `tests/integration`", "132 + 64 unit/core tests, 10 contract cross-checks pass; 10 live-server tests written", "Counts met; screenshots needed"],
]


def requirements(d):
    d.add_heading("2. Requirements coverage", 1)
    para(d, "The table follows Appendix A of the project plan. The status column is deliberately strict: **tested** means an automated "
            "test ran and passed in the Linux build environment; code that touches Windows, the web stack or a browser is listed as "
            "needing the Windows VM or a first run. No requirement is marked done on the strength of code that was never executed.")
    table(d, ["Requirement (must-have)", "Phase", "Where implemented", "Evidence", "Status"],
          REQS, widths_cm=[3.6, 1.1, 3.6, 4.6, 3.3], size=8, caption="Table 2.1 - Requirement coverage (plan Appendix A)")
    para(d, "Legend: *Implemented + tested (Linux)* = automated tests ran and passed; *needs Windows VM* = Windows-only behaviour written "
            "but not yet executed; *not yet run* = code and tests written, waiting for the first run with the server dependencies installed.", size=9)
    d.add_heading("2.1 Repository size", 2)
    table(d, ["Component", "Approx. lines"], [
        ["Agent package (`agent/openguard_agent`)", "4,900"],
        ["Server package (`server/openguard_server`)", "4,400"],
        ["Dashboard templates, CSS, JS", "800"],
        ["Tests (agent 1,700 + server 1,200 + integration 600)", "3,500"],
    ], widths_cm=[10, 4], size=9, caption="Table 2.2 - Lines of code (counted at packaging time)")


def architecture(d, assets):
    d.add_heading("3. Architecture", 1)
    d.add_heading("3.1 Overview", 2)
    para(d, "The system has three deployable parts. The **agent** runs on the child's PC as a Windows service (SYSTEM) with a separate "
            "visible tray program in the child's session. The **server** (FastAPI + SQLite) holds accounts, versioned policies, commands, "
            "events and the audit log, and serves the **dashboard**. They communicate over HTTPS with a pinned certificate; an optional "
            "WebSocket gives near-instant delivery of urgent commands, with a 10-second polling fallback.")
    figure(d, assets / "architecture.png", 16.2, "Figure 3.1 - Components, data flows and trust boundaries")
    d.add_heading("3.2 Agent components", 2)
    table(d, ["Module", "Responsibility"], [
        ["`engine.py`", "1-second tick loop; combines clock, usage tracker, schedule and commands into a decision; offline expiry; tray watchdog; public state"],
        ["`clock.py`", "Trusted clock from the monotonic timer; tamper detection; server-time re-anchoring"],
        ["`screentime.py`, `schedule.py`", "Usage counting (idle, lock, sleep rules), quota, bonus pool, warnings, 7x48 schedule"],
        ["`policy.py`", "Canonical JSON, HMAC verification, strict parsing, rollback and child-id checks"],
        ["`dns/*`", "RFC 1035 codec, UDP/TCP proxy, blocklist (longest-suffix), SafeSearch CNAME, DoH canary, sinkhole + block page, adapter DNS configuration, watchdog support"],
        ["`enforcer/app_control.py`", "Process polling, SHA-256 with cache, rule matching, termination, explanation, telemetry"],
        ["`winplat.py`", "Platform abstraction: WTS session queries, lock, messages, tray launch (real, fake and console implementations)"],
        ["`store/db.py`, `store/acl.py`, `secure.py`", "Local SQLite store, outbox with stable batches, sealed secrets (AES-GCM, DPAPI key), ACL lock-down"],
        ["`sync/*`", "Pinned HTTPS client, heartbeat, policy fetch, event upload, token refresh, enrollment, WebSocket client"],
        ["`ipc/*`, `tray/*`", "Localhost HTTP between tray and service; child-facing window, texts at a 6-year-old reading level"],
        ["`runtime.py`, `service.py`, `cli.py`", "Wiring and watchdog; pywin32 service wrapper; command line"],
    ], widths_cm=[4.4, 12], size=8.5, caption="Table 3.1 - Agent modules")
    d.add_heading("3.3 Server components", 2)
    table(d, ["Module", "Responsibility"], [
        ["`routers/*`", "REST API: auth, children, policy, commands, enrollment, events, reports, requests, audit, WebSocket, dashboard pages"],
        ["`services/*`", "Ownership/access helper, policy service (versioning, per-device signing), command issuing with latency log, ingest with idempotent batches, aggregation, retention, TOTP"],
        ["`models.py`, `db.py`, Alembic", "SQLAlchemy models for the 1 parent : n children : m devices model; migrations"],
        ["`signing.py`, `crypto.py`, `security.py`", "HMAC signing, AES-GCM sealing, Argon2id, sessions, CSRF, lockout, rate limits"],
        ["`schemas_core.py`", "Strict pydantic wire schemas shared with the contract tests"],
        ["`dashboard/`", "Jinja2 templates with HTMX for partial updates; child view and 'what is recorded' page"],
    ], widths_cm=[4.4, 12], size=8.5, caption="Table 3.2 - Server modules")
    d.add_heading("3.4 Key design decisions", 2)
    table(d, ["Decision", "Alternative", "Why"], [
        ["Local DNS proxy for web filtering", "hosts file, HTTP(S) proxy, WFP", "Sees host names only (privacy), subdomain matching, no TLS interception, moderate effort; limits stated in M2/M3"],
        ["Service + separate tray in the child's session", "One process", "Session-0 isolation: the service cannot show UI; the service reads idle/lock state itself so the tray need not be trusted"],
        ["Symmetric per-device HMAC for policy and commands", "Public-key signatures", "Simple, fast, easily tested with golden vectors; residual risk documented (device key can forge for itself)"],
        ["Fail-static for `offline_expiry_days`, then fail-open", "Fail-closed forever / fail-open at once", "Cutting the cable must not free the child; a lost server must not strand the child"],
        ["Contract-first", "Code first", "Two halves built separately must agree; protocol.md plus golden vectors and a cross-check test"],
        ["SQLite on both sides", "Server DB", "Zero-install for the lecturer; SQLAlchemy keeps a path to PostgreSQL"],
    ], widths_cm=[4.3, 3.6, 8.5], size=8.5, caption="Table 3.3 - Decisions")


def protocol(d):
    d.add_heading("4. Data model and protocol", 1)
    para(d, "The normative text is `docs/protocol.md`. This section summarises it; where they differ, the protocol document wins.")
    d.add_heading("4.1 Policy", 2)
    para(d, "A policy is a versioned JSON document per child: time zone, weekday/weekend quota, a 7x48 schedule, app rules and budgets, "
            "category actions, domain rules, exempt domains, SafeSearch flags, `offline_expiry_days`, `set_by` (who is responsible, shown "
            "to the child) and an `hmac`. The HMAC-SHA256 is computed over canonical JSON (`sort_keys`, compact separators, ASCII, no floats) "
            "with a per-device key that is created at enrollment and returned once. The server signs the policy per device when serving it; "
            "the agent verifies the signature, the child id and that the version does not go backwards.")
    d.add_heading("4.2 Evaluation order", 2)
    table(d, ["Context", "Order (first match wins)"], [
        ["DNS name", "1 exempt list (OS updates, helplines) -> 2 domain rules: longest matching suffix wins, allow wins ties -> 3 category action -> 4 allow"],
        ["Application", "1 allow rule (by SHA-256 or executable name) -> 2 block rule -> 3 group time budget. An allow rule without a group is exempt from budgets; with a group it is counted"],
        ["Session", "parent lock > pause (suspends schedule and quota) > outside the schedule > quota used up (quota includes bonus minutes) > allowed"],
    ], widths_cm=[3, 13.4], size=9)
    d.add_heading("4.3 Events (privacy-minimal)", 2)
    table(d, ["Field", "Meaning"], [
        ["`ts`", "UTC time from the trusted clock"], ["`device_id`, `child_id`", "UUIDs assigned at enrollment"],
        ["`type`", "app_start, app_stop, blocked_app, domain_query, blocked_domain, locked, quota_warning, override_granted, unlock_request; extension: tamper, agent_state"],
        ["`subject`", "App display name or bare domain, or a short fixed code; never a URL or path"],
        ["`duration_sec`, `policy_id`", "Seconds, and the policy version in force"],
    ], widths_cm=[4, 12.4], size=9, caption="Table 4.1 - The seven event fields")
    para(d, "The server rejects any extra field (HTTP 422) and enforces a subject grammar per event type. A cross-check test validates every event "
            "the real agent emits against the real server schema.")
    d.add_heading("4.4 Enrollment and tokens", 2)
    numbered(d, [
        "The parent generates a single-use pairing code (10-minute expiry; stored only as a SHA-256 hash).",
        "On the child's PC the code and the server's certificate pin are entered. The server records the consent in the audit log.",
        "The server returns device id, child id, a per-device policy key, the first signed policy, a 15-minute access token and a rotating refresh token.",
        "The agent stores the secrets sealed (AES-GCM, DPAPI-protected key). A reused refresh token revokes the device; `403 device_revoked` unenrolls it.",
    ])
    d.add_heading("4.5 Heartbeat, commands, idempotent upload", 2)
    para(d, "Every 60 seconds the agent sends a heartbeat (state, used/remaining seconds, policy version, clock information, agent version - no "
            "personal data) and receives pending signed commands, the server time and the current policy version. A command carries seven signed "
            "fields (`id`, `device_id`, `cmd`, `minutes`, `until`, `issued_at`, `expires_at`) and a signature; it expires after 5 minutes and "
            "replays are refused using persisted ids. The agent acknowledges applied commands in the next heartbeat (or immediately over the "
            "WebSocket), which gives the dashboard a latency log.")
    para(d, "Events wait in a persistent outbox. The agent assigns a `batch_id` once and re-sends the identical batch until it is acknowledged, "
            "so a lost response cannot cause duplicates: the server stores each `batch_id` once and answers `duplicate: true` on a repeat.")
    code(d, "agent                                   server\n"
            "  | POST /heartbeat {state, used, ...} -->|\n"
            "  |<-- {commands[], server_time, policy_version} |\n"
            "  | (policy_version newer) GET /policy -->|\n"
            "  |<-- signed policy v7 (or 304)          |\n"
            "  | POST /events {batch_id, events[]} --->|  stored once per batch_id\n"
            "  |<-- {accepted, duplicate}              |\n"
            "  | POST /heartbeat {acked_commands:[ids]} ->|  latency log: issued/sent/acked/applied")
    d.add_heading("4.6 Offline rule", 2)
    para(d, "If the server cannot be reached the agent keeps enforcing the last verified policy and counting time (fail-static). After "
            "`offline_expiry_days` (default 14, range 1-60) without contact it suspends enforcement (fail-open), restores the original DNS "
            "settings, stops recording and shows a visible notice until the next successful contact. This is a deliberate trade-off and a "
            "likely oral-defense topic.")
