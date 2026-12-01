# Threat model - OpenGuard Kids

Method: STRIDE per asset/boundary, then an OWASP ASVS (v4) checklist. For each threat: **mitigation (where in code)**, **how it is
tested** and **residual risk**. "Tested" means an automated test exists *and was run in the build sandbox*; tests that need
FastAPI/SQLAlchemy or Windows are labelled **(written, not yet run)** or **(needs Windows VM)**. We do not claim a protection
that has no test or measurement behind it.

## 1. Assets, actors, boundaries

**Assets:** child's activity data (7 event fields), the parent's account, the signed policy (the rules), per-device signing key, the
agent's integrity/availability on the child PC, the pairing/uninstall flows, the parent's trust that the tool is honest.

**Actors:** parent (owner), child (the *monitored* person, physically present, may be technical), other parent accounts (tenants),
a network attacker, a malicious website in the child's browser, a stalker (someone who wants to misuse the product on an adult), an
operator with the database file.

**Trust boundaries:** (1) child's browser/apps -> agent DNS proxy; (2) child's standard user session -> agent service (SYSTEM) via
localhost IPC; (3) agent <-> server over HTTPS (pinned) ; (4) parent's browser <-> dashboard; (5) server <-> SQLite file.

```
 Child session (standard user)         |  SYSTEM service                    |  Server
 apps/browser -> DNS 127.0.0.1:53  ---->  DNS proxy + app control + engine  ==HTTPS pin==> API / dashboard <- parent browser
 tray (tkinter)  ----IPC 127.0.0.1+token--->  ^ trusted clock, signed policy cache (DPAPI/ACL)      |  SQLite (AES-GCM fields)
```

## 2. STRIDE table (13 threats)

| # | STRIDE | Threat | Mitigation (code) | Test evidence | Residual risk |
|---|---|---|---|---|---|
| T1 | **E/T - child as attacker** | Child kills/stops the service, deletes files, or edits the cached policy to get more time | Service runs as SYSTEM with auto-restart (`sc failure`, `install_service.ps1`); ACL lock-down of `%ProgramData%` to SYSTEM/Administrators by SID (`store/acl.py`); child must be a **standard user** (installer refuses admin child); policy is HMAC-signed, tampered copy refused at start and at sync (`engine.accept_policy`, `policy.load_verified`); tamper events reported (`tamper:service_killed`, `policy_rejected`) | `test_tampered_policy_rejected_and_previous_kept`, `test_stored_policy_modified_on_disk_is_refused_at_start`, `test_unclean_shutdown_is_recorded`, `test_acl_commands_use_well_known_sids_and_remove_inheritance` (command text only). Real ACL/service-recovery behaviour: **needs Windows VM** (M5 scenario 3) | A child with admin rights, physical access (Safe Mode, USB boot, reinstalling Windows) defeats any software control. Documented honestly in M3 |
| T2 | **T - child as attacker** | Child changes the PC clock to gain time (back 3 h) or skip a lock | Monotonic-based trusted clock (`clock.py`), jump >5 s = tamper + suspect, 200 ppm slew limit, server time compared each heartbeat (>120 s re-anchor), persisted last-trusted time prevents reboot rollback | `test_clock_back_3_hours_is_detected_...`, `test_creeping_clock_is_caught`, `test_persisted_last_prevents_start_in_the_past`, `test_clock_set_back_3_hours_does_not_increase_quota_and_is_recorded`, `tools/clock_tamper_test.py` (simulation). Real Windows clock change: `--live` on VM (**needs VM**) | If the PC is offline for a long time the trusted clock relies on monotonic time only; hibernate/sleep gaps are never counted (safe direction) |
| T3 | **B - child as attacker** | Child bypasses DNS filtering (own DNS, DoH, DoT, VPN, hosts/IP literals) | Local DNS proxy on all adapters, watchdog re-applies/restores DNS and reports `tamper:dns_changed` (`runtime.py`, `dns/netconfig.py`); Firefox DoH canary NXDOMAIN; known DoH endpoints blocked (`data/doh_endpoints.txt`); app control can block VPN/proxy apps by hash | DNS codec/canary/DoH-endpoint logic: `agent/tests/test_dns.py`; loopback demo in `docs/netreport/captures/`. Real bypass attempts: M3 table **TO BE FILLED** on VM | **Accepted:** DNS-level filtering cannot stop a browser with its own resolver, a VPN, or a hard-coded IP. Stated in README and M2/M3 |
| T4 | **E - child as attacker** | Child abuses the tray/IPC channel to hammer the parent's password (uninstall flow) or forge commands | IPC binds 127.0.0.1; a per-start random token (the file in `public/` is readable by Users, so the token only blocks cross-site requests from browser tabs - the child's own processes CAN call the endpoints, so they offer nothing dangerous: status, requests, uninstall-with-parent-password); Host header check (anti DNS rebinding); per-request rate limits; uninstall attempts rate-limited; tray reports are untrusted (service reads idle/lock state itself) | `test_token_required_and_host_checked`, `test_uninstall_is_rate_limited_so_a_child_cannot_hammer_the_parent_login`, `test_requests_become_events_and_are_rate_limited`, `test_state_contains_no_secrets` | The child can still *try* the parent's password a few times; server-side lockout (5 fails / 15 min) applies **(written, not yet run)** |
| T5 | **S - misuse as stalkerware** | Someone installs it on an adult's PC (partner/employee) secretly | **No hidden mode anywhere**: start-up notification (NT1), always-visible tray window, self-stop if the tray cannot be shown, block explanations, child-readable audit and rule-change log, pairing code must be entered on the monitored PC (consent), only 7 coarse fields, lawful-use statement (README 1), child account concept (read-only view of everything) | `test_tray_is_relaunched_and_agent_self_stops_when_it_cannot_be_shown`, `test_startup_notification_nt1`, `test_domain_events_deduplicated_and_never_urls`, `test_outbox_rows_are_exactly_the_schema`, installer refusal of admin accounts (script, **not run**) | The code is open and could be forked to remove the visible parts; a technically skilled abuser can hide a *modified build*. We cannot prevent misuse of source code, only make the shipped product unsuitable for it. Legal/ethical responsibility rests with the installer |
| T6 | **I** | Another parent reads or changes my child's data (IDOR / broken access control) | One shared ownership helper filters every query by owner; foreign rows return **404** (no existence leak); child logins are read-only and see no IPs; admin role cannot read child data | `test_idor_parent_b_cannot_touch_parent_a_child`, `test_child_view_login_is_read_only_and_sees_no_ips` **(written, not yet run)**; `tests/integration/test_end_to_end.py::test_08` (not yet run) | Authorisation bugs in routes added later; mitigated by one helper and tests |
| T7 | **S** | Attacker steals/guesses parent credentials; session theft; CSRF | Argon2id (scrypt fallback), min 10 chars, 5-fail lockout 15 min, per-IP rate limits, server-side sessions (id = SHA-256 of cookie), HttpOnly + Secure + SameSite=Lax cookie, CSRF token + Origin check on every write, optional TOTP | Unit: `test_lockout_after_five_failures_for_fifteen_minutes`, `test_csrf_and_origin_checks`, `test_password_hash_roundtrip_and_wrong_password`. API-level cookie/CSRF tests: `test_api_auth_security.py` **(written, not yet run)** | No breach-password list; no email verification/recovery flow; TOTP is optional |
| T8 | **T** | Network attacker modifies policy/commands or impersonates the server (MITM) | TLS with **certificate pinning** in the agent (sha256 of the DER cert); per-device HMAC-SHA256 over canonical JSON for policies and commands; 5-minute command expiry; replay protection (processed ids persisted); policy rollback (lower version) refused; wrong-child policy refused | `test_wrong_pin_refuses_connection_and_sends_nothing`, `test_forged_command_over_the_wire_is_ignored`, `test_bad_signature_expired_wrong_device_and_replay_rejected`, `test_policy_rollback_refused`, `test_policy_for_other_child_refused`, golden vectors (both sides) | **Symmetric** key: whoever holds the device key (the device itself, the server) can sign - a compromised device key forges rules for that device only. Public-key signing is future work. Lab certificate is self-signed |
| T9 | **R** | Parent or child denies a rule change / a request; operator edits history | Append-only audit log (who, when, old->new value, IP), child-visible rows, uninstall and consent events, command latency log (issued/sent/acked/applied) | `test_policy_edit_is_audited_with_old_and_new_values`, `test_enroll_returns_signed_policy_and_records_consent_in_audit`, `test_pause_is_logged_for_the_child` **(written, not yet run)** | Audit rows live in the same SQLite file; an operator with file access can edit them (no hash chain) |
| T10 | **I** | Database file or backup leaks keys/secrets/child data | Policy keys AES-GCM sealed (AAD = field), tokens and pairing codes stored only as hashes, TOTP secret sealed, master key from env/`.secrets` (0600), agent secrets sealed with DPAPI machine key, no secrets in repo (grep checked) | `test_aes_gcm_seal_roundtrip_aad_and_tamper`, `test_load_secret_env_file_and_generation`, `test_secrets_are_encrypted_in_the_database`, `test_secret_box_roundtrip_and_aad_binding` | Activity data (event rows) is **not** encrypted at rest (SQLite file); disk encryption is the operator's job. DPAPI machine scope is readable by any local admin |
| T11 | **D** | Flooding: enrollment/login/refresh/uninstall brute force or event spam; agent overload | Sliding-window rate limits per IP and endpoint, batch size caps, outbox cap (50 000), idempotent batches | `test_rate_limiter_sliding_window`, `test_enroll_rate_limit`, `test_event_batches_are_idempotent_and_schema_is_enforced` | In-memory limiter resets on restart and is per process |
| T12 | **D/B** | DNS proxy or agent crash locks the child out of the internet; server down | Watchdog health probe -> restart -> restore original DNS; fail-static offline rule then fail-open after `offline_expiry_days` with visible notice; service auto-restart | `test_dns_port_in_use_does_not_crash_agent`, `test_offline_fail_static_then_fail_open_then_recover`, `test_disconnect_keeps_enforcing_then_syncs_after_reconnect`; DNS restore on a real adapter: **needs VM** (M5) | Fail-open after the expiry is a deliberate trade-off (child must not be stranded forever if the parent's server is gone); documented in `protocol.md` §9 |
| T13 | **I/T** | Malicious web page attacks the agent's localhost endpoints or the block page (XSS / DNS rebinding); hostile Host header | Host allow-list on IPC, token on every IPC call, block page escapes all dynamic text, no secrets in `/state` | `test_blockpage_escapes_hostile_host_header`, `test_token_required_and_host_checked`, `test_state_contains_no_secrets` | The block page is plain HTTP on localhost by design |
| T14 | **T** | Event/data poisoning: agent (or a child with the device key) uploads fake or URL-bearing events | Server schema rejects extra fields and enforces subject grammar per event type; ids must match the authenticated device; no URLs possible | `tests/integration/test_contract_crosscheck.py` (all agent-emitted events validate; URL stripped), `test_core_schemas.py`, e2e `test_10` (not yet run) | A child with the *device key* could fabricate "good" reports; the rule engine is unaffected |

## 3. Child-as-attacker summary (what we do and do not stop)

| Attempt | Stopped? |
|---|---|
| Kill the tray | Relaunched; enforcement continues (tested) |
| Kill/stop the service | Auto-restart configured; a *standard* user cannot stop a SYSTEM service (**needs VM**) |
| Edit local policy/db | Refused/ignored (tested); files ACL-protected (**needs VM**) |
| Change the clock | Detected, quota not increased (tested in simulation; **VM** for the real thing) |
| Change DNS / DoH / VPN | **Detected in part, not prevented** (T3) |
| Safe Mode, USB boot, second OS, admin rights | **Not prevented** - out of scope for a user-space tool |
| Flood the parent's login via the tray | Rate-limited |

## 4. ASVS (v4.0) checklist - selected controls

Status: **Y** = implemented and covered by a test that has run; **Y\*** = implemented, test written but not yet run (needs the
server stack / Windows); **N/A**; **Partial**; **No**.

| ASVS | Requirement | Status | Where |
|---|---|---|---|
| V2.1.1 / V2.1.2 | Password min length >= 8 (we use 10), max >= 64 | Y | `security.validate_password` |
| V2.1.7 | Check against breached passwords | No | not implemented (documented) |
| V2.2.1 | Anti-automation: lockout / rate limiting | Y (logic) / Y\* (API) | `LOCK_MINUTES`, `rate_limit` |
| V2.4.1 | Passwords stored with a modern salted hash | Y | Argon2id, scrypt fallback |
| V2.8 | Optional 2FA (TOTP) | Y\* | `services/totp.py`, account page |
| V3.2.1 / V3.3 | Server-side sessions, new session at login, idle/absolute timeout | Y\* | `web_session`, 12 h |
| V3.4 | Cookie flags HttpOnly, Secure, SameSite | Y\* | `routers/auth.py` |
| V3.5 / V4.2.2 | CSRF protection on state-changing requests | Y (logic) / Y\* (API) | `security.csrf_ok`, Origin check |
| V4.1.1 / V4.2.1 | Access control enforced server-side; IDOR | Y\* | ownership helper, 404 on foreign rows |
| V4.1.3 | Least privilege (child read-only, admin cannot read child data) | Y\* | roles |
| V5.1 / V5.2 | Input validation, strict schemas | Y | pydantic models; `extra="forbid"` |
| V5.3 | Output encoding (XSS) | Y | Jinja2 autoescape; block page escaping tested |
| V6.2 / V6.4 | Approved cryptography; key management, no hard-coded keys | Y | AES-GCM, HMAC-SHA256; env/`.secrets`/DPAPI |
| V7.1 | Logging without sensitive data | Partial | audit + agent.log reviewed manually |
| V8.1 / V8.3 | Data protection, minimisation, retention | Y (logic) | seven fields; 90-day purge; delete-all |
| V9.1 | TLS for all client communications; certificate validation | Y (pinning, tested against a fake TLS server) | `sync/pinning.py`; plain http refused (tested) |
| V10 | Malicious code: no backdoors/hidden functions | Y (review) | no hidden mode; code is small and readable |
| V11 | Business logic: limits and anti-replay | Y | command expiry, replay protection, idempotent batches |
| V12 | File handling | N/A | no uploads |
| V13 | API security: authN on every route, rate limits | Y\* | `deps.py` |
| V14.1 | Secure build: no secrets in repo, pinned dependencies | Partial | lower-bound pins; secret grep in the release checklist |
| V14.4 / V14.5 | Security headers | Y\* | `test_writes_need_csrf_and_security_headers_present` |

## 5. Items to re-check before the oral defense

1. Run the **written-not-yet-run** tests (README section 5) and replace the asterisks with real results.
2. Do the M3 bypass tests on your own VM and fill in the results; update T1/T3 residual risk with what you observed.
3. Confirm ACLs with `icacls "%ProgramData%\OpenGuardKids"` and that the child account is not in Administrators.
4. Be ready to explain: why fail-static then fail-open, why HMAC (symmetric) and what public-key signing would add, why DNS-only.
