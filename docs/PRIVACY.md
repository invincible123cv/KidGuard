# PRIVACY - what OpenGuard Kids stores, why, for how long, and who can see it

This document lists **every** field the system stores. It was written from the actual database models
(`server/openguard_server/models.py`) and the agent's local store (`agent/openguard_agent/store/db.py`); if the code and this
file disagree, that is a bug - please report it. The child-readable version is `docs/PRIVACY_kids.md` (same facts, simple words;
the same text is shown in the child's tray window and on the dashboard "What is recorded" page).

**Principles:** data minimisation (seven event fields, nothing else) - no keystrokes, no screenshots, no full URLs, no page
content, no camera/microphone, no message content - no sharing with third parties - child sees what the parent sees - 90-day
retention for activity data - parent can delete everything at any time - no hidden mode.

## 1. The activity record: exactly seven fields

Every observation about the child is one **event** with these fields and no others (`docs/protocol.md` §2; enforced by the agent's
`events.py` and the server's `schemas_core.Event`, which rejects extra fields with HTTP 422 - covered by the contract tests):

| Field | Purpose | Retention | Who can view |
|---|---|---|---|
| `ts` | When it happened (UTC, trusted clock) | 90 days | Parent, child |
| `device_id` | Which computer | 90 days | Parent, child |
| `child_id` | Which child profile | 90 days | Parent, child |
| `type` | One of: `app_start`, `app_stop`, `blocked_app`, `domain_query`, `blocked_domain`, `locked`, `quota_warning`, `override_granted`, `unlock_request`; plus two documented extension types `tamper` and `agent_state` (service start/stop, clock or policy tampering - needed so a parent knows the rules are being enforced) | 90 days | Parent, child |
| `subject` | App display name or **bare domain** (e.g. `wikipedia.org`), or a short fixed code (`quota`, `schedule`, `clock_backward`...). URLs, paths, query strings are rejected/stripped (`clean_subject`); child-helpline/OS-update domains are exempt and **never logged** | 90 days | Parent, child |
| `duration_sec` | How long (apps) or the extra time (overrides) | 90 days | Parent, child |
| `policy_id` | Which rule version applied | 90 days | Parent, child |

`domain_query` events can be switched off completely (`log_domain_queries=false` in the agent config) - blocks are still shown to the child.

## 2. Everything else the server stores (SQLite)

| Table / field | Purpose | Retention | Who can view |
|---|---|---|---|
| **parent**: `login` (e-mail or username), `display_name`, `role`, `password_hash` (Argon2id; scrypt fallback), `failed_logins`, `locked_until`, `totp_secret_enc` (AES-GCM sealed, optional 2FA), `totp_enabled`, `disabled`, `created_at`, `last_login_at`, `owner_id`/`child_id` (links a child's read-only login to its parent) | Accounts and login | Until the account is deleted | The account owner (never the password) ; admin sees accounts but not child data |
| **web_session**: id = SHA-256 of the cookie, `parent_id`, `csrf_token`, `created_at`, `expires_at`, `ip` | Dashboard login session | Until expiry (12 h), then purged | Not shown |
| **child**: `name`, `age` (optional), `created_at`, `parent_id` | Pick a default rule profile and label the child | Until the parent deletes the child | Parent, child |
| **device**: `hostname`, `os`, `fingerprint`, `agent_version`, `policy_key_enc` (AES-GCM sealed per-device signing key), `refresh_hash`/`prev_refresh_hash` (SHA-256 of tokens, never the token), `enrolled_at/by/ip`, `revoked_at`, `last_seen_at`, `last_state`, `last_used_seconds`, `last_remaining_seconds`, `last_policy_version`, `clock_suspect`, `clock_drift_sec` | Pair a computer, show it online, show remaining time, detect clock tampering | Until the device is deleted | Parent; child sees device status/remaining time |
| **policy**: `version`, `content_json`, `created_at`, `created_by` | Versioned rules (quota, schedule, app rules, categories, exemptions) | Kept (needed so the child can read every past rule); removed with the child | Parent, child |
| **enrollment_code**: `code_hash` (SHA-256, never the code), `created_by`, `created_at`, `expires_at` (10 min), `used_at`, `used_by_device` | Single-use pairing = recorded consent | Purged after expiry + 90 days | Parent (consent shown in audit) |
| **event**: the seven fields above | Reports | 90 days (`purge`) | Parent, child |
| **event_batch**: `batch_id`, `device_id`, `received_at`, count | Idempotent upload (no duplicates) | 90 days | Not shown |
| **daily_rollup**: `child_id`, `day`, `type`, `subject`, `count`, `seconds` | Fast charts (aggregated events) | 90 days | Parent, child |
| **usage_day**: `device_id`, `child_id`, `day`, `used_seconds` | Daily-usage chart | 90 days | Parent, child |
| **request**: `kind` (more_time/domain), `subject`, `requested_seconds`, `status`, `created_at`, `decided_at`, `decided_by`, `reply` (<=200 chars) | Child asks, parent answers | 90 days | Parent, child |
| **command**: `cmd`, `minutes`, `issued_at`, `expires_at`, `sent_at`, `acked_at`, `applied_at_agent`, `created_by` | Remote lock/unlock/add-time and the latency log | 90 days | Parent, child |
| **notice**: `text` (<=300 chars), `created_at`, `deliveries` | Short messages shown on the child's screen | 90 days | Parent, child |
| **audit**: `ts`, `actor_name`, `ip`, `action`, `target`, `old_value`, `new_value`, `summary`, `visible_to_child` | Accountability: who changed which rule when (parent actions, enrollments, uninstalls, deletions). Contains **no** activity data | 365 days (`audit_retention_days`) | Parent; rows marked `visible_to_child` are also shown to the child |
| **revoked_token**: `token_hash`, `device_id`, `reason`, `revoked_at` | Block stolen/rotated tokens | Short-lived | Not shown |

Secrets at rest: signing keys are AES-GCM sealed with the server master key (AAD = field name); pairing codes and refresh tokens are
stored only as hashes; the master/token/pepper keys come from environment variables or `server/.secrets/` (git-ignored, mode 0600),
never from source code.

## 3. What the agent stores on the child's computer (`%ProgramData%\OpenGuardKids`, SYSTEM/Administrators only)

| Item | Purpose | Retention |
|---|---|---|
| `usage` (day, used/bonus seconds, schedule-override cap), `group_usage` (day, app-group, seconds) | Count today's time even across restarts | Days older than 120 pruned; wiped on `wipe_cache`/unenroll |
| `outbox` (the seven event fields + a batch id) | Events waiting to be uploaded; survive offline periods | Until acknowledged by the server (max 50 000 rows) |
| `kv`: `identity` (device/child ids, child display name), `policy` (last signed policy), `tracker_flags`, `clock_last` (last trusted time, anti-rollback), `last_contact`, `ever_started`, `clean_shutdown`, `dns_original` (the adapters' original DNS settings, to restore them) | Offline enforcement and recovery | Until unenroll/wipe |
| `secrets`: `access_token`, `refresh_token`, `policy_key` | Authenticate to the server and verify signed policy | AES-GCM sealed with a DPAPI machine-scope key; wiped on unenroll |
| `rule_changes` (when, summary, who) and `notices` | The child-readable list of rule changes | Wiped with the cache |
| `processed_commands` (ids, time) | Replay protection | Only the newest 500 ids kept |
| `agent.log` | Troubleshooting. Logs record errors and service events, not browsing; at most an app name that was blocked or could not be stopped | Rotated automatically (1 MB x 3 files) |

DNS: the proxy resolves queries locally and forwards allowed ones to the configured upstream resolver (default public resolvers, configurable).
Full query logs are **not** written to disk; only the event above (bare domain, if `log_domain_queries` is on).

## 4. Deletion

* **Retention job** - `python -m openguard_server.manage purge` (and the dashboard *Admin -> Purge*) deletes events, rollups, usage,
  requests, commands, notices older than 90 days and audit rows older than 365 days. Unit-tested in `server/tests/` (`test_core_logic`) for
  the cut-off arithmetic; the full job runs in the API tests.
* **Delete all data about my child** (dashboard button) - erases events, rollups, usage, requests, notices, commands and upload
  ledger for that child and queues a signed `wipe_cache` command so each agent erases its local usage/outbox/rule log too. The
  policy history and the audit trail are kept on purpose (the deletion itself is audited and shown to the child).
* **Unenroll / uninstall** - the agent wipes its secrets and cache; the device is revoked on the server.

## 5. Sharing and legal basis

Data is sent only from the child's computer to the parent's own server over HTTPS with a pinned certificate. There are no third-party
services, analytics, advertising or cloud processing. The parent is the controller of the data; the child is informed (tray window,
start-up notification, `PRIVACY_kids.md`) and can see the same reports. This is a coursework prototype: it has not had a formal legal
review, and the parent is responsible for lawful use in their jurisdiction (see README section 1).

## 6. Known limitations

* The server stores `ip` for sessions and audit rows (security investigation); it is not shown in activity reports.
* Domain names alone can still reveal sensitive interests; parents can disable `domain_query` logging and the child can see every record.
* Child-helpline and OS-update domains are exempt from blocking **and** from logging (`data/exempt_domains.txt`).
* Backups of the SQLite file made by the operator are outside the 90-day purge; the operator must apply the same retention.
