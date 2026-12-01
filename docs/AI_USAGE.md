# AI usage log

**Declaration.** This project was designed and implemented with heavy assistance from an AI model (Claude, by Anthropic), working
from the course plan `OpenGuard_Kids_Project_Plan.pdf`. The AI wrote most of the code, tests and documents in this repository
inside a Linux sandbox. The students' role is to run it on Windows, verify it, fill in the measurements and be able to explain and
defend every component. Submitting this as original work without understanding it would defeat the purpose of the course -
read the code, run the tests, and change something.

## 1. What the AI did

| Area | AI contribution |
|---|---|
| Analysis | Read the plan, extracted requirements, wrote the binding contract `docs/protocol.md` (policy, events, signing, commands, offline rule) before any code |
| Agent (`agent/`) | Trusted clock, usage engine, schedule, DNS codec/proxy/blocklist/SafeSearch/DoH canary, app control, store/outbox, sync client with certificate pinning, IPC, tray view-model and UI, Windows service wrapper and WTS/DPAPI/ACL code |
| Server and dashboard | FastAPI routers/services, SQLAlchemy models, Alembic migrations, Jinja2/HTMX templates (part of this was produced by a delegated AI sub-agent working from the contract) |
| Tests | Unit tests (agent 132, server core 64), contract cross-check (10), live end-to-end tests (10) |
| Tools and scripts | Measurement scripts, certificate generator, PowerShell installers |
| Documents | README, THREATMODEL, PRIVACY, PRIVACY_kids, network report drafts, BaoCao draft, demo storyboard |

## 2. What was verified, and how

| Claim | Verification | Result |
|---|---|---|
| Agent time/DNS/app/sync/store logic behaves as specified | `cd agent && python -m pytest` (run in the build sandbox) | 132 passed |
| Server signing, crypto, security helpers, schemas, template rendering | `cd server && python -m pytest` (core modules) | 64 passed, 4 API modules skipped (no FastAPI/SQLAlchemy in the sandbox) |
| Agent and server agree on the wire format | `tests/integration/test_contract_crosscheck.py`: real agent output validated by real server schemas; server-signed policy/command verified by the agent; golden HMAC vectors in both suites | 10 passed. A first draft of this test used a wrong app-rule shape; the schemas themselves already agreed with `protocol.md` |
| Runtime smoke test | Real CLI `run --quota-minutes 1` locked at 60.0 s of use and re-locked every 5 s | observed |
| DNS proxy loopback demo | `docs/netreport/captures/loopback_demo.py` against a stub upstream | transcript saved (Linux sandbox, not Windows) |
| Clock tamper | `tools/clock_tamper_test.py` simulation | PASS (simulation only) |

Bugs found by running the tests (fixed): misleading "5 min" warning for a 3-minute quota (stale-mark skipping); proxy TCP
path needed UDP fallback; an empty-day usage row was saved before the first tick; several test mistakes (wrong boundary times, a
test matching a comment line).

## 3. What was NOT verified (be honest in the defense)

* FastAPI/SQLAlchemy/Alembic code and the ~30 API tests and 10 end-to-end tests: **written, never executed by the AI**.
* Anything Windows-specific: WTS session queries and locking, `CreateProcessAsUser`, DPAPI, `icacls`, PowerShell DNS changes,
  the pywin32 service wrapper and its session-change event data format, the tkinter tray.
* PowerShell installers, PyInstaller build, WebSocket against the real server, dashboard JavaScript/HTMX in a browser.
* All network measurements, Wireshark captures, bypass results, test-run screenshots and the demo video.
* Dependency versions are lower bounds, not pinned to versions that were installed and tested together.

## 4. How the students should verify (checklist)

1. `pip install` and run all three test suites; paste screenshots into `tests/results/`.
2. Install the agent on a clean VM following README section 4; note every undocumented step and fix the README.
3. Perform the M3-M5 tests and measurements and replace every `TO BE FILLED`.
4. Read `docs/protocol.md`, `engine.py`, `screentime.py`, `clock.py`, `policy.py` end to end; be able to redraw the decision flows.
5. Search the repository for secrets and adult-content domains before submitting.

## 5. Prompting and review notes

The AI was asked to read the plan, then "start building it, prioritise quality, and send all files". It worked contract-first, ran
tests continuously, and was told to prefer honesty over polish: placeholders instead of invented numbers, and explicit labelling
of untested code. Human review of the generated design decisions (fail-static then fail-open, symmetric HMAC, DNS-only filtering,
"grace period" interpretation) is still required and these are the likely oral-defense questions.
