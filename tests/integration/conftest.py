"""Integration-test setup: puts agent/ and server/ on sys.path (they are separate packages) and provides helpers.

Two layers of tests live here:

  test_contract_crosscheck.py   needs only `pydantic` (+ the agent's own requirements).  Takes whatever the REAL agent code emits
                                (events, heartbeat, enroll request) and validates it with the REAL server schemas, and the other way
                                round (server-signed policies and commands verified/parsed by the agent).  Runs everywhere.
  test_end_to_end.py            needs fastapi, sqlalchemy, uvicorn, httpx.  Starts the real server on 127.0.0.1 in a thread and runs
                                the real agent code against it over HTTP (OPENGUARD_ALLOW_HTTP=1, local development only).
                                Skipped automatically when those packages are missing.

Run from the repository root:   python -m pytest tests/integration -v
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for p in (ROOT / "agent", ROOT / "server"):
    sp = str(p)
    if sp not in sys.path:
        sys.path.insert(0, sp)

# agent/tests/helpers.py is imported as "tests.helpers" inside the agent's own suite; here we load it under a private name so it
# cannot clash with this repository-level tests/ folder.
import importlib.util  # noqa: E402


def load_agent_helpers():
    spec = importlib.util.spec_from_file_location("agent_test_helpers", ROOT / "agent" / "tests" / "helpers.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
