import getpass
import http.client
import json
import socket
import time

import pytest

from openguard_agent.config import AgentConfig
from openguard_agent.dns import packet as P
from openguard_agent.ipc.client import IpcClient
from openguard_agent.policy import default_local_policy
from openguard_agent.runtime import AgentRuntime
from tests.test_dns import FakeUpstream, ask


@pytest.fixture()
def rt(tmp_path):
    up = FakeUpstream()
    pol = default_local_policy()
    pol["quota"] = {"weekday_minutes": 60, "weekend_minutes": 60}
    (tmp_path / "policy.json").write_text(json.dumps(pol))
    cfg = AgentConfig(mode="local", data_dir=str(tmp_path), managed_users=[getpass.getuser()], dns_port=0, blockpage_port=0,
                      ipc_port=0, manage_system_dns=False, tray_required=False, dns_upstream=[f"127.0.0.1:{up.port}"])
    runtime = AgentRuntime(cfg)
    runtime.start()
    time.sleep(1.5)                                   # a couple of ticks
    yield runtime, up
    runtime.stop()
    up.close()


def test_runtime_end_to_end_dns_blockpage_ipc(rt):
    runtime, up = rt
    # DNS: blocked social media is sinkholed, education is forwarded, subdomains are covered
    assert P.rr_ip(ask(runtime.proxy.port, "m.facebook.com").answers[0]) == "127.0.0.1"
    assert P.rr_ip(ask(runtime.proxy.port, "www.khanacademy.org").answers[0]) == "203.0.113.7"
    # the blocked page explains itself (NT4): site, reason, a "mistake" button
    c = http.client.HTTPConnection("127.0.0.1", runtime.blockpage.port, timeout=3)
    c.request("GET", "/", headers={"Host": "m.facebook.com"})
    page = c.getresponse().read().decode()
    assert "m.facebook.com" in page and "social media" in page and "mistake" in page
    # "I think this was a mistake" becomes an unlock_request event for the parent
    c = http.client.HTTPConnection("127.0.0.1", runtime.blockpage.port, timeout=3)
    c.request("POST", "/report-mistake", body="host=m.facebook.com", headers={"Host": "m.facebook.com", "Content-Length": "19"})
    assert "Thank you" in c.getresponse().read().decode()
    batch = runtime.store.next_batch(100)[1]
    types = {(e["type"], e["subject"]) for e in batch}
    assert ("blocked_domain", "m.facebook.com") in types and ("unlock_request", "domain:m.facebook.com") in types
    assert ("domain_query", "www.khanacademy.org") in types
    assert all(set(e) == {"ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"} for e in batch)
    # tray-facing state
    st = IpcClient(runtime.cfg.path).state()
    assert st["state"] == "ok" and st["remaining_seconds"] > 3500 and st["recent_blocks"][0]["what"] == "m.facebook.com"


def test_blockpage_escapes_hostile_host_header(rt):
    runtime, up = rt
    c = http.client.HTTPConnection("127.0.0.1", runtime.blockpage.port, timeout=3)
    c.request("GET", "/", headers={"Host": "<script>alert(1)</script>.example"})
    assert b"<script>alert(1)" not in c.getresponse().read()


def test_stop_cleans_up_ipc_file(tmp_path):
    up = FakeUpstream()
    (tmp_path / "policy.json").write_text(json.dumps(default_local_policy()))
    cfg = AgentConfig(mode="local", data_dir=str(tmp_path), managed_users=[getpass.getuser()], dns_port=0, blockpage_port=0, ipc_port=0,
                      manage_system_dns=False, tray_required=False, dns_upstream=[f"127.0.0.1:{up.port}"])
    r = AgentRuntime(cfg); r.start()
    assert (tmp_path / "public" / "ipc.json").exists()
    r.stop(); up.close()
    assert not (tmp_path / "public" / "ipc.json").exists()


def test_dns_port_in_use_does_not_crash_agent(tmp_path):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); busy = s.getsockname()[1]
    (tmp_path / "policy.json").write_text(json.dumps(default_local_policy()))
    cfg = AgentConfig(mode="local", data_dir=str(tmp_path), managed_users=[getpass.getuser()], dns_port=busy, blockpage_port=0, ipc_port=0,
                      manage_system_dns=False, tray_required=False)
    r = AgentRuntime(cfg); r.start()
    try:
        assert r.proxy is None                          # DNS filtering off, but the time engine keeps running
        time.sleep(1.2)
        assert IpcClient(tmp_path).state()["state"] == "ok"
    finally:
        r.stop(); s.close()
