import os
import shutil
import subprocess
import sys
import time

import pytest

from openguard_agent.enforcer.app_control import AppController, HashCache, match_rules, sha256_file
from openguard_agent.policy import parse_policy, default_local_policy

pytestmark = pytest.mark.skipif(sys.platform.startswith("win"), reason="uses a copied POSIX binary")
psutil = pytest.importorskip("psutil")


def policy(rules, budgets=()):
    d = default_local_policy("c")
    d["app_rules"], d["app_budgets"] = rules, list(budgets)
    return parse_policy(d)


@pytest.fixture()
def renamed_binary(tmp_path):
    """The 'renamed notepad.exe' test: copy a harmless program under a different name."""
    src = shutil.which("sleep")
    dst = tmp_path / "game.exe"
    shutil.copy(src, dst)
    os.chmod(dst, 0o755)
    return str(dst), sha256_file(src)


def make_controller(pol, events, blocks, budget=lambda g: None):
    me = psutil.Process().username()
    return AppController(lambda: pol, lambda u: u == me, lambda: True, budget,
                         lambda t, s, d: events.append((t, s, d)), lambda n, r, w: blocks.append((n, r)))


def test_match_by_hash_even_when_renamed(renamed_binary):
    path, sha = renamed_binary
    pol = policy([{"name": "Notepad (demo)", "sha256": [sha], "exe_names": [], "action": "block", "group": None, "reason": "not now"}])
    v = match_rules(pol, path, sha, lambda g: None)
    assert v.action == "block" and v.rule.name == "Notepad (demo)"           # file is called game.exe, hash still matches


def test_name_only_rule_and_allow_beats_block(renamed_binary):
    path, sha = renamed_binary
    pol = policy([{"name": "ByName", "sha256": [], "exe_names": ["game.exe"], "action": "block", "group": None, "reason": ""},
                  {"name": "Exempt", "sha256": [sha], "exe_names": [], "action": "allow", "group": None, "reason": ""}])
    assert match_rules(pol, path, sha, lambda g: None).action == "allow"


def test_group_budget_blocks_when_exhausted(renamed_binary):
    path, sha = renamed_binary
    pol = policy([{"name": "Game", "sha256": [sha], "exe_names": [], "action": "allow", "group": "games", "reason": ""}],
                 [{"group": "games", "minutes": 45}])
    assert match_rules(pol, path, sha, lambda g: 100).action == "allow"
    v = match_rules(pol, path, sha, lambda g: 0)
    assert v.action == "block" and v.reason == "budget"


def test_blocked_process_is_terminated_and_explained(renamed_binary):
    path, sha = renamed_binary
    pol = policy([{"name": "Game", "sha256": [sha], "exe_names": [], "action": "block", "group": None, "reason": "Games only at weekends"}])
    events, blocks = [], []
    ctl = make_controller(pol, events, blocks)
    proc = subprocess.Popen([path, "60"])
    try:
        deadline = time.time() + 6
        while proc.poll() is None and time.time() < deadline:
            ctl.poll()
            time.sleep(0.2)
        assert proc.poll() is not None, "process was not terminated"
    finally:
        if proc.poll() is None:
            proc.kill()
    assert ("blocked_app", "Game", 0) in events
    assert blocks and "weekends" in blocks[0][1]


def test_hash_is_cached_by_path_and_mtime(renamed_binary):
    path, _ = renamed_binary
    c = HashCache()
    c.get(path); c.get(path); c.get(path)
    assert c.computed == 1
    os.utime(path, (1, 1))
    c.get(path)
    assert c.computed == 2


def test_app_start_stop_telemetry_and_no_url_subjects(renamed_binary):
    path, sha = renamed_binary
    pol = policy([])
    events, blocks = [], []
    ctl = make_controller(pol, events, blocks)
    p = subprocess.Popen([path, "30"])
    try:
        time.sleep(0.3)
        ctl.poll()
        assert any(e[0] == "app_start" and e[1] == "game" for e in events)
        p.kill(); p.wait()
        time.sleep(0.2)
        ctl.poll()
        assert any(e[0] == "app_stop" and e[1] == "game" for e in events)
    finally:
        if p.poll() is None:
            p.kill()


def test_protected_and_unmanaged_processes_are_left_alone():
    pol = policy([{"name": "Everything", "sha256": [], "exe_names": [os.path.basename(sys.executable).lower()], "action": "block", "group": None, "reason": ""}])
    events, blocks = [], []
    ctl = make_controller(pol, events, blocks)
    ctl.poll()                                                               # our own interpreter must survive
    assert blocks == []
