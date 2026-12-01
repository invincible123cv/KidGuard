"""File-system protection of the agent's data folder.

Windows: SYSTEM + Administrators full control, NO access for the child's (standard) account; the ``public`` sub-folder is
read-only for Users (it only holds ipc.json: port + per-start token).  Uses well-known SIDs so it works in any language.
Elsewhere (development): chmod 700 / 755.
"""
from __future__ import annotations

import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Callable, List

log = logging.getLogger("openguard.acl")
IS_WINDOWS = sys.platform.startswith("win")
SYSTEM, ADMINS, USERS = "*S-1-5-18", "*S-1-5-32-544", "*S-1-5-32-545"


def icacls_commands(root: Path) -> List[List[str]]:
    root, pub = str(root), str(Path(root) / "public")
    return [
        # lock the folder itself only (no /T), then make existing children inherit from it
        ["icacls", root, "/inheritance:r", "/grant:r", f"{SYSTEM}:(OI)(CI)F", f"{ADMINS}:(OI)(CI)F", "/C", "/Q"],
        ["icacls", root + "\\*", "/reset", "/T", "/C", "/Q"],
        # public/: same, plus read-only for Users (after the reset above, which would otherwise undo it)
        ["icacls", pub, "/inheritance:r", "/grant:r", f"{SYSTEM}:(OI)(CI)F", f"{ADMINS}:(OI)(CI)F", f"{USERS}:(OI)(CI)RX", "/C", "/Q"],
        ["icacls", pub + "\\*", "/reset", "/T", "/C", "/Q"],
    ]


def lock_down(root: Path, runner: Callable = subprocess.run) -> bool:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    (root / "public").mkdir(exist_ok=True)
    if not IS_WINDOWS:
        os.chmod(root, 0o700)
        os.chmod(root / "public", 0o755)
        return True
    ok = True
    for cmd in icacls_commands(root):
        r = runner(cmd, capture_output=True, text=True, creationflags=0x08000000)   # CREATE_NO_WINDOW
        if r.returncode != 0:
            ok = False
            log.error("icacls failed: %s", (r.stderr or r.stdout).strip()[:200])
    return ok


def verify_locked_down(root: Path, runner: Callable = subprocess.run) -> bool:
    """True if the Users group has no access to the data folder itself (used by the installer self-check)."""
    if not IS_WINDOWS:
        return (os.stat(root).st_mode & 0o077) == 0
    r = runner(["icacls", str(root)], capture_output=True, text=True, creationflags=0x08000000)
    out = r.stdout.lower()
    return r.returncode == 0 and "builtin\\users" not in out and "s-1-5-32-545" not in out and "everyone" not in out
