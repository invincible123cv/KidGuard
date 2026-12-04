"""Command line: ``python -m openguard_agent <command>``

  run          run the agent in the foreground (development: no service, no system DNS changes)
  enroll       pair this PC with the parent's server using the 8-character code (run elevated by the installer)
  configure    write config.json (managed child user, tray command, ...)
  restore-dns  put the original DNS settings back (safe to run any time)
  lockdown     apply the ACL on the data folder (SYSTEM + Administrators only)
  status       show what the service tells the tray
  hash FILE    print the SHA-256 of an executable (to build an app rule)
  tray         start the child-facing tray program
"""
from __future__ import annotations

import argparse
import getpass
import json
import shlex
import sys
import time
from pathlib import Path

from . import __version__
from .config import AgentConfig, IS_WINDOWS, default_data_dir
from .logsetup import setup as setup_logging


def _cfg(args) -> AgentConfig:
    return AgentConfig.load(Path(args.data_dir) if args.data_dir else None)


def cmd_run(args) -> int:
    from .policy import default_local_policy
    from .runtime import AgentRuntime
    data = Path(args.data_dir or ".og-dev").resolve()
    data.mkdir(parents=True, exist_ok=True)
    cfg = AgentConfig.load(data)
    cfg.data_dir = str(data)
    if args.server:                       # dev against a real server (already enrolled with `enroll`)
        cfg.mode = "server"
    else:
        cfg.mode = "local"
    cfg.dns_port = args.dns_port
    cfg.blockpage_port = args.blockpage_port
    cfg.manage_system_dns = args.manage_dns
    if args.upstream:
        cfg.dns_upstream = args.upstream
    cfg.tray_required = False
    cfg.managed_users = cfg.managed_users or [getpass.getuser()]
    if cfg.mode == "local":
        pol_path = data / "policy.json"
        if args.policy:
            pol_path.write_text(Path(args.policy).read_text(encoding="utf-8"), encoding="utf-8")
        elif args.quota_minutes is not None or not pol_path.exists():
            p = default_local_policy()
            if args.quota_minutes is not None:
                p["quota"] = {"weekday_minutes": args.quota_minutes, "weekend_minutes": args.quota_minutes}
            pol_path.write_text(json.dumps(p, indent=2), encoding="utf-8")
    cfg.save()
    setup_logging(data, args.verbose, to_file=False)
    rt = AgentRuntime(cfg)
    print(f"OpenGuard Kids {__version__} (development mode)  data={data}")
    print(f"  DNS proxy 127.0.0.1:{cfg.dns_port}   block page 127.0.0.1:{cfg.blockpage_port}   IPC 127.0.0.1:{cfg.ipc_port}")
    print("  try:  nslookup -port=%d www.google.com 127.0.0.1   |   python -m openguard_agent status" % cfg.dns_port)
    return 0 if rt.run_forever() in ("", "keyboard") else 1


def cmd_enroll(args) -> int:
    from .clock import TrustedClock
    from .engine import Engine
    from .secure import SecretBox, load_or_create_key
    from .store import Store, acl
    from .sync.api import ApiClient, NetworkError, PinError
    from .sync.client import enroll
    from .winplat import default_platform
    cfg = _cfg(args)
    acl.lock_down(cfg.path)
    pin = args.pin or ""
    if not pin and not args.tofu and args.server.startswith("https"):
        print("Refusing to enroll without a certificate pin. Pass --pin sha256:<hex> (shown on the dashboard pairing page) "
              "or --tofu to trust the first certificate seen (lab only).", file=sys.stderr)
        return 2
    api = ApiClient(args.server, pin, args.tofu)
    try:
        resp = enroll(api, args.code, __version__)
    except PinError as e:
        print(f"CERTIFICATE PIN MISMATCH - not enrolled: {e}", file=sys.stderr); return 3
    except NetworkError as e:
        print(f"Cannot reach the server: {e}", file=sys.stderr); return 4
    except ValueError as e:
        print(str(e), file=sys.stderr); return 5
    cfg.mode, cfg.server_url = "server", args.server.rstrip("/")
    cfg.server_pin = pin or ("sha256:" + api.learned_pin if api.learned_pin else "")
    cfg.trust_on_first_use = False
    cfg.save()
    store = Store(cfg.path / "agent.db", SecretBox(load_or_create_key(cfg.path)))
    eng = Engine(cfg, store, default_platform(), TrustedClock())
    eng.enroll_result(resp)
    print(f"Enrolled. Device {resp['device_id']} for child '{resp.get('child_name', '')}' (policy v{resp['policy']['version']}).")
    if args.tofu and not pin:
        print(f"Pinned certificate: {cfg.server_pin}")
    store.close()
    return 0


def cmd_configure(args) -> int:
    cfg = _cfg(args)
    if args.managed_user:
        cfg.managed_users = args.managed_user
    if args.tray_command:
          tc = args.tray_command.strip().strip('"')
          if Path(tc).is_file():          
            cfg.tray_command = [tc]
          else:                           
            cfg.tray_command = [t[1:-1] if len(t) > 1 and t[0] == t[-1] == '"' else t
                                for t in shlex.split(args.tray_command, posix=not IS_WINDOWS)]
    if args.no_manage_dns:
        cfg.manage_system_dns = False
    if args.dns_upstream:
        cfg.dns_upstream = args.dns_upstream
    if args.server:
        cfg.server_url = args.server
    if args.pin:
        cfg.server_pin = args.pin
    cfg.save()
    print(json.dumps(json.loads((cfg.path / "config.json").read_text()), indent=2))
    return 0


def cmd_restore_dns(args) -> int:
    from .dns.netconfig import DnsConfigurator
    from .secure import SecretBox, load_or_create_key
    from .store import Store
    cfg = _cfg(args)
    store = Store(cfg.path / "agent.db", SecretBox(load_or_create_key(cfg.path)))
    DnsConfigurator(store, enabled=True).restore()
    store.close()
    print("DNS settings restored.")
    return 0


def cmd_lockdown(args) -> int:
    from .store import acl
    cfg = _cfg(args)
    ok = acl.lock_down(cfg.path)
    print("ACL applied." if ok else "ACL could not be applied completely - see the log.")
    return 0 if ok else 1


def cmd_status(args) -> int:
    from .ipc.client import IpcClient, IpcUnavailable
    cfg = _cfg(args)
    try:
        st = IpcClient(cfg.path).state()
    except IpcUnavailable as e:
        print(f"service not reachable: {e}"); return 1
    for k in ("state", "remaining_seconds", "used_seconds", "quota_seconds", "policy_version", "set_by", "offline", "clock_suspect", "reason_text"):
        print(f"{k:18}: {st.get(k)}")
    return 0


def cmd_hash(args) -> int:
    from .enforcer.app_control import sha256_file
    for f in args.files:
        print(f"{sha256_file(f)}  {Path(f).name}")
    return 0


def cmd_tray(args) -> int:
    from .tray.app import main
    return main(Path(args.data_dir) if args.data_dir else default_data_dir())


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="openguard_agent", description="OpenGuard Kids agent")
    ap.add_argument("--data-dir", help="agent data folder (default: %%ProgramData%%\\OpenGuardKids)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run in the foreground (development)")
    r.add_argument("--policy", help="hand-written policy.json (local-only mode)")
    r.add_argument("--quota-minutes", type=int, help="quick test: daily quota in minutes")
    r.add_argument("--dns-port", type=int, default=5353)
    r.add_argument("--blockpage-port", type=int, default=8080)
    r.add_argument("--manage-dns", action="store_true", help="really change the adapters' DNS (needs admin; restored on exit)")
    r.add_argument("--upstream", action="append", help="upstream resolver (host or host:port), repeatable")
    r.add_argument("--server", action="store_true", help="use the enrolled server instead of local mode")
    r.add_argument("-v", "--verbose", action="store_true")
    r.set_defaults(fn=cmd_run)
    e = sub.add_parser("enroll", help="pair with the parent's server")
    e.add_argument("--server", required=True)
    e.add_argument("--code", required=True)
    e.add_argument("--pin", help="sha256:<hex> certificate pin")
    e.add_argument("--tofu", action="store_true", help="trust the first certificate (lab only)")
    e.set_defaults(fn=cmd_enroll)
    c = sub.add_parser("configure")
    c.add_argument("--managed-user", action="append")
    c.add_argument("--tray-command")
    c.add_argument("--no-manage-dns", action="store_true")
    c.add_argument("--dns-upstream", action="append")
    c.add_argument("--server")
    c.add_argument("--pin")
    c.set_defaults(fn=cmd_configure)
    sub.add_parser("restore-dns").set_defaults(fn=cmd_restore_dns)
    sub.add_parser("lockdown").set_defaults(fn=cmd_lockdown)
    sub.add_parser("status").set_defaults(fn=cmd_status)
    h = sub.add_parser("hash")
    h.add_argument("files", nargs="+")
    h.set_defaults(fn=cmd_hash)
    sub.add_parser("tray").set_defaults(fn=cmd_tray)
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.fn(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
