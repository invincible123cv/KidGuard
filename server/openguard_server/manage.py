"""Command line: python -m openguard_server.manage {initdb|seed|migrate|run|purge|print-pin|create-admin}"""
from __future__ import annotations

import argparse
import getpass
import logging
import os
import sys

from .config import SERVER_DIR, Settings
from .db import init_db, make_engine, make_session_factory
from .services.pin import cert_fingerprint


def _settings() -> Settings:
    return Settings.from_env()


def cmd_initdb(args) -> int:
    s = _settings()
    init_db(make_engine(s.db_url))
    print(f"Database ready: {s.db_url}")
    return 0


def cmd_seed(args) -> int:
    from .seed import seed_demo
    s = _settings()
    engine = make_engine(s.db_url)
    init_db(engine)
    with make_session_factory(engine)() as db:
        creds = seed_demo(db, s)
    if not creds:
        print("Demo data already exists (passwords are shown only once, at creation).")
        return 0
    print("=" * 64)
    print("DEMO ACCOUNTS (shown ONCE - copy them now)")
    print(f"  Parent : {creds['parent_login']}  /  {creds['parent_password']}")
    print(f"  Child  : {creds['child_login']}  /  {creds['child_password']}   (read-only)")
    print("=" * 64)
    return 0


def cmd_migrate(args) -> int:
    from alembic import command
    from alembic.config import Config
    s = _settings()
    cfg = Config(str(SERVER_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(SERVER_DIR / "migrations"))
    cfg.set_main_option("sqlalchemy.url", s.db_url.replace("%", "%%"))
    command.upgrade(cfg, "head")
    print("Migrated to head.")
    return 0


def cmd_run(args) -> int:
    import uvicorn
    s = _settings()
    tls = s.cert_file.exists() and s.key_file.exists()
    port = args.port or (8443 if tls else 8000)
    kwargs = {}
    if tls:
        kwargs.update(ssl_certfile=str(s.cert_file), ssl_keyfile=str(s.key_file))
        print(f"TLS on https://{args.host}:{port}  (pin: {cert_fingerprint(s.cert_file)})")
    else:
        print("!" * 64)
        print("WARNING: no certs/server.crt + certs/server.key found - serving PLAIN HTTP.")
        print("Agents require HTTPS with a pinned certificate. Run: python tools/gen_certs.py")
        print("Plain HTTP is for local dashboard development only.")
        if not s.dev_insecure_cookies:
            print("Hint: set OPENGUARD_DEV_INSECURE_COOKIES=1 or the login cookie (Secure) will not stick over http.")
        print("!" * 64)
    uvicorn.run("openguard_server.main:create_app", factory=True, host=args.host, port=port, **kwargs)
    return 0


def cmd_purge(args) -> int:
    from .services.retention import purge_old_data
    s = _settings()
    engine = make_engine(s.db_url)
    init_db(engine)
    with make_session_factory(engine)() as db:
        counts = purge_old_data(db, days=args.days or s.retention_days, audit_days=s.audit_retention_days)
    print("Purged:", counts)
    return 0


def cmd_print_pin(args) -> int:
    s = _settings()
    pin = cert_fingerprint(s.cert_file)
    if pin is None:
        print(f"No certificate at {s.cert_file}. Run: python tools/gen_certs.py", file=sys.stderr)
        return 1
    print(pin)
    return 0


def cmd_create_admin(args) -> int:
    from .seed import create_admin
    s = _settings()
    engine = make_engine(s.db_url)
    init_db(engine)
    pw = os.environ.get("OPENGUARD_ADMIN_PASSWORD") or getpass.getpass("Admin password: ")
    with make_session_factory(engine)() as db:
        create_admin(db, args.email, pw)
    print("Admin created.")
    return 0


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    p = argparse.ArgumentParser(prog="openguard_server.manage")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("initdb").set_defaults(fn=cmd_initdb)
    sub.add_parser("seed").set_defaults(fn=cmd_seed)
    sub.add_parser("migrate").set_defaults(fn=cmd_migrate)
    r = sub.add_parser("run")
    r.add_argument("--host", default="127.0.0.1")
    r.add_argument("--port", type=int, default=0)
    r.set_defaults(fn=cmd_run)
    pg = sub.add_parser("purge")
    pg.add_argument("--days", type=int, default=0)
    pg.set_defaults(fn=cmd_purge)
    sub.add_parser("print-pin").set_defaults(fn=cmd_print_pin)
    ca = sub.add_parser("create-admin")
    ca.add_argument("email")
    ca.set_defaults(fn=cmd_create_admin)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
