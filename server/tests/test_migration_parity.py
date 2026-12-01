import pytest

pytest.importorskip("sqlalchemy")
alembic = pytest.importorskip("alembic")

from pathlib import Path  # noqa: E402

SERVER = Path(__file__).resolve().parents[1]


def _snapshot(engine):
    from sqlalchemy import inspect
    insp = inspect(engine)
    snap = {}
    for t in sorted(insp.get_table_names()):
        if t == "alembic_version":
            continue
        cols = {c["name"]: (type(c["type"]).__name__, getattr(c["type"], "length", None), bool(c["nullable"]))
                for c in insp.get_columns(t)}
        idx = sorted((i["name"], tuple(i["column_names"]), bool(i["unique"])) for i in insp.get_indexes(t))
        uqs = sorted(tuple(u["column_names"]) for u in insp.get_unique_constraints(t))
        fks = sorted((tuple(f["constrained_columns"]), f["referred_table"], (f.get("options") or {}).get("ondelete"))
                     for f in insp.get_foreign_keys(t))
        pk = tuple(insp.get_pk_constraint(t)["constrained_columns"])
        snap[t] = dict(cols=cols, idx=idx, pk=pk, fks=fks, uqs=uqs)
    return snap


def test_alembic_head_matches_models(tmp_path):
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine
    from openguard_server.models import Base

    url = f"sqlite:///{(tmp_path / 'migrated.db').as_posix()}"
    cfg = Config(str(SERVER / "alembic.ini"))
    cfg.set_main_option("script_location", str(SERVER / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)
    command.upgrade(cfg, "head")
    migrated = _snapshot(create_engine(url))

    url2 = f"sqlite:///{(tmp_path / 'created.db').as_posix()}"
    e2 = create_engine(url2)
    Base.metadata.create_all(e2)
    created = _snapshot(e2)
    assert migrated == created
    command.downgrade(cfg, "base")
