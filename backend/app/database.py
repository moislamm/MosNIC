"""SQLAlchemy engine/session. Driver is ALWAYS postgresql+psycopg2://
(see config validator). Never bare postgresql:// or psycopg v3.
SQLite is supported only for unit tests (file DB, check_same_thread=False)."""
from __future__ import annotations

import os
import sys

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from .config import get_settings

settings = get_settings()

def _application_name(argv=None, environ=None) -> str:
    """pg_stat_activity label for THIS process (1.35.3).

    Explicit MOSNIC_APP_NAME wins (compose can set it per service);
    otherwise infer from argv so backend/worker/scanner connections
    are distinguishable instead of all reading "mosnic-worker"."""
    env = os.environ if environ is None else environ
    explicit = str(env.get("MOSNIC_APP_NAME") or "").strip()
    if explicit:
        return explicit[:63]
    joined = " ".join(str(a) for a in (sys.argv if argv is None else argv)).lower()
    if "celery" in joined or "worker" in joined:
        return "mosnic-worker"
    if "scanner" in joined:
        return "mosnic-scanner"
    if "scheduler" in joined:
        return "mosnic-scheduler"
    if "syslog" in joined:
        return "mosnic-syslog"
    if "alembic" in joined:
        return "mosnic-alembic"
    return "mosnic-backend"


def _pool_int(name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(os.environ.get(name, default))))
    except (TypeError, ValueError):
        return default


_connect_args = {}
_pool_kwargs: dict = {}
if settings.DATABASE_URL.startswith("sqlite"):
    _connect_args = {"check_same_thread": False}
else:
    # 1.30.0 audit (worker flakiness): bound the hang — a connect
    # that never completes waited forever (no timeout anywhere on
    # the DB path). 1.35.3: explicit pool bounds (SQLAlchemy's
    # defaults, now stated and env-tunable per process) so a burst
    # queues predictably instead of opening unbounded connections
    # across backend+worker+scanner.
    _connect_args = {"connect_timeout": 10,
                     "application_name": _application_name()}
    _pool_kwargs = {
        "pool_size": _pool_int("MOSNIC_DB_POOL_SIZE", 5, 1, 50),
        "max_overflow": _pool_int("MOSNIC_DB_MAX_OVERFLOW", 10, 0, 50),
        "pool_timeout": _pool_int("MOSNIC_DB_POOL_TIMEOUT", 30, 1, 300),
    }

engine = create_engine(
    settings.DATABASE_URL,
    pool_pre_ping=True,
    # 1.30.0 audit (worker flakiness): refresh idle pooled
    # connections — kills the 51-minute-idle class of stale socket.
    pool_recycle=1800,
    echo=settings.DEBUG,
    connect_args=_connect_args,
    **_pool_kwargs,
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
