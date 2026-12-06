"""SQLAlchemy engine/session. Driver is ALWAYS postgresql+psycopg2://
(see config validator). Never bare postgresql:// or psycopg v3.
SQLite is supported only for unit tests (file DB, check_same_thread=False)."""
from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

from .config import get_settings

settings = get_settings()

_connect_args = {}
if settings.DATABASE_URL.startswith("sqlite"):
    _connect_args = {"check_same_thread": False}
else:
    # 1.30.0 audit (worker flakiness): bound the hang — a connect
    # that never completes waited forever (no timeout anywhere on
    # the DB path). application_name attributes connections in
    # pg_stat_activity (this engine is shared with the backend, so
    # the backend's connections carry the same name — distinguish
    # processes by backend pid).
    _connect_args = {"connect_timeout": 10, "application_name": "mosnic-worker"}

engine = create_engine(
    settings.DATABASE_URL,
    pool_pre_ping=True,
    # 1.30.0 audit (worker flakiness): refresh idle pooled
    # connections — kills the 51-minute-idle class of stale socket.
    pool_recycle=1800,
    echo=settings.DEBUG,
    connect_args=_connect_args,
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
