"""SQLAlchemy 2 database engine, session factory, and DeclarativeBase."""

from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from sia.config import get_settings


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy ORM models."""


def build_engine(database_url: str | None = None) -> Engine:
    """Create SQLAlchemy engine for PostgreSQL (or test SQLite)."""
    url = database_url or get_settings().database_url
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, pool_pre_ping=True, connect_args=connect_args)


_default_engine: Engine | None = None
_default_session_factory: sessionmaker[Session] | None = None


def get_session_factory(database_url: str | None = None) -> sessionmaker[Session]:
    """Return a configured sessionmaker."""
    global _default_engine, _default_session_factory
    if database_url is not None:
        eng = build_engine(database_url)
        return sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False)
    if _default_session_factory is None:
        _default_engine = build_engine()
        _default_session_factory = sessionmaker(
            bind=_default_engine, autoflush=False, autocommit=False, expire_on_commit=False
        )
    return _default_session_factory


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session."""
    factory = get_session_factory()
    db = factory()
    try:
        yield db
    finally:
        db.close()
