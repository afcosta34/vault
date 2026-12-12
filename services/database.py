"""SQLAlchemy database configuration and initialization."""

from __future__ import annotations

import os
from dataclasses import dataclass

from sqlalchemy import Connection, Engine, create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from models import Base


@dataclass(frozen=True)
class Database:
    """Database resources shared by the Flask application."""

    engine: Engine
    session_factory: sessionmaker[Session]


def _database_url() -> str:
    """Read the database URL from the environment without using a fallback."""
    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        raise RuntimeError("DATABASE_URL must be configured")
    return database_url


def _sqlalchemy_url(database_url: str) -> str:
    """Use psycopg 3 explicitly for PostgreSQL URLs."""
    if database_url.startswith("postgres://"):
        database_url = "postgresql+psycopg://" + database_url[len("postgres://") :]
    elif database_url.startswith("postgresql://"):
        database_url = "postgresql+psycopg://" + database_url[len("postgresql://") :]

    if not database_url.startswith("postgresql+psycopg://"):
        raise RuntimeError("DATABASE_URL must be a PostgreSQL connection URL")
    return database_url


def create_database() -> Database:
    """Create the SQLAlchemy engine and session factory."""
    engine = create_engine(
        _sqlalchemy_url(_database_url()),
        pool_pre_ping=True,
    )
    return Database(
        engine=engine,
        session_factory=sessionmaker(bind=engine, expire_on_commit=False),
    )


def initialize_database(engine: Engine | Connection) -> None:
    """Create missing application tables without changing existing data."""
    # Importing models before create_all registers every table on Base.metadata.
    Base.metadata.create_all(bind=engine)
    # Add columns introduced after the initial non-destructive table creation.
    migration = text(
        "ALTER TABLE stripe_payment_link_deliveries "
        "ADD COLUMN IF NOT EXISTS error_message VARCHAR(1024)"
    )
    if isinstance(engine, Engine):
        with engine.begin() as connection:
            connection.execute(migration)
    else:
        engine.execute(migration)