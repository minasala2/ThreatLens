"""Database connection (SQLAlchemy 2 + SQLite).

SQLite is a single file (`backend/data/threatifier.db`), so there is no database server to
install. Background job threads and API requests share it, so we enable WAL mode, which lets
readers and one writer work at the same time without "database is locked" errors.
"""

from collections.abc import Iterator
from datetime import datetime, timezone

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings

settings = get_settings()
settings.ensure_dirs()

engine = create_engine(
    f"sqlite:///{settings.db_path.as_posix()}",
    # FastAPI and the job runner use different threads; each gets its own session.
    connect_args={"check_same_thread": False, "timeout": 30},
)


@event.listens_for(engine, "connect")
def _sqlite_pragmas(dbapi_conn, _record) -> None:  # type: ignore[no-untyped-def]
    """Apply SQLite settings to every new connection."""
    cur = dbapi_conn.cursor()
    cur.execute("PRAGMA journal_mode=WAL")
    cur.execute("PRAGMA foreign_keys=ON")
    cur.close()


SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


class Base(DeclarativeBase):
    """Parent class of every table model."""


def utcnow() -> datetime:
    """Current time in UTC. All timestamps are stored in UTC to avoid time-zone bugs."""
    return datetime.now(timezone.utc)


def init_db() -> None:
    """Create any missing tables. Importing the models registers them on Base."""
    from app import models  # noqa: F401  (import needed for its side effect)

    Base.metadata.create_all(engine)
    add_missing_columns()


# Columns added after a table already existed. create_all() never alters an existing table, so
# each one is added here with ALTER TABLE (SQLite supports ADD COLUMN). Old rows get the default.
ADDED_COLUMNS: dict[str, dict[str, str]] = {
    "scan_results": {"final_verdict": "VARCHAR(40)", "final_basis": "VARCHAR(10)", "reputation": "JSON"},
    "alerts": {"hit_count": "INTEGER NOT NULL DEFAULT 1", "first_seen": "DATETIME", "last_seen": "DATETIME"},
}


def add_missing_columns() -> None:
    with engine.begin() as conn:
        for table, columns in ADDED_COLUMNS.items():
            existing = {row[1] for row in conn.execute(text(f"PRAGMA table_info({table})"))}
            for name, ddl in columns.items():
                if existing and name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))


def check_db() -> str:
    """Return "ok" if a trivial query works, otherwise a short error text."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return "ok"
    except Exception as exc:  # report, don't crash the health check
        return f"error: {exc.__class__.__name__}"


def get_session() -> Iterator[Session]:
    """FastAPI dependency: one session per request, always closed afterwards."""
    with SessionLocal() as session:
        yield session
