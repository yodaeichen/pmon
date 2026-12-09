from contextlib import contextmanager

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import settings

engine = create_engine(
    settings.database_url,
    connect_args={"check_same_thread": False, "timeout": 30}
    if settings.database_url.startswith("sqlite")
    else {},
    future=True,
)

if settings.database_url.startswith("sqlite"):

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _):  # pragma: no cover - Infrastruktur
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@contextmanager
def session_scope():
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init_db() -> None:
    from . import models  # noqa: F401  (Modelle registrieren)

    Base.metadata.create_all(engine)
    _add_missing_columns()


# Spalten, die nach Version 1.0 dazugekommen sind (create_all ergänzt keine Spalten)
_NEW_COLUMNS = {
    "devices": {"mac": "VARCHAR(40) DEFAULT ''", "mac_manual": "BOOLEAN DEFAULT 0",
                "fragile": "BOOLEAN DEFAULT 0", "fragile_reason": "VARCHAR(200) DEFAULT ''"},
    "relays": {"install_json": "TEXT DEFAULT '{}'"},
    "tenants": {"scan_consent_at": "DATETIME", "scan_consent_by": "VARCHAR(160) DEFAULT ''",
                "scan_window": "VARCHAR(40) DEFAULT ''", "exploit_posture": "VARCHAR(10) DEFAULT 'safe'"},
}


def _add_missing_columns() -> None:
    from sqlalchemy import inspect, text

    insp = inspect(engine)
    with engine.begin() as conn:
        for table, cols in _NEW_COLUMNS.items():
            if not insp.has_table(table):
                continue
            have = {c["name"] for c in insp.get_columns(table)}
            for name, ddl in cols.items():
                if name not in have:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))
