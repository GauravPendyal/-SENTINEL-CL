"""
database.py — SQLAlchemy engine setup for SENTINEL-CL.
Uses SQLite so no external database server is needed.
"""

from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
import os

# ── Resolve DB path relative to project root ──────────────────────────────────
BASE_DIR  = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH   = os.path.join(BASE_DIR, "database", "sentinel.db")
DB_URL    = f"sqlite:///{DB_PATH}"

# ── Engine (check_same_thread=False required for SQLite + FastAPI) ────────────
engine = create_engine(
    DB_URL,
    connect_args={"check_same_thread": False},
    echo=False,         # set True to log all SQL to stdout
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


# ── Dependency for FastAPI routes ─────────────────────────────────────────────
def get_db():
    """Yield a DB session and ensure it is closed after each request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
