"""
models.py — SQLAlchemy ORM models for SENTINEL-CL.

Tables
------
Users    – registered users (email + created_at)
Scans    – every scan result with full feature data
ChatLogs – AI assistant conversation history
"""

from sqlalchemy import Column, Integer, String, Float, DateTime
from sqlalchemy.sql import func
from .database import Base


class User(Base):
    __tablename__ = "users"

    id         = Column(Integer, primary_key=True, index=True)
    email      = Column(String, unique=True, index=True, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    def __repr__(self):
        return f"<User id={self.id} email={self.email}>"


class Scan(Base):
    __tablename__ = "scans"

    id             = Column(Integer, primary_key=True, index=True)
    filename       = Column(String,  nullable=False, default="unknown.file")
    sha256         = Column(String,  index=True)

    # PE features
    entropy        = Column(Float,   nullable=True)
    api_calls      = Column(Integer, nullable=True)
    imports_count  = Column(Integer, nullable=True)
    sections_count = Column(Integer, nullable=True)
    strings_count  = Column(Integer, nullable=True)
    file_size      = Column(Integer, nullable=True)

    # Classification outputs
    verdict        = Column(String,  nullable=True)   # "Malware Detected" | "Suspicious File" | "File is Clean"
    confidence     = Column(Float,   nullable=True)   # 0–100
    risk_score     = Column(Float,   nullable=True)   # 0–100
    threat_family  = Column(String,  nullable=True)
    strategy       = Column(String,  nullable=True)   # perclass | perbatch | unfiltered | noreplay
    explanation    = Column(String,  nullable=True)

    created_at     = Column(DateTime(timezone=True), server_default=func.now())

    def __repr__(self):
        return f"<Scan id={self.id} file={self.filename} verdict={self.verdict}>"


class ChatLog(Base):
    __tablename__ = "chat_logs"

    id         = Column(Integer, primary_key=True, index=True)
    message    = Column(String, nullable=False)
    response   = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    def __repr__(self):
        return f"<ChatLog id={self.id}>"
