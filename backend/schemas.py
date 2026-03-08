"""
schemas.py — Pydantic request / response schemas for SENTINEL-CL.
"""

from __future__ import annotations
from typing import List, Optional
from datetime import datetime
from pydantic import BaseModel, Field


# ── Scan ──────────────────────────────────────────────────────────────────────

class ScanRequest(BaseModel):
    """Incoming payload for POST /api/scan."""
    filename:       str   = Field(default="unknown.file", description="Original filename")
    file_size:      float = Field(default=0,   ge=0)
    entropy:        float = Field(default=0.0, ge=0.0, le=8.0)
    imports_count:  int   = Field(default=0,   ge=0)
    sections_count: int   = Field(default=0,   ge=0)
    api_calls:      int   = Field(default=0,   ge=0)
    strings_count:  int   = Field(default=0,   ge=0)
    strategy:       str   = Field(default="perclass",
                                  pattern="^(perclass|perbatch|unfiltered|noreplay)$")

    model_config = {"json_schema_extra": {
        "example": {
            "filename": "sample.exe",
            "file_size": 45056,
            "entropy": 7.2,
            "imports_count": 52,
            "sections_count": 7,
            "api_calls": 284,
            "strings_count": 85,
            "strategy": "perclass",
        }
    }}


class ScanResponse(BaseModel):
    """Response from POST /api/scan."""
    id:             Optional[int]   = None
    filename:       str
    sha256:         str
    verdict:        str
    confidence:     float
    risk_score:     float
    risk_level:     str
    threat_family:  str
    strategy:       str
    model_accuracy: float
    explanation:    str
    # Echo back features
    entropy:        float
    api_calls:      int
    imports_count:  int
    sections_count: int
    strings_count:  int
    file_size:      float
    created_at:     Optional[datetime] = None

    model_config = {"from_attributes": True}


class ScanListItem(BaseModel):
    """Lightweight scan row returned by GET /api/scans."""
    id:             int
    filename:       str
    sha256:         Optional[str]   = None
    verdict:        Optional[str]   = None
    confidence:     Optional[float] = None
    risk_score:     Optional[float] = None
    strategy:       Optional[str]   = None
    created_at:     Optional[datetime] = None

    model_config = {"from_attributes": True}


# ── Chat ──────────────────────────────────────────────────────────────────────

class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)

    model_config = {"json_schema_extra": {
        "example": {"message": "What is ransomware?"}
    }}


class ChatResponse(BaseModel):
    response: str


# ── Families ─────────────────────────────────────────────────────────────────

class FamilyItem(BaseModel):
    id:       int
    name:     str
    cat:      str
    icon:     str
    color:    str
    desc:     str
    behavior: str
    example:  str


class FamiliesResponse(BaseModel):
    families: List[FamilyItem]


# ── Users ─────────────────────────────────────────────────────────────────────

class UserCreate(BaseModel):
    email: str

class UserResponse(BaseModel):
    id:         int
    email:      str
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}
