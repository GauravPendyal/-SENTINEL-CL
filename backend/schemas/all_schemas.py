"""Consolidated Pydantic v2 schemas for SENTINEL-CL endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


# -- Auth ---------------------------------------------------------------------

class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=4, max_length=255)
    username: Optional[str] = Field(default=None, min_length=2, max_length=100)
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


class UserResponse(BaseModel):
    id: int
    email: str
    username: Optional[str] = None
    role: str
    is_active: bool
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserResponse


class RoleUpdateRequest(BaseModel):
    role: str = Field(..., pattern="^(viewer|analyst|admin)$")


# -- Scan ---------------------------------------------------------------------

class ScanRequest(BaseModel):
    """Metadata-only scan payload for POST /api/scan."""
    filename: str = Field(default="unknown.file", max_length=255)
    file_size: float = Field(default=0, ge=0)
    entropy: float = Field(default=0.0, ge=0.0, le=8.0)
    imports_count: int = Field(default=0, ge=0)
    sections_count: int = Field(default=0, ge=0)
    api_calls: int = Field(default=0, ge=0)
    strings_count: int = Field(default=0, ge=0)
    strategy: str = Field(default="perclass", pattern="^(perclass|perbatch|unfiltered|noreplay)$")
    analysis_mode: str = Field(default="auto", pattern="^(auto|heuristic|ml_inference)$")


class ScanListItem(BaseModel):
    id: int
    sample_id: Optional[str] = None
    filename: str
    sha256: Optional[str] = None
    analysis_mode: Optional[str] = None
    model_version: Optional[str] = None
    verdict: Optional[str] = None
    risk_level: Optional[str] = None
    confidence: Optional[float] = None
    risk_score: Optional[float] = None
    threat_family: Optional[str] = None
    strategy: Optional[str] = None
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


# -- ML & Continual Learning --------------------------------------------------

class TrainModelRequest(BaseModel):
    model_type: str = Field(default="transfer_gan_mlp", pattern="^(calibrated_rf|transfer_gan_mlp)$")
    transfer_mode: str = Field(default="fine_tune", pattern="^(fine_tune|frozen_backbone)$")
    seed: int = Field(default=42, ge=0, le=1_000_000)
    n_samples: int = Field(default=1800, ge=300, le=20000)
    calibration_method: str = Field(default="sigmoid", pattern="^(sigmoid|isotonic|temperature_scaling)$")
    version_tag: Optional[str] = Field(default=None, max_length=64)
    activate: bool = True


class TransferAdaptRequest(BaseModel):
    base_version: Optional[str] = Field(default=None, max_length=64)
    transfer_mode: str = Field(default="fine_tune", pattern="^(fine_tune|frozen_backbone)$")
    new_samples: int = Field(default=600, ge=150, le=5000)
    replay_per_class: int = Field(default=80, ge=20, le=400)
    epochs: int = Field(default=18, ge=4, le=80)
    seed: int = Field(default=99, ge=0, le=1_000_000)
    version_tag: Optional[str] = Field(default=None, max_length=64)
    activate: bool = True


class ContinualRunRequest(BaseModel):
    name: str = Field(default="CL-Transfer-GAN Benchmark", min_length=2, max_length=120)
    strategies: List[str] = Field(
        default=[
            "noreplay",
            "standard_replay",
            "gan_unfiltered",
            "gan_perbatch",
            "gan_perclass",
            "transfer_gan_replay",
        ]
    )
    num_classes: int = Field(default=20, ge=4, le=20)
    base_classes: int = Field(default=10, ge=2, le=15)
    samples_per_class: int = Field(default=100, ge=30, le=500)
    epochs_per_task: int = Field(default=8, ge=2, le=50)
    replay_samples_per_class: int = Field(default=25, ge=5, le=200)
    seed: int = Field(default=42, ge=0, le=1_000_000)


# -- Families -----------------------------------------------------------------

class FamilyItem(BaseModel):
    id: int
    name: str
    cat: str
    icon: str
    color: str
    desc: str
    behavior: str
    example: str
    mitre: List[str] = []
    task_order: int = 1


class FamiliesResponse(BaseModel):
    families: List[FamilyItem]


# -- Threat Intel & Sandbox ---------------------------------------------------

class TILookupRequest(BaseModel):
    indicator_type: str = Field(..., pattern="^(sha256|md5|sha1|ip|domain|url|mitre_technique)$")
    indicator_value: str = Field(..., min_length=2, max_length=500)
    providers: Optional[List[str]] = None


class SandboxSubmitRequest(BaseModel):
    scan_id: int = Field(..., ge=1)


# -- Investigation Cases ------------------------------------------------------

class CaseCreateRequest(BaseModel):
    title: str = Field(..., min_length=2, max_length=200)
    description: Optional[str] = Field(default="", max_length=4000)
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    sample_ids: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)


class CaseUpdateRequest(BaseModel):
    status: Optional[str] = Field(default=None, pattern="^(open|in_progress|closed)$")
    severity: Optional[str] = Field(default=None, pattern="^(low|medium|high|critical)$")
    sample_ids: Optional[List[str]] = None
    tags: Optional[List[str]] = None


class CaseNoteRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=4000)
    scan_id: Optional[int] = None


# -- Chat ---------------------------------------------------------------------

class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    conversation_id: Optional[str] = None
    scan_id: Optional[int] = None


class ChatResponse(BaseModel):
    conversation_id: str
    scan_id: Optional[int] = None
    response: str
    provider: str
    evidence_refs: Optional[Dict[str, Any]] = None


# -- Audit --------------------------------------------------------------------

class AuditLogItem(BaseModel):
    id: int
    actor_email: Optional[str] = None
    action: str
    resource_type: Optional[str] = None
    resource_id: Optional[str] = None
    ip_address: Optional[str] = None
    status: str
    details_json: Optional[str] = None
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}
