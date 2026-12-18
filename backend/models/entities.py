"""SQLAlchemy 2.0 ORM entities for SENTINEL-CL."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from ..core.database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    username = Column(String(100), nullable=True, index=True)
    password_hash = Column(String(255), nullable=True)
    role = Column(String(32), nullable=False, default="analyst")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=_utcnow)


class Sample(Base):
    __tablename__ = "samples"

    id = Column(String(36), primary_key=True, default=_uuid)
    sha256 = Column(String(64), unique=True, index=True, nullable=False)
    md5 = Column(String(32), index=True, nullable=True)
    sha1 = Column(String(40), index=True, nullable=True)
    file_size = Column(Integer, nullable=False)
    file_type = Column(String(64), nullable=False, default="unknown")
    mime_type = Column(String(128), nullable=False, default="application/octet-stream")
    original_filename = Column(String(255), nullable=False)
    is_pe = Column(Boolean, nullable=False, default=False)
    pe_valid = Column(Boolean, nullable=False, default=False)
    storage_path = Column(String(512), nullable=True)
    retention_expires_at = Column(DateTime(timezone=True), nullable=True)
    pe_metadata_json = Column(Text, nullable=True)
    first_seen_at = Column(DateTime(timezone=True), server_default=func.now())
    last_seen_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=_utcnow)

    scans = relationship("Scan", back_populates="sample")
    indicators = relationship("ExtractedIndicator", back_populates="sample", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    sample_id = Column(String(36), ForeignKey("samples.id", ondelete="SET NULL"), nullable=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    filename = Column(String(255), nullable=False, default="unknown.file")
    sha256 = Column(String(64), index=True, nullable=True)

    # Core static/PE metrics
    entropy = Column(Float, nullable=True)
    api_calls = Column(Integer, nullable=True)
    imports_count = Column(Integer, nullable=True)
    sections_count = Column(Integer, nullable=True)
    strings_count = Column(Integer, nullable=True)
    file_size = Column(Integer, nullable=True)

    # Classification outputs
    analysis_mode = Column(String(32), nullable=False, default="heuristic")
    model_version = Column(String(64), nullable=True)
    verdict = Column(String(64), nullable=True)
    predicted_class = Column(String(64), nullable=True)
    confidence = Column(Float, nullable=True)
    uncertainty_score = Column(Float, nullable=True)
    risk_score = Column(Float, nullable=True)
    risk_level = Column(String(32), nullable=True)
    threat_family = Column(String(128), nullable=True)
    strategy = Column(String(64), nullable=True)
    explanation = Column(Text, nullable=True)

    # Structured evidence & XAI JSON blobs
    calibrated_probs_json = Column(Text, nullable=True)
    feature_contributions_json = Column(Text, nullable=True)
    stages_json = Column(Text, nullable=True)
    evidence_json = Column(Text, nullable=True)
    limitations_json = Column(Text, nullable=True)
    mitre_techniques_json = Column(Text, nullable=True)
    pe_metadata_json = Column(Text, nullable=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    sample = relationship("Sample", back_populates="scans")
    indicators = relationship("ExtractedIndicator", back_populates="scan", cascade="all, delete-orphan")


class ExtractedIndicator(Base):
    __tablename__ = "extracted_indicators"

    id = Column(Integer, primary_key=True, index=True)
    sample_id = Column(String(36), ForeignKey("samples.id", ondelete="CASCADE"), nullable=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    indicator_type = Column(String(48), nullable=False, index=True)
    value = Column(String(512), nullable=False, index=True)
    category = Column(String(64), nullable=True)
    confidence = Column(Float, nullable=True)
    source = Column(String(64), nullable=False, default="static_analysis")
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    sample = relationship("Sample", back_populates="indicators")
    scan = relationship("Scan", back_populates="indicators")

    __table_args__ = (
        Index("ix_indicator_type_value", "indicator_type", "value"),
    )


class MalwareFamily(Base):
    __tablename__ = "malware_families"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, nullable=False, index=True)
    category = Column(String(64), nullable=False, index=True)
    icon = Column(String(16), nullable=True)
    color = Column(String(32), nullable=True)
    description = Column(Text, nullable=False)
    behavior = Column(Text, nullable=False)
    examples = Column(String(255), nullable=True)
    mitre_techniques_json = Column(Text, nullable=True)
    task_order = Column(Integer, nullable=False, default=1)


class ModelVersion(Base):
    __tablename__ = "model_versions"

    id = Column(Integer, primary_key=True, index=True)
    version = Column(String(64), unique=True, nullable=False, index=True)
    model_type = Column(String(64), nullable=False)
    analysis_mode = Column(String(32), nullable=False, default="ml_inference")
    artifact_path = Column(String(512), nullable=False)
    feature_schema_version = Column(String(32), nullable=False, default="v1")
    classes_json = Column(Text, nullable=False)
    is_active = Column(Boolean, nullable=False, default=False, index=True)
    is_calibrated = Column(Boolean, nullable=False, default=False)
    calibration_method = Column(String(64), nullable=True)
    dataset_version = Column(String(64), nullable=True)
    training_seed = Column(Integer, nullable=True)
    metadata_json = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    evaluations = relationship("EvaluationRun", back_populates="model_version_rel", cascade="all, delete-orphan")


class EvaluationRun(Base):
    __tablename__ = "evaluation_runs"

    id = Column(Integer, primary_key=True, index=True)
    model_version_id = Column(Integer, ForeignKey("model_versions.id", ondelete="CASCADE"), nullable=False, index=True)
    model_version = Column(String(64), nullable=False, index=True)
    dataset_version = Column(String(64), nullable=False)
    run_type = Column(String(32), nullable=False, default="production_eval")
    accuracy = Column(Float, nullable=False)
    precision_macro = Column(Float, nullable=False)
    recall_macro = Column(Float, nullable=False)
    f1_macro = Column(Float, nullable=False)
    f1_weighted = Column(Float, nullable=False)
    roc_auc = Column(Float, nullable=True)
    pr_auc = Column(Float, nullable=True)
    brier_score = Column(Float, nullable=True)
    ece = Column(Float, nullable=True)
    fpr = Column(Float, nullable=True)
    fnr = Column(Float, nullable=True)
    per_class_json = Column(Text, nullable=False)
    confusion_matrix_json = Column(Text, nullable=False)
    sample_count = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    model_version_rel = relationship("ModelVersion", back_populates="evaluations")


class TrainingExperiment(Base):
    __tablename__ = "training_experiments"

    id = Column(String(36), primary_key=True, default=_uuid)
    name = Column(String(128), nullable=False)
    dataset_version = Column(String(64), nullable=False)
    seed = Column(Integer, nullable=False)
    num_tasks = Column(Integer, nullable=False)
    num_classes = Column(Integer, nullable=False)
    epochs_per_task = Column(Integer, nullable=False)
    status = Column(String(32), nullable=False, default="completed")
    config_json = Column(Text, nullable=False)
    summary_json = Column(Text, nullable=True)
    created_by = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    replay_runs = relationship("ReplayExperiment", back_populates="experiment", cascade="all, delete-orphan")


class ReplayExperiment(Base):
    __tablename__ = "replay_experiments"

    id = Column(Integer, primary_key=True, index=True)
    experiment_id = Column(String(36), ForeignKey("training_experiments.id", ondelete="CASCADE"), nullable=False, index=True)
    strategy = Column(String(48), nullable=False, index=True)
    replay_samples_per_class = Column(Integer, nullable=False, default=0)
    average_accuracy = Column(Float, nullable=False)
    final_accuracy = Column(Float, nullable=False)
    forgetting_measure = Column(Float, nullable=False)
    backward_transfer = Column(Float, nullable=False)
    forward_transfer = Column(Float, nullable=True)
    per_task_accuracy_json = Column(Text, nullable=False)
    class_retention_json = Column(Text, nullable=False)
    confusion_matrix_json = Column(Text, nullable=True)
    per_class_metrics_json = Column(Text, nullable=True)
    checkpoint_version = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    experiment = relationship("TrainingExperiment", back_populates="replay_runs")


class ThreatIntelRecord(Base):
    __tablename__ = "threat_intel_records"

    id = Column(Integer, primary_key=True, index=True)
    indicator_type = Column(String(32), nullable=False, index=True)
    indicator_value = Column(String(512), nullable=False, index=True)
    provider = Column(String(48), nullable=False, index=True)
    status = Column(String(32), nullable=False)
    verdict = Column(String(64), nullable=True)
    summary = Column(Text, nullable=True)
    raw_payload_json = Column(Text, nullable=True)
    provenance_url = Column(String(512), nullable=True)
    retrieved_at = Column(DateTime(timezone=True), server_default=func.now())
    expires_at = Column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint("indicator_type", "indicator_value", "provider", name="uq_ti_indicator_provider"),
    )


class SandboxSubmission(Base):
    __tablename__ = "sandbox_submissions"

    id = Column(String(36), primary_key=True, default=_uuid)
    sample_id = Column(String(36), ForeignKey("samples.id", ondelete="SET NULL"), nullable=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="SET NULL"), nullable=True, index=True)
    provider = Column(String(32), nullable=False, default="cape")
    external_job_id = Column(String(128), nullable=True, index=True)
    status = Column(String(32), nullable=False, default="pending")
    submitted_by = Column(String(255), nullable=True)
    behavioral_summary_json = Column(Text, nullable=True)
    process_tree_json = Column(Text, nullable=True)
    file_modifications_json = Column(Text, nullable=True)
    registry_modifications_json = Column(Text, nullable=True)
    network_activity_json = Column(Text, nullable=True)
    error_message = Column(Text, nullable=True)
    submitted_at = Column(DateTime(timezone=True), server_default=func.now())
    completed_at = Column(DateTime(timezone=True), nullable=True)


class InvestigationCase(Base):
    __tablename__ = "investigation_cases"

    id = Column(String(36), primary_key=True, default=_uuid)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(32), nullable=False, default="medium")
    status = Column(String(32), nullable=False, default="open", index=True)
    created_by = Column(String(255), nullable=True)
    sample_ids_json = Column(Text, nullable=False, default="[]")
    tags_json = Column(Text, nullable=False, default="[]")
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=_utcnow)

    notes = relationship("InvestigationNote", back_populates="case", cascade="all, delete-orphan")


class InvestigationNote(Base):
    __tablename__ = "investigation_notes"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(String(36), ForeignKey("investigation_cases.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="SET NULL"), nullable=True, index=True)
    author_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    author_email = Column(String(255), nullable=True)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    case = relationship("InvestigationCase", back_populates="notes")


class SampleRelationship(Base):
    __tablename__ = "sample_relationships"

    id = Column(Integer, primary_key=True, index=True)
    source_type = Column(String(48), nullable=False, index=True)
    source_id = Column(String(256), nullable=False, index=True)
    target_type = Column(String(48), nullable=False, index=True)
    target_id = Column(String(256), nullable=False, index=True)
    relationship_type = Column(String(64), nullable=False, index=True)
    weight = Column(Float, nullable=False, default=1.0)
    provenance = Column(String(128), nullable=False)
    evidence_json = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("ix_rel_src_tgt", "source_type", "source_id", "target_type", "target_id"),
    )


class ChatConversation(Base):
    __tablename__ = "chat_conversations"

    id = Column(String(36), primary_key=True, default=_uuid)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id", ondelete="SET NULL"), nullable=True, index=True)
    title = Column(String(200), nullable=False, default="Security Investigation")
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    messages = relationship("ChatMessage", back_populates="conversation", cascade="all, delete-orphan")


class ChatMessage(Base):
    __tablename__ = "chat_messages"

    id = Column(Integer, primary_key=True, index=True)
    conversation_id = Column(String(36), ForeignKey("chat_conversations.id", ondelete="CASCADE"), nullable=False, index=True)
    role = Column(String(24), nullable=False)
    content = Column(Text, nullable=False)
    provider = Column(String(48), nullable=True)
    evidence_refs_json = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    conversation = relationship("ChatConversation", back_populates="messages")


class ChatLog(Base):
    __tablename__ = "chat_logs"

    id = Column(Integer, primary_key=True, index=True)
    message = Column(Text, nullable=False)
    response = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    actor_email = Column(String(255), nullable=True)
    action = Column(String(64), nullable=False, index=True)
    resource_type = Column(String(64), nullable=True)
    resource_id = Column(String(128), nullable=True)
    ip_address = Column(String(64), nullable=True)
    status = Column(String(32), nullable=False, default="success")
    details_json = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)
