import uuid
from datetime import datetime, timezone
from sqlalchemy import Column, String, Integer, BigInteger, Text, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from backend.app.db.base import Base

def generate_uuid() -> str:
    return str(uuid.uuid4())

class Analysis(Base):
    __tablename__ = "analyses"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    filename = Column(String(255), nullable=False)
    file_size = Column(BigInteger, nullable=False, default=0)
    status = Column(String(50), nullable=False, default="QUEUED")
    current_stage = Column(String(100), nullable=False, default="INITIALIZING")
    progress = Column(Integer, nullable=False, default=0)
    risk_score = Column(Integer, nullable=False, default=0)
    risk_level = Column(String(50), nullable=False, default="SECURE")
    failure_reason = Column(Text, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    completed_at = Column(DateTime, nullable=True)

    metadata_rel = relationship("APKMetadata", back_populates="analysis", uselist=False, cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="analysis", cascade="all, delete-orphan")
    reports = relationship("Report", back_populates="analysis", cascade="all, delete-orphan")

class APKMetadata(Base):
    __tablename__ = "apk_metadata"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    analysis_id = Column(String(36), ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False, unique=True)
    sha256 = Column(String(64), nullable=False)
    md5 = Column(String(32), nullable=False)
    package_name = Column(String(255), nullable=True)
    version_name = Column(String(100), nullable=True)
    version_code = Column(Integer, nullable=True)
    min_sdk = Column(Integer, nullable=True)
    target_sdk = Column(Integer, nullable=True)
    total_files = Column(Integer, nullable=False, default=0)
    permissions_json = Column(Text, nullable=True)
    exported_components_json = Column(Text, nullable=True)

    analysis = relationship("Analysis", back_populates="metadata_rel")

class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id = Column(String(100), primary_key=True)
    title = Column(String(255), nullable=False)
    category = Column(String(100), nullable=False)
    default_severity = Column(String(50), nullable=False)
    description = Column(Text, nullable=False)
    remediation = Column(Text, nullable=False)
    cwe_id = Column(String(50), nullable=True)

class Finding(Base):
    __tablename__ = "findings"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    analysis_id = Column(String(36), ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False)
    rule_id = Column(String(100), nullable=False)
    title = Column(String(255), nullable=False)
    category = Column(String(100), nullable=False)
    severity = Column(String(50), nullable=False)
    confidence = Column(String(50), nullable=False)
    description = Column(Text, nullable=False)
    remediation = Column(Text, nullable=False)
    cwe_id = Column(String(50), nullable=True)
    target_file = Column(String(500), nullable=True)
    line_number = Column(Integer, nullable=True)

    analysis = relationship("Analysis", back_populates="findings")
    evidence_items = relationship("Evidence", back_populates="finding", cascade="all, delete-orphan")

class Evidence(Base):
    __tablename__ = "evidence"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    finding_id = Column(String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False)
    snippet = Column(Text, nullable=False)
    context_type = Column(String(100), nullable=False)

    finding = relationship("Finding", back_populates="evidence_items")

class Report(Base):
    __tablename__ = "reports"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    analysis_id = Column(String(36), ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False)
    report_type = Column(String(50), nullable=False)
    file_path = Column(String(500), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    analysis = relationship("Analysis", back_populates="reports")
