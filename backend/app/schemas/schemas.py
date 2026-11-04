from typing import List, Optional, Dict, Any
from datetime import datetime
from pydantic import BaseModel, Field

class EvidenceResponse(BaseModel):
    id: str
    snippet: str
    context_type: str

    model_config = {"from_attributes": True}

class FindingResponse(BaseModel):
    id: str
    analysis_id: str
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: str
    description: str
    remediation: str
    cwe_id: Optional[str] = None
    target_file: Optional[str] = None
    line_number: Optional[int] = None
    evidence_items: List[EvidenceResponse] = []

    model_config = {"from_attributes": True}

class APKMetadataResponse(BaseModel):
    sha256: str
    md5: str
    package_name: Optional[str] = None
    version_name: Optional[str] = None
    version_code: Optional[int] = None
    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None
    total_files: int
    permissions: List[str] = []
    exported_components: Dict[str, Any] = {}

    model_config = {"from_attributes": True}

class AnalysisResponse(BaseModel):
    id: str
    filename: str
    file_size: int
    status: str
    current_stage: str
    progress: int
    risk_score: int
    risk_level: str
    failure_reason: Optional[str] = None
    created_at: datetime
    completed_at: Optional[datetime] = None

    model_config = {"from_attributes": True}

class AnalysisDetailResponse(AnalysisResponse):
    metadata: Optional[APKMetadataResponse] = None
    findings: List[FindingResponse] = []
    severity_counts: Dict[str, int] = Field(default_factory=dict)

    model_config = {"from_attributes": True}

class DashboardStatsResponse(BaseModel):
    total_analyses: int
    total_findings: int
    critical_findings: int
    high_findings: int
    medium_findings: int
    low_findings: int
    info_findings: int
    average_risk_score: float
    recent_analyses: List[AnalysisResponse]
    severity_distribution: Dict[str, int]

class ReportResponse(BaseModel):
    id: str
    analysis_id: str
    report_type: str
    created_at: datetime

    model_config = {"from_attributes": True}
