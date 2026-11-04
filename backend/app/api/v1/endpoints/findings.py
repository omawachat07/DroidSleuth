from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from backend.app.db.base import get_db
from backend.app.db.models.models import Finding, Analysis
from backend.app.schemas.schemas import FindingResponse, EvidenceResponse

router = APIRouter()

@router.get("/analyses/{analysis_id}/findings", response_model=List[FindingResponse], tags=["Findings"])
def get_findings_for_analysis(
    analysis_id: str,
    severity: Optional[str] = Query(None, description="Filter by severity: CRITICAL, HIGH, MEDIUM, LOW, INFO"),
    category: Optional[str] = Query(None, description="Filter by category: MANIFEST, CRYPTOGRAPHY, NETWORK, STORAGE, CODE"),
    search: Optional[str] = Query(None, description="Search keyword in title or description"),
    db: Session = Depends(get_db)
):
    query = db.query(Finding).filter(Finding.analysis_id == analysis_id)

    if severity:
        query = query.filter(Finding.severity == severity.upper())
    if category:
        query = query.filter(Finding.category == category.upper())
    if search:
        search_filter = f"%{search}%"
        query = query.filter(Finding.title.ilike(search_filter) | Finding.description.ilike(search_filter))

    findings = query.all()
    results = []
    for f in findings:
        evidence_list = [
            EvidenceResponse(id=ev.id, snippet=ev.snippet, context_type=ev.context_type)
            for ev in f.evidence_items
        ]
        results.append(FindingResponse(
            id=f.id,
            analysis_id=f.analysis_id,
            rule_id=f.rule_id,
            title=f.title,
            category=f.category,
            severity=f.severity,
            confidence=f.confidence,
            description=f.description,
            remediation=f.remediation,
            cwe_id=f.cwe_id,
            target_file=f.target_file,
            line_number=f.line_number,
            evidence_items=evidence_list
        ))
    return results

@router.get("/findings/{finding_id}", response_model=FindingResponse, tags=["Findings"])
def get_finding_by_id(finding_id: str, db: Session = Depends(get_db)):
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    evidence_list = [
        EvidenceResponse(id=ev.id, snippet=ev.snippet, context_type=ev.context_type)
        for ev in finding.evidence_items
    ]
    return FindingResponse(
        id=finding.id,
        analysis_id=finding.analysis_id,
        rule_id=finding.rule_id,
        title=finding.title,
        category=finding.category,
        severity=finding.severity,
        confidence=finding.confidence,
        description=finding.description,
        remediation=finding.remediation,
        cwe_id=finding.cwe_id,
        target_file=finding.target_file,
        line_number=finding.line_number,
        evidence_items=evidence_list
    )
