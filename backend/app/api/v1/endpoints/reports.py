import os
import json
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse, Response
from sqlalchemy.orm import Session
from backend.app.db.base import get_db
from backend.app.db.models.models import Analysis
from backend.app.core.config import settings
from backend.app.engine.reporting.generator import ReportGenerator

router = APIRouter()

def _serialize_analysis_to_dict(analysis: Analysis) -> dict:
    metadata_dict = {}
    if analysis.metadata_rel:
        perms = []
        comp = {}
        if analysis.metadata_rel.permissions_json:
            try:
                perms = json.loads(analysis.metadata_rel.permissions_json)
            except Exception:
                pass
        if analysis.metadata_rel.exported_components_json:
            try:
                comp = json.loads(analysis.metadata_rel.exported_components_json)
            except Exception:
                pass

        metadata_dict = {
            "sha256": analysis.metadata_rel.sha256,
            "md5": analysis.metadata_rel.md5,
            "package_name": analysis.metadata_rel.package_name,
            "version_name": analysis.metadata_rel.version_name,
            "version_code": analysis.metadata_rel.version_code,
            "min_sdk": analysis.metadata_rel.min_sdk,
            "target_sdk": analysis.metadata_rel.target_sdk,
            "total_files": analysis.metadata_rel.total_files,
            "permissions": perms,
            "exported_components": comp
        }

    findings_list = []
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in analysis.findings:
        sev = f.severity.upper()
        if sev in sev_counts:
            sev_counts[sev] += 1
        evidence_list = [{"snippet": ev.snippet, "context_type": ev.context_type} for ev in f.evidence_items]
        findings_list.append({
            "id": f.id,
            "rule_id": f.rule_id,
            "title": f.title,
            "category": f.category,
            "severity": f.severity,
            "confidence": f.confidence,
            "cwe_id": f.cwe_id,
            "description": f.description,
            "remediation": f.remediation,
            "target_file": f.target_file,
            "line_number": f.line_number,
            "evidence_items": evidence_list
        })

    return {
        "id": analysis.id,
        "filename": analysis.filename,
        "file_size": analysis.file_size,
        "status": analysis.status,
        "risk_score": analysis.risk_score,
        "risk_level": analysis.risk_level,
        "created_at": str(analysis.created_at),
        "completed_at": str(analysis.completed_at),
        "metadata": metadata_dict,
        "findings": findings_list,
        "severity_counts": sev_counts
    }

@router.get("/analyses/{analysis_id}/reports/json", tags=["Reports"])
def export_json_report(analysis_id: str, db: Session = Depends(get_db)):
    analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")

    data = _serialize_analysis_to_dict(analysis)
    json_bytes = json.dumps(data, indent=2).encode("utf-8")
    filename = f"DroidSleuth_{analysis.filename}_{analysis_id[:8]}.json"

    return Response(
        content=json_bytes,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )

@router.get("/analyses/{analysis_id}/reports/pdf", tags=["Reports"])
def export_pdf_report(analysis_id: str, db: Session = Depends(get_db)):
    analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")

    reports_dir = os.path.join(settings.TEMP_DIR, "reports")
    os.makedirs(reports_dir, exist_ok=True)
    pdf_path = os.path.join(reports_dir, f"report_{analysis_id}.pdf")

    data = _serialize_analysis_to_dict(analysis)
    ReportGenerator.generate_pdf_report(data, pdf_path)

    filename = f"DroidSleuth_{analysis.filename}_{analysis_id[:8]}.pdf"
    return FileResponse(
        path=pdf_path,
        media_type="application/pdf",
        filename=filename
    )
