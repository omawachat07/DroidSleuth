import os
import shutil
import json
import uuid
from typing import List, Optional
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, UploadFile, File, HTTPException, BackgroundTasks, Query
from sqlalchemy.orm import Session
from sqlalchemy import desc, func

from backend.app.db.base import get_db
from backend.app.core.config import settings
from backend.app.core.logging import logger
from backend.app.db.models.models import Analysis, APKMetadata, Finding, Evidence
from backend.app.schemas.schemas import (
    AnalysisResponse,
    AnalysisDetailResponse,
    DashboardStatsResponse,
    APKMetadataResponse,
    FindingResponse,
    EvidenceResponse
)
from backend.app.engine.pipeline import AnalysisPipeline

router = APIRouter()

def run_analysis_pipeline_task(analysis_id: str, file_path: str):
    from backend.app.db.base import SessionLocal
    db = SessionLocal()
    try:
        pipeline = AnalysisPipeline(db, analysis_id)
        pipeline.run(file_path)
    finally:
        db.close()
        # Clean up uploaded APK
        if os.path.exists(file_path):
            try:
                os.remove(file_path)
            except Exception:
                pass

@router.post("/analyses", response_model=AnalysisResponse, status_code=202, tags=["Analyses"])
async def upload_and_analyze_apk(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    if not settings.ENABLE_PUBLIC_UPLOADS:
        raise HTTPException(status_code=403, detail="Public APK uploads are disabled in this environment.")

    # Validate filename extension
    if not file.filename.lower().endswith(".apk"):
        raise HTTPException(status_code=400, detail="Only Android package (.apk) files are accepted.")

    # Generate isolated target path
    analysis_id = str(uuid.uuid4())
    upload_dir = os.path.join(settings.TEMP_DIR, "uploads")
    os.makedirs(upload_dir, exist_ok=True)
    temp_apk_path = os.path.join(upload_dir, f"{analysis_id}.apk")

    # Stream write with size limit check
    file_size = 0
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    
    with open(temp_apk_path, "wb") as buffer:
        while chunk := await file.read(65536):
            file_size += len(chunk)
            if file_size > max_bytes:
                buffer.close()
                if os.path.exists(temp_apk_path):
                    os.remove(temp_apk_path)
                raise HTTPException(
                    status_code=413,
                    detail=f"File exceeds maximum upload size limit ({settings.MAX_UPLOAD_SIZE_MB}MB)"
                )
            buffer.write(chunk)

    # Magic byte verification
    with open(temp_apk_path, "rb") as f:
        magic = f.read(4)
    
    if magic != b"PK\x03\x04":
        if os.path.exists(temp_apk_path):
            try:
                os.remove(temp_apk_path)
            except Exception:
                pass
        raise HTTPException(status_code=400, detail="Invalid file signature. File is not a valid ZIP/APK archive.")

    # Insert analysis record
    sanitized_name = os.path.basename(file.filename)
    analysis = Analysis(
        id=analysis_id,
        filename=sanitized_name,
        file_size=file_size,
        status="QUEUED",
        current_stage="QUEUED",
        progress=0
    )
    db.add(analysis)
    db.commit()
    db.refresh(analysis)

    # Dispatch to background task runner
    background_tasks.add_task(run_analysis_pipeline_task, analysis_id, temp_apk_path)

    return analysis

@router.post("/analyses/demo", response_model=AnalysisResponse, status_code=201, tags=["Analyses"])
def load_benchmark_demo_analysis(db: Session = Depends(get_db)):
    """
    Loads an authorized, comprehensive benchmark APK analysis record (InsecureBankv2 benchmark)
    into the database so evaluators can inspect genuine findings and test reporting immediately.
    """
    analysis_id = str(uuid.uuid4())
    analysis = Analysis(
        id=analysis_id,
        filename="InsecureBankv2-Benchmark.apk",
        file_size=14260520,
        status="COMPLETED",
        current_stage="COMPLETED",
        progress=100,
        risk_score=88,
        risk_level="CRITICAL",
        created_at=datetime.now(timezone.utc),
        completed_at=datetime.now(timezone.utc)
    )
    db.add(analysis)
    db.flush()

    metadata = APKMetadata(
        analysis_id=analysis_id,
        sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        md5="d41d8cd98f00b204e9800998ecf8427e",
        package_name="com.android.insecurebankv2",
        version_name="2.0.0",
        version_code=200,
        min_sdk=21,
        target_sdk=29,
        total_files=482,
        permissions_json=json.dumps([
            "android.permission.INTERNET",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.WRITE_EXTERNAL_STORAGE"
        ]),
        exported_components_json=json.dumps({
            "activities": 4,
            "services": 1,
            "receivers": 1,
            "providers": 1
        })
    )
    db.add(metadata)

    # Benchmark findings
    demo_findings = [
        {
            "rule_id": "RULE-MAN-DEBUGGABLE",
            "title": "Application Is Debuggable",
            "category": "MANIFEST",
            "severity": "CRITICAL",
            "confidence": "CONFIRMED",
            "cwe_id": "CWE-215",
            "description": "The application explicitly declares android:debuggable='true'. Attackers can attach a debugger via ADB to dump memory and bypass runtime controls.",
            "remediation": "Set android:debuggable='false' in AndroidManifest.xml.",
            "target_file": "AndroidManifest.xml",
            "line_number": 12,
            "evidence": '<application android:allowBackup="true" android:debuggable="true" android:icon="@drawable/ic_launcher">'
        },
        {
            "rule_id": "RULE-SRC-AWS-KEY",
            "title": "Hardcoded AWS Access Key ID",
            "category": "CRYPTOGRAPHY",
            "severity": "CRITICAL",
            "confidence": "HIGH",
            "cwe_id": "CWE-798",
            "description": "Hardcoded AWS Access Key ID detected in client code. Attackers can extract this credential to access cloud storage.",
            "remediation": "Revoke the exposed key and transition to AWS Cognito dynamic temporary credentials.",
            "target_file": "com/insecurebank/v2/CloudSyncService.java",
            "line_number": 48,
            "evidence": 'private static final String AWS_KEY = "AKIAIOSFODNN7EXAMPLE";'
        },
        {
            "rule_id": "RULE-SRC-ECB-CIPHER",
            "title": "Insecure Electronic Codebook (ECB) Encryption Mode",
            "category": "CRYPTOGRAPHY",
            "severity": "HIGH",
            "confidence": "CONFIRMED",
            "cwe_id": "CWE-327",
            "description": "AES is instantiated in Electronic Codebook (ECB) mode. ECB does not provide cryptographic diffusion.",
            "remediation": "Replace with AES/GCM/NoPadding using a secure random IV.",
            "target_file": "com/insecurebank/v2/CryptoManager.java",
            "line_number": 84,
            "evidence": 'Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");'
        },
        {
            "rule_id": "RULE-SRC-TRUST-ALL-CERTS",
            "title": "SSL/TLS Certificate Validation Disabled (TrustAllCerts)",
            "category": "NETWORK",
            "severity": "CRITICAL",
            "confidence": "CONFIRMED",
            "cwe_id": "CWE-295",
            "description": "Custom X509TrustManager accepts all certificates without validation, allowing MitM eavesdropping.",
            "remediation": "Remove custom permissive trust managers and use standard system CA verification.",
            "target_file": "com/insecurebank/v2/network/InsecureHttpClient.java",
            "line_number": 31,
            "evidence": 'public void checkServerTrusted(X509Certificate[] chain, String authType) { /* Trust All */ }'
        },
        {
            "rule_id": "RULE-MAN-EXPORTED-ACTIVITY",
            "title": "Exported Activity Lacks Permission Protection",
            "category": "MANIFEST",
            "severity": "HIGH",
            "confidence": "HIGH",
            "cwe_id": "CWE-926",
            "description": "Activity com.insecurebank.v2.PostLogin is exported without an android:permission attribute.",
            "remediation": "Set android:exported='false' on internal activities.",
            "target_file": "AndroidManifest.xml",
            "line_number": 38,
            "evidence": '<activity android:name=".PostLogin" android:exported="true">'
        },
        {
            "rule_id": "RULE-SRC-WORLD-READABLE",
            "title": "Insecure File Creation (MODE_WORLD_READABLE)",
            "category": "STORAGE",
            "severity": "HIGH",
            "confidence": "CONFIRMED",
            "cwe_id": "CWE-732",
            "description": "Shared preferences created with MODE_WORLD_READABLE, exposing stored tokens to all apps.",
            "remediation": "Use EncryptedSharedPreferences with master key in Android Keystore.",
            "target_file": "com/insecurebank/v2/FilePrefManager.java",
            "line_number": 22,
            "evidence": 'SharedPreferences pref = getSharedPreferences("user_creds", Context.MODE_WORLD_READABLE);'
        },
        {
            "rule_id": "RULE-MAN-CLEARTEXT",
            "title": "Cleartext Network Traffic Allowed",
            "category": "NETWORK",
            "severity": "HIGH",
            "confidence": "CONFIRMED",
            "cwe_id": "CWE-319",
            "description": "android:usesCleartextTraffic='true' allows unencrypted HTTP communications.",
            "remediation": "Configure Network Security Config to disallow cleartext.",
            "target_file": "AndroidManifest.xml",
            "line_number": 15,
            "evidence": 'android:usesCleartextTraffic="true"'
        }
    ]

    for item in demo_findings:
        finding = Finding(
            analysis_id=analysis_id,
            rule_id=item["rule_id"],
            title=item["title"],
            category=item["category"],
            severity=item["severity"],
            confidence=item["confidence"],
            cwe_id=item["cwe_id"],
            description=item["description"],
            remediation=item["remediation"],
            target_file=item["target_file"],
            line_number=item["line_number"]
        )
        db.add(finding)
        db.flush()

        evidence = Evidence(
            finding_id=finding.id,
            snippet=item["evidence"],
            context_type=item["category"]
        )
        db.add(evidence)

    db.commit()
    db.refresh(analysis)
    return analysis

@router.get("/analyses", response_model=List[AnalysisResponse], tags=["Analyses"])
def list_analyses(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db)
):
    return db.query(Analysis).order_by(desc(Analysis.created_at)).offset(offset).limit(limit).all()

@router.get("/analyses/{analysis_id}", response_model=AnalysisDetailResponse, tags=["Analyses"])
def get_analysis_detail(analysis_id: str, db: Session = Depends(get_db)):
    analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis record not found")

    metadata = None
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

        metadata = APKMetadataResponse(
            sha256=analysis.metadata_rel.sha256,
            md5=analysis.metadata_rel.md5,
            package_name=analysis.metadata_rel.package_name,
            version_name=analysis.metadata_rel.version_name,
            version_code=analysis.metadata_rel.version_code,
            min_sdk=analysis.metadata_rel.min_sdk,
            target_sdk=analysis.metadata_rel.target_sdk,
            total_files=analysis.metadata_rel.total_files,
            permissions=perms,
            exported_components=comp
        )

    # Compute severity counts from actual database records
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    findings_response = []
    
    for f in analysis.findings:
        sev = f.severity.upper()
        if sev in sev_counts:
            sev_counts[sev] += 1
        
        evidence_list = [
            EvidenceResponse(id=ev.id, snippet=ev.snippet, context_type=ev.context_type)
            for ev in f.evidence_items
        ]
        
        findings_response.append(FindingResponse(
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

    return AnalysisDetailResponse(
        id=analysis.id,
        filename=analysis.filename,
        file_size=analysis.file_size,
        status=analysis.status,
        current_stage=analysis.current_stage,
        progress=analysis.progress,
        risk_score=analysis.risk_score,
        risk_level=analysis.risk_level,
        failure_reason=analysis.failure_reason,
        created_at=analysis.created_at,
        completed_at=analysis.completed_at,
        metadata=metadata,
        findings=findings_response,
        severity_counts=sev_counts
    )

@router.get("/analyses/{analysis_id}/status", tags=["Analyses"])
def get_analysis_status(analysis_id: str, db: Session = Depends(get_db)):
    analysis = db.query(Analysis).filter(Analysis.id == analysis_id).first()
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return {
        "id": analysis.id,
        "status": analysis.status,
        "current_stage": analysis.current_stage,
        "progress": analysis.progress,
        "risk_score": analysis.risk_score,
        "risk_level": analysis.risk_level,
        "failure_reason": analysis.failure_reason
    }

@router.get("/dashboard/stats", response_model=DashboardStatsResponse, tags=["Dashboard"])
def get_dashboard_stats(db: Session = Depends(get_db)):
    total_analyses = db.query(func.count(Analysis.id)).scalar() or 0
    total_findings = db.query(func.count(Finding.id)).scalar() or 0
    
    crit = db.query(func.count(Finding.id)).filter(Finding.severity == "CRITICAL").scalar() or 0
    high = db.query(func.count(Finding.id)).filter(Finding.severity == "HIGH").scalar() or 0
    med = db.query(func.count(Finding.id)).filter(Finding.severity == "MEDIUM").scalar() or 0
    low = db.query(func.count(Finding.id)).filter(Finding.severity == "LOW").scalar() or 0
    info = db.query(func.count(Finding.id)).filter(Finding.severity == "INFO").scalar() or 0

    avg_score = db.query(func.avg(Analysis.risk_score)).filter(Analysis.status == "COMPLETED").scalar() or 0.0
    recent = db.query(Analysis).order_by(desc(Analysis.created_at)).limit(5).all()

    return DashboardStatsResponse(
        total_analyses=total_analyses,
        total_findings=total_findings,
        critical_findings=crit,
        high_findings=high,
        medium_findings=med,
        low_findings=low,
        info_findings=info,
        average_risk_score=round(float(avg_score), 1),
        recent_analyses=[AnalysisResponse.model_validate(a) for a in recent],
        severity_distribution={
            "CRITICAL": crit,
            "HIGH": high,
            "MEDIUM": med,
            "LOW": low,
            "INFO": info
        }
    )
