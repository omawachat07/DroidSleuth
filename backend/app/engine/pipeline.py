import os
import json
import shutil
import tempfile
import traceback
from datetime import datetime, timezone
from typing import Dict, Any, List
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.core.logging import logger
from backend.app.db.models.models import Analysis, APKMetadata, Finding, Evidence
from backend.app.engine.parsers.zip_guard import ZipGuard, SecurityArchiveException
from backend.app.engine.parsers.manifest_parser import AndroidManifestAnalyzer
from backend.app.engine.parsers.dex_parser import DexParser
from backend.app.engine.decompiler.supervisor import DecompilerSupervisor
from backend.app.engine.rules.manifest_rules import ManifestRuleEngine
from backend.app.engine.rules.code_rules import CodeRuleEngine
from backend.app.engine.scoring.risk_engine import RiskEngine
from backend.app.engine.reporting.generator import ReportGenerator

class AnalysisPipeline:
    def __init__(self, db: Session, analysis_id: str):
        self.db = db
        self.analysis_id = analysis_id
        self.scratch_dir = os.path.join(settings.TEMP_DIR, analysis_id)

    def _update_stage(self, stage: str, progress: int, status: str = "PROCESSING"):
        analysis = self.db.query(Analysis).filter(Analysis.id == self.analysis_id).first()
        if analysis:
            analysis.current_stage = stage
            analysis.progress = progress
            analysis.status = status
            self.db.commit()

    def run(self, apk_path: str) -> None:
        logger.info(f"Starting Static Analysis Pipeline for {self.analysis_id} on {apk_path}")
        os.makedirs(self.scratch_dir, exist_ok=True)
        all_raw_findings: List[Dict[str, Any]] = []

        try:
            # -------------------------------------------------------------
            # Stage 1: Integrity Check & Hashing
            # -------------------------------------------------------------
            self._update_stage("INTEGRITY_CHECK", 15)
            sha256, md5 = ZipGuard.calculate_hashes(apk_path)
            zip_info = ZipGuard.validate_and_inspect_apk(apk_path)
            
            # Safe extraction of manifest and DEX files
            extract_dir = os.path.join(self.scratch_dir, "extracted")
            ZipGuard.safe_extract(apk_path, extract_dir)

            # -------------------------------------------------------------
            # Stage 2: Manifest & Configuration Extraction
            # -------------------------------------------------------------
            self._update_stage("MANIFEST_PARSING", 35)
            manifest_path = os.path.join(extract_dir, "AndroidManifest.xml")
            manifest_data = {}

            if os.path.exists(manifest_path):
                with open(manifest_path, "rb") as mf:
                    manifest_bytes = mf.read()
                    manifest_data = AndroidManifestAnalyzer.parse_manifest_bytes(manifest_bytes)
            else:
                logger.warning(f"No AndroidManifest.xml found in {apk_path}")

            # -------------------------------------------------------------
            # Stage 3: Manifest Security Rules
            # -------------------------------------------------------------
            self._update_stage("MANIFEST_RULES", 50)
            if manifest_data:
                manifest_findings = ManifestRuleEngine.evaluate(manifest_data)
                all_raw_findings.extend(manifest_findings)

            # -------------------------------------------------------------
            # Stage 4: Decompilation & Static Code / DEX Analysis
            # -------------------------------------------------------------
            self._update_stage("STATIC_ANALYSIS", 75)
            decompiled_dir = os.path.join(self.scratch_dir, "decompiled")
            decompile_result = DecompilerSupervisor.decompile_apk(apk_path, decompiled_dir)

            if decompile_result["success"] and decompile_result["source_dir"]:
                source_findings = CodeRuleEngine.scan_directory(decompile_result["source_dir"])
                all_raw_findings.extend(source_findings)
            else:
                # Native DEX inspection fallback
                logger.info("Decompiler skipped or unavailable. Scanning DEX string pools directly.")
                dex_files = [f for f in os.listdir(extract_dir) if f.endswith(".dex")]
                for dex_file in dex_files:
                    dex_path = os.path.join(extract_dir, dex_file)
                    with open(dex_path, "rb") as df:
                        dex_strings = DexParser(df.read()).extract_strings()
                        joined_text = "\n".join(dex_strings)
                        dex_findings = CodeRuleEngine.scan_text(joined_text, dex_file)
                        all_raw_findings.extend(dex_findings)

            # -------------------------------------------------------------
            # Stage 5: Risk Scoring & Normalization
            # -------------------------------------------------------------
            self._update_stage("RISK_SCORING", 90)
            risk_score, risk_level, severity_counts = RiskEngine.calculate_risk_score(all_raw_findings)

            # -------------------------------------------------------------
            # Persist to Database
            # -------------------------------------------------------------
            analysis = self.db.query(Analysis).filter(Analysis.id == self.analysis_id).first()
            if not analysis:
                raise Exception(f"Analysis {self.analysis_id} not found in database")

            analysis.risk_score = risk_score
            analysis.risk_level = risk_level
            analysis.progress = 100
            analysis.status = "COMPLETED"
            analysis.current_stage = "COMPLETED"
            analysis.completed_at = datetime.now(timezone.utc)

            # Save APK Metadata
            components_summary = manifest_data.get("components", {})
            comp_counts = {k: len(v) for k, v in components_summary.items()}

            metadata = APKMetadata(
                analysis_id=self.analysis_id,
                sha256=sha256,
                md5=md5,
                package_name=manifest_data.get("package_name", "unknown.package"),
                version_name=manifest_data.get("version_name", "1.0"),
                version_code=manifest_data.get("version_code", 1),
                min_sdk=manifest_data.get("min_sdk", 1),
                target_sdk=manifest_data.get("target_sdk", 1),
                total_files=zip_info.get("total_files", 0),
                permissions_json=json.dumps(manifest_data.get("permissions", [])),
                exported_components_json=json.dumps(comp_counts)
            )
            self.db.add(metadata)

            # Save Findings & Evidence
            for f in all_raw_findings:
                finding = Finding(
                    analysis_id=self.analysis_id,
                    rule_id=f.get("id"),
                    title=f.get("title"),
                    category=f.get("category"),
                    severity=f.get("severity"),
                    confidence=f.get("confidence"),
                    description=f.get("description"),
                    remediation=f.get("remediation"),
                    cwe_id=f.get("cwe_id"),
                    target_file=f.get("target_file"),
                    line_number=f.get("line_number")
                )
                self.db.add(finding)
                self.db.flush()

                if f.get("evidence"):
                    evidence = Evidence(
                        finding_id=finding.id,
                        snippet=f.get("evidence"),
                        context_type=f.get("category", "CODE")
                    )
                    self.db.add(evidence)

            self.db.commit()
            logger.info(f"Analysis {self.analysis_id} completed successfully. Score: {risk_score}/100 ({risk_level})")

        except Exception as e:
            logger.error(f"Pipeline failure for {self.analysis_id}: {traceback.format_exc()}")
            analysis = self.db.query(Analysis).filter(Analysis.id == self.analysis_id).first()
            if analysis:
                analysis.status = "FAILED"
                analysis.current_stage = "FAILED"
                analysis.failure_reason = str(e)
                self.db.commit()
        finally:
            # Ephemeral workspace hygiene: wipe decompiled source and scratch disk
            if os.path.exists(self.scratch_dir):
                shutil.rmtree(self.scratch_dir, ignore_errors=True)
                logger.info(f"Purged ephemeral scratch directory: {self.scratch_dir}")
