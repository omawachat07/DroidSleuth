import os
import json
from datetime import datetime, timezone
from typing import Dict, Any, List
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from backend.app.core.logging import logger

class ReportGenerator:
    @staticmethod
    def generate_json_report(analysis_dict: Dict[str, Any], output_path: str) -> str:
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(analysis_dict, f, indent=2, default=str)
        return output_path

    @staticmethod
    def generate_pdf_report(analysis_dict: Dict[str, Any], output_path: str) -> str:
        """
        Generates a professional cybersecurity assessment PDF report using ReportLab.
        """
        doc = SimpleDocTemplate(
            output_path,
            pagesize=letter,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36
        )

        styles = getSampleStyleSheet()
        
        # Custom styles
        title_style = ParagraphStyle(
            'ReportTitle',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=22,
            textColor=colors.HexColor('#0F172A'),
            spaceAfter=6
        )
        subtitle_style = ParagraphStyle(
            'ReportSubtitle',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=11,
            textColor=colors.HexColor('#64748B'),
            spaceAfter=15
        )
        section_heading = ParagraphStyle(
            'SectionHeading',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=14,
            textColor=colors.HexColor('#1E293B'),
            spaceBefore=12,
            spaceAfter=8
        )
        body_style = ParagraphStyle(
            'BodyDark',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=9,
            textColor=colors.HexColor('#334155'),
            leading=12
        )
        code_style = ParagraphStyle(
            'CodeEvidence',
            parent=styles['Normal'],
            fontName='Courier',
            fontSize=8,
            textColor=colors.HexColor('#0F172A'),
            backColor=colors.HexColor('#F1F5F9'),
            borderPadding=4,
            spaceBefore=4,
            spaceAfter=4
        )

        elements = []

        # 1. Header & Title
        elements.append(Paragraph("DROIDSLEUTH — SECURITY ASSESSMENT REPORT", title_style))
        gen_time = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        elements.append(Paragraph(f"Static Application Security Testing (SAST) Assessment • Generated {gen_time}", subtitle_style))
        elements.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor('#6366F1'), spaceAfter=15))

        # 2. Executive Summary & Score
        metadata = analysis_dict.get("metadata", {}) or {}
        risk_score = analysis_dict.get("risk_score", 0)
        risk_level = analysis_dict.get("risk_level", "SECURE")
        
        score_color = '#EF4444' if risk_score >= 75 else ('#F97316' if risk_score >= 50 else ('#F59E0B' if risk_score >= 25 else '#10B981'))

        summary_data = [
            [
                Paragraph(f"<b>Application Target:</b> {analysis_dict.get('filename')}", body_style),
                Paragraph(f"<b>Package Name:</b> {metadata.get('package_name', 'N/A')}", body_style)
            ],
            [
                Paragraph(f"<b>Version:</b> {metadata.get('version_name', '1.0')} (Code {metadata.get('version_code', '1')})", body_style),
                Paragraph(f"<b>SDK Support:</b> Min API {metadata.get('min_sdk', 'N/A')} • Target API {metadata.get('target_sdk', 'N/A')}", body_style)
            ],
            [
                Paragraph(f"<b>SHA-256 Fingerprint:</b><br/>{metadata.get('sha256', 'N/A')}", body_style),
                Paragraph(f"<b>Risk Assessment:</b> <font color='{score_color}'><b>{risk_score}/100 ({risk_level})</b></font>", body_style)
            ]
        ]
        
        summary_table = Table(summary_data, colWidths=[270, 270])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#F8FAFC')),
            ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#E2E8F0')),
            ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#E2E8F0')),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('LEFTPADDING', (0, 0), (-1, -1), 8),
            ('RIGHTPADDING', (0, 0), (-1, -1), 8),
        ]))
        elements.append(summary_table)
        elements.append(Spacer(1, 15))

        # 3. Severity Distribution Table
        elements.append(Paragraph("Vulnerability Severity Breakdown", section_heading))
        sev_counts = analysis_dict.get("severity_counts", {})
        
        sev_data = [
            ["Severity", "Critical", "High", "Medium", "Low", "Informational", "Total Findings"],
            [
                "Count",
                str(sev_counts.get("CRITICAL", 0)),
                str(sev_counts.get("HIGH", 0)),
                str(sev_counts.get("MEDIUM", 0)),
                str(sev_counts.get("LOW", 0)),
                str(sev_counts.get("INFO", 0)),
                str(len(analysis_dict.get("findings", [])))
            ]
        ]
        sev_table = Table(sev_data, colWidths=[100, 75, 75, 75, 75, 75, 75])
        sev_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0F172A')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('BACKGROUND', (0, 1), (-1, 1), colors.HexColor('#F8FAFC')),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#CBD5E1')),
            ('TOPPADDING', (0, 0), (-1, -1), 5),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ]))
        elements.append(sev_table)
        elements.append(Spacer(1, 15))

        # 4. Detailed Technical Findings
        elements.append(Paragraph("Detailed Findings & Technical Evidence", section_heading))
        findings = analysis_dict.get("findings", [])

        if not findings:
            elements.append(Paragraph("No security weaknesses or configuration flaws were identified.", body_style))
        else:
            for idx, finding in enumerate(findings, start=1):
                sev = finding.get("severity", "INFO")
                sev_color = '#EF4444' if sev == 'CRITICAL' else ('#F97316' if sev == 'HIGH' else ('#F59E0B' if sev == 'MEDIUM' else '#3B82F6'))
                
                header_text = f"<b>#{idx}. {finding.get('title')}</b> — <font color='{sev_color}'><b>[{sev}]</b></font> (Confidence: {finding.get('confidence')})"
                elements.append(Paragraph(header_text, body_style))
                
                loc_text = f"<b>File:</b> {finding.get('target_file', 'N/A')}"
                if finding.get('line_number'):
                    loc_text += f" (Line {finding.get('line_number')})"
                if finding.get('cwe_id'):
                    loc_text += f" • <b>CWE:</b> {finding.get('cwe_id')}"
                elements.append(Paragraph(loc_text, body_style))
                
                elements.append(Paragraph(f"<b>Description:</b> {finding.get('description')}", body_style))
                
                # Evidence
                evidence_list = finding.get("evidence_items", [])
                if evidence_list:
                    for ev in evidence_list:
                        elements.append(Paragraph(f"<b>Evidence:</b>", body_style))
                        elements.append(Paragraph(ev.get("snippet", ""), code_style))
                elif finding.get("evidence"):
                    elements.append(Paragraph(f"<b>Evidence:</b>", body_style))
                    elements.append(Paragraph(finding.get("evidence", ""), code_style))

                elements.append(Paragraph(f"<b>Remediation:</b> {finding.get('remediation')}", body_style))
                elements.append(Spacer(1, 8))
                elements.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor('#E2E8F0'), spaceAfter=8))

        # 5. Disclaimer & Methodology
        elements.append(Spacer(1, 10))
        elements.append(Paragraph("<b>Assessment Methodology & Limitations:</b>", body_style))
        elements.append(Paragraph(
            "This report is generated via static analysis. Static analysis inspects code patterns and configurations without dynamic runtime execution. "
            "Findings should be corroborated with manual penetration testing before production deployment.",
            body_style
        ))

        doc.build(elements)
        return output_path
