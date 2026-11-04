from typing import List, Dict, Any, Tuple

SEVERITY_WEIGHTS = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0
}

CONFIDENCE_MULTIPLIERS = {
    "CONFIRMED": 1.0,
    "HIGH": 0.85,
    "MEDIUM": 0.60,
    "LOW": 0.35
}

class RiskEngine:
    @staticmethod
    def calculate_risk_score(findings: List[Dict[str, Any]]) -> Tuple[int, str, Dict[str, int]]:
        """
        Calculates an explainable risk score (0-100) using transparent weights
        and confidence multipliers, avoiding score inflation.
        """
        severity_counts = {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 0,
            "INFO": 0
        }

        # Deduplicate findings by (rule_id, target_file, line_number)
        seen_keys = set()
        deduped_findings = []

        for f in findings:
            sev = f.get("severity", "INFO").upper()
            if sev in severity_counts:
                severity_counts[sev] += 1

            dedup_key = (f.get("id"), f.get("target_file"), f.get("line_number"))
            if dedup_key not in seen_keys:
                seen_keys.add(dedup_key)
                deduped_findings.append(f)

        raw_score = 0.0
        for f in deduped_findings:
            sev = f.get("severity", "INFO").upper()
            conf = f.get("confidence", "MEDIUM").upper()

            weight = SEVERITY_WEIGHTS.get(sev, 0)
            multiplier = CONFIDENCE_MULTIPLIERS.get(conf, 0.60)
            raw_score += (weight * multiplier)

        final_score = min(100, int(round(raw_score)))

        if final_score >= 75:
            level = "CRITICAL"
        elif final_score >= 50:
            level = "HIGH"
        elif final_score >= 25:
            level = "MEDIUM"
        elif final_score > 0:
            level = "LOW"
        else:
            level = "SECURE"

        return final_score, level, severity_counts
