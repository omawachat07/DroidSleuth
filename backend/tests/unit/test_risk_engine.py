from backend.app.engine.scoring.risk_engine import RiskEngine

def test_risk_calculation_empty():
    score, level, counts = RiskEngine.calculate_risk_score([])
    assert score == 0
    assert level == "SECURE"
    assert counts["CRITICAL"] == 0

def test_risk_calculation_critical():
    findings = [
        {"id": "RULE-1", "severity": "CRITICAL", "confidence": "CONFIRMED", "target_file": "A.java", "line_number": 1},
        {"id": "RULE-2", "severity": "CRITICAL", "confidence": "CONFIRMED", "target_file": "B.java", "line_number": 2},
        {"id": "RULE-3", "severity": "CRITICAL", "confidence": "CONFIRMED", "target_file": "C.java", "line_number": 3},
    ]
    score, level, counts = RiskEngine.calculate_risk_score(findings)
    assert score == 75
    assert level == "CRITICAL"
    assert counts["CRITICAL"] == 3

def test_risk_calculation_deduplication():
    # Identical finding repeated should be counted for severity count but deduplicated in score
    findings = [
        {"id": "RULE-1", "severity": "HIGH", "confidence": "CONFIRMED", "target_file": "A.java", "line_number": 1},
        {"id": "RULE-1", "severity": "HIGH", "confidence": "CONFIRMED", "target_file": "A.java", "line_number": 1},
    ]
    score, level, counts = RiskEngine.calculate_risk_score(findings)
    assert score == 15  # 15 * 1.0 (once)
    assert counts["HIGH"] == 2
