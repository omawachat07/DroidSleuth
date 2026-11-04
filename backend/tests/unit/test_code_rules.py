from backend.app.engine.rules.code_rules import CodeRuleEngine

def test_detect_aws_key():
    sample_code = 'String key = "AKIAIOSFODNN7EXAMPLE";'
    findings = CodeRuleEngine.scan_text(sample_code, "Test.java")
    matched = [f for f in findings if f["id"] == "RULE-SRC-AWS-KEY"]
    assert len(matched) == 1
    assert matched[0]["severity"] == "CRITICAL"
    assert matched[0]["confidence"] == "HIGH"

def test_detect_insecure_cipher_ecb():
    sample_code = 'Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");'
    findings = CodeRuleEngine.scan_text(sample_code, "Crypto.java")
    matched = [f for f in findings if f["id"] == "RULE-SRC-ECB-CIPHER"]
    assert len(matched) == 1
    assert matched[0]["severity"] == "HIGH"

def test_detect_trust_all_certs():
    sample_code = 'class TrustAllCerts implements X509TrustManager {}'
    findings = CodeRuleEngine.scan_text(sample_code, "Net.java")
    matched = [f for f in findings if f["id"] == "RULE-SRC-TRUST-ALL-CERTS"]
    assert len(matched) == 1
    assert matched[0]["severity"] == "CRITICAL"

def test_detect_world_readable():
    sample_code = 'openFileOutput("data.txt", Context.MODE_WORLD_READABLE);'
    findings = CodeRuleEngine.scan_text(sample_code, "Storage.java")
    matched = [f for f in findings if f["id"] == "RULE-SRC-WORLD-READABLE"]
    assert len(matched) == 1
    assert matched[0]["severity"] == "HIGH"
