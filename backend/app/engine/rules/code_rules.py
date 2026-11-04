import re
import os
import math
from typing import List, Dict, Any
from backend.app.core.logging import logger

CODE_RULES = [
    {
        "id": "RULE-SRC-AWS-KEY",
        "title": "Hardcoded AWS Access Key ID",
        "category": "CRYPTOGRAPHY",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "cwe_id": "CWE-798",
        "regex": r"\b(AKIA[0-9A-Z]{16})\b",
        "description": "Hardcoded AWS Access Key ID detected in code or constants. Attackers decompiling the APK can extract this key to access cloud infrastructure.",
        "remediation": "Revoke the exposed key immediately and adopt AWS Cognito or dynamic federated identity tokens."
    },
    {
        "id": "RULE-SRC-GOOGLE-API",
        "title": "Exposed Google Cloud / Maps API Key",
        "category": "CRYPTOGRAPHY",
        "severity": "HIGH",
        "confidence": "HIGH",
        "cwe_id": "CWE-798",
        "regex": r"\b(AIza[0-9A-Za-z\-_]{35})\b",
        "description": "Hardcoded Google API Key identified. If unrestricted, attackers can consume cloud quotas or access sensitive APIs.",
        "remediation": "Restrict the API key within the Google Cloud Console to specific Android package signatures and SHA-1 fingerprints."
    },
    {
        "id": "RULE-SRC-PRIVATE-KEY",
        "title": "Embedded Cryptographic Private Key",
        "category": "CRYPTOGRAPHY",
        "severity": "CRITICAL",
        "confidence": "CONFIRMED",
        "cwe_id": "CWE-312",
        "regex": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        "description": "Hardcoded RSA, EC, or OpenSSH private key detected in source code or resources.",
        "remediation": "Never bundle private keys inside client binaries. Use Android Keystore for key generation and hardware-backed storage."
    },
    {
        "id": "RULE-SRC-JWT",
        "title": "Embedded Hardcoded JSON Web Token (JWT)",
        "category": "CRYPTOGRAPHY",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "cwe_id": "CWE-798",
        "regex": r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        "description": "Hardcoded JWT token identified. Static authentication tokens in client apps can be extracted for session hijacking.",
        "remediation": "Acquire tokens dynamically through secure OAuth2/OIDC authentication flows."
    },
    {
        "id": "RULE-SRC-ECB-CIPHER",
        "title": "Insecure Electronic Codebook (ECB) Encryption Mode",
        "category": "CRYPTOGRAPHY",
        "severity": "HIGH",
        "confidence": "CONFIRMED",
        "cwe_id": "CWE-327",
        "regex": r'Cipher\.getInstance\s*\(\s*["\']AES/ECB/[^"\']+["\']\s*\)',
        "description": "AES is used in Electronic Codebook (ECB) mode. ECB preserves plaintext patterns across blocks and is vulnerable to replay and pattern analysis attacks.",
        "remediation": "Use AES-GCM (Galois/Counter Mode) with a unique initialization vector (IV) for authenticated encryption."
    },
    {
        "id": "RULE-SRC-WEAK-HASH",
        "title": "Broken Cryptographic Hash (MD5 / SHA-1) in Security Context",
        "category": "CRYPTOGRAPHY",
        "severity": "MEDIUM",
        "confidence": "MEDIUM",
        "cwe_id": "CWE-328",
        "regex": r'MessageDigest\.getInstance\s*\(\s*["\'](MD5|SHA-1)["\']\s*\)',
        "description": "The application instantiates MD5 or SHA-1 for hashing. Both algorithms are cryptographically broken due to practical collision attacks.",
        "remediation": "Upgrade hashing routines to SHA-256 or SHA-512, and use PBKDF2/Argon2 for passwords."
    },
    {
        "id": "RULE-SRC-TRUST-ALL-CERTS",
        "title": "SSL/TLS Certificate Validation Disabled (TrustAllCerts)",
        "category": "NETWORK",
        "severity": "CRITICAL",
        "confidence": "CONFIRMED",
        "cwe_id": "CWE-295",
        "regex": r"(TrustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER|checkServerTrusted\s*\(.*?\)\s*\{\s*\})",
        "description": "Custom X509TrustManager or HostnameVerifier overrides TLS certificate validation, exposing all network communication to trivial Man-in-the-Middle attacks.",
        "remediation": "Rely on system CA certificates and implement Android Network Security Config with certificate pinning if necessary."
    },
    {
        "id": "RULE-SRC-WORLD-READABLE",
        "title": "Insecure File Creation (MODE_WORLD_READABLE / WRITEABLE)",
        "category": "STORAGE",
        "severity": "HIGH",
        "confidence": "CONFIRMED",
        "cwe_id": "CWE-732",
        "regex": r"\b(MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE)\b",
        "description": "Files are created with world-readable or world-writable permissions, allowing any other application on the device to access or modify sensitive data.",
        "remediation": "Use MODE_PRIVATE (default) or EncryptedFile from Android Jetpack Security."
    },
    {
        "id": "RULE-SRC-SENSITIVE-LOG",
        "title": "Potential Sensitive Information Leak in Logs",
        "category": "CODE",
        "severity": "MEDIUM",
        "confidence": "MEDIUM",
        "cwe_id": "CWE-532",
        "regex": r'Log\.[dvie]\s*\([^,]+,\s*[^)]*(?:password|token|secret|apiKey|api_key|credit_card)[^)]*\)',
        "description": "Logging routines appear to print sensitive variables (passwords, tokens, keys) to logcat, which is accessible to debuggers and system logs.",
        "remediation": "Remove debug logging in production builds using ProGuard/R8 rules."
    },
    {
        "id": "RULE-SRC-CLEARTEXT-HTTP",
        "title": "Insecure HTTP Endpoint in Code",
        "category": "NETWORK",
        "severity": "LOW",
        "confidence": "MEDIUM",
        "cwe_id": "CWE-319",
        "regex": r'["\'](http://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\s"\']*)?)["\']',
        "description": "Unencrypted HTTP URL detected in source constants. Communicating over HTTP exposes data to intercept and alteration.",
        "remediation": "Migrate all endpoints to HTTPS."
    }
]

class CodeRuleEngine:
    @staticmethod
    def calculate_shannon_entropy(data: str) -> float:
        if not data:
            return 0.0
        entropy = 0.0
        length = len(data)
        freq = {}
        for char in data:
            freq[char] = freq.get(char, 0) + 1
        for count in freq.values():
            p_x = count / length
            if p_x > 0:
                entropy += - p_x * math.log2(p_x)
        return entropy

    @staticmethod
    def scan_text(content: str, file_path: str = "source_code") -> List[Dict[str, Any]]:
        findings = []
        lines = content.splitlines()

        for rule in CODE_RULES:
            pattern = re.compile(rule["regex"], re.IGNORECASE if rule["id"] in ("RULE-SRC-CLEARTEXT-HTTP", "RULE-SRC-SENSITIVE-LOG") else 0)
            
            # Line by line scanning for line numbers and exact snippets
            for idx, line in enumerate(lines, start=1):
                # Ignore known standard schemas / XML namespaces
                if "http://schemas.android.com" in line or "http://www.w3.org" in line:
                    continue

                match = pattern.search(line)
                if match:
                    matched_str = match.group(0)
                    # For secrets, mask most of the key for log safety
                    evidence_snippet = line.strip()
                    if len(evidence_snippet) > 200:
                        evidence_snippet = evidence_snippet[:200] + "..."

                    findings.append({
                        "id": rule["id"],
                        "title": rule["title"],
                        "category": rule["category"],
                        "severity": rule["severity"],
                        "confidence": rule["confidence"],
                        "cwe_id": rule["cwe_id"],
                        "description": rule["description"],
                        "remediation": rule["remediation"],
                        "target_file": file_path,
                        "line_number": idx,
                        "evidence": evidence_snippet
                    })
                    # Limit matches per rule per file to 3 to avoid flooding
                    if len([f for f in findings if f["id"] == rule["id"]]) >= 3:
                        break

        return findings

    @staticmethod
    def scan_directory(directory_path: str) -> List[Dict[str, Any]]:
        findings = []
        if not os.path.exists(directory_path):
            return findings

        # Scan java, kt, xml, and smali files
        for root, _, files in os.walk(directory_path):
            for file in files:
                if file.endswith((".java", ".kt", ".xml", ".smali", ".json")):
                    full_path = os.path.join(root, file)
                    rel_path = os.path.relpath(full_path, directory_path)
                    
                    # Exclude standard third-party libraries from secret scanning to avoid noise
                    if any(lib in rel_path.lower() for lib in ("androidx/", "android/support/", "com/google/android/gms/", "kotlin/")):
                        continue

                    try:
                        with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                            content = f.read()
                            file_findings = CodeRuleEngine.scan_text(content, rel_path)
                            findings.extend(file_findings)
                    except Exception as e:
                        logger.warning(f"Error reading file {full_path}: {e}")

        return findings
