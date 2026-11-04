from typing import List, Dict, Any

MANIFEST_RULES = [
    {
        "id": "RULE-MAN-DEBUGGABLE",
        "title": "Application Is Debuggable",
        "category": "MANIFEST",
        "severity": "CRITICAL",
        "confidence": "CONFIRMED",
        "cwe_id": "CWE-215",
        "description": "The application explicitly declares android:debuggable='true'. This allows attackers or local users to attach a debugger via ADB, dump memory, inject code, and bypass application controls.",
        "remediation": "Set android:debuggable='false' in AndroidManifest.xml for all production release builds."
    },
    {
        "id": "RULE-MAN-CLEARTEXT",
        "title": "Cleartext Network Traffic Allowed",
        "category": "NETWORK",
        "severity": "HIGH",
        "confidence": "CONFIRMED",
        "cwe_id": "CWE-319",
        "description": "The application configures android:usesCleartextTraffic='true', permitting unencrypted HTTP communication vulnerable to Man-in-the-Middle (MitM) attacks.",
        "remediation": "Enforce HTTPS communication and configure a Network Security Config rejecting cleartext traffic."
    },
    {
        "id": "RULE-MAN-BACKUP",
        "title": "Application Data Backup Enabled",
        "category": "STORAGE",
        "severity": "MEDIUM",
        "confidence": "CONFIRMED",
        "cwe_id": "CWE-200",
        "description": "The application enables android:allowBackup='true'. Attackers with physical access can extract private application databases and preferences using ADB backup.",
        "remediation": "Set android:allowBackup='false' unless explicit cloud backup rules are defined."
    },
    {
        "id": "RULE-MAN-EXPORTED-ACTIVITY",
        "title": "Exported Activity Lacks Permission Protection",
        "category": "MANIFEST",
        "severity": "HIGH",
        "confidence": "HIGH",
        "cwe_id": "CWE-926",
        "description": "One or more activities are exported to third-party applications without requiring a custom permission.",
        "remediation": "Set android:exported='false' on internal activities or guard them with signature-level permissions."
    },
    {
        "id": "RULE-MAN-EXPORTED-RECEIVER",
        "title": "Exported Broadcast Receiver Accessible Globally",
        "category": "MANIFEST",
        "severity": "HIGH",
        "confidence": "HIGH",
        "cwe_id": "CWE-926",
        "description": "Broadcast receiver is exported without permission guards, allowing external apps to spoof intents.",
        "remediation": "Ensure exported='false' or define a permission attribute."
    },
    {
        "id": "RULE-MAN-EXPORTED-PROVIDER",
        "title": "Exported Content Provider Without Permission",
        "category": "MANIFEST",
        "severity": "CRITICAL",
        "confidence": "HIGH",
        "cwe_id": "CWE-926",
        "description": "A content provider is globally exported, potentially allowing unauthorized apps to read or modify app data.",
        "remediation": "Declare android:exported='false' or apply readPermission/writePermission attributes."
    },
    {
        "id": "RULE-MAN-EXPORTED-SERVICE",
        "title": "Exported Service Without Permission Guard",
        "category": "MANIFEST",
        "severity": "HIGH",
        "confidence": "HIGH",
        "cwe_id": "CWE-926",
        "description": "A background service is accessible to any application on the device.",
        "remediation": "Set android:exported='false' for internal services."
    },
    {
        "id": "RULE-MAN-DANGEROUS-PERMS",
        "title": "Excessive Dangerous Permissions Declared",
        "category": "MANIFEST",
        "severity": "MEDIUM",
        "confidence": "MEDIUM",
        "cwe_id": "CWE-250",
        "description": "The application requests multiple sensitive permissions (SMS, Camera, Contacts, Location).",
        "remediation": "Follow the principle of least privilege and remove unneeded dangerous permissions."
    },
    {
        "id": "RULE-MAN-OUTDATED-SDK",
        "title": "Outdated Target SDK Version",
        "category": "MANIFEST",
        "severity": "LOW",
        "confidence": "CONFIRMED",
        "cwe_id": "CWE-1104",
        "description": "Target SDK is lower than Android 13 (API 33), missing contemporary OS sandbox and permission enhancements.",
        "remediation": "Update targetSdkVersion in build.gradle to the latest Android platform version."
    }
]

class ManifestRuleEngine:
    @staticmethod
    def evaluate(manifest_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        findings = []
        app_attrs = manifest_data.get("application_attributes", {})
        components = manifest_data.get("components", {})
        permissions = manifest_data.get("permissions", [])
        target_sdk = manifest_data.get("target_sdk", 1)

        # 1. Debuggable check
        if app_attrs.get("debuggable", "").lower() == "true":
            rule = next(r for r in MANIFEST_RULES if r["id"] == "RULE-MAN-DEBUGGABLE")
            findings.append({
                **rule,
                "target_file": "AndroidManifest.xml",
                "line_number": 1,
                "evidence": "android:debuggable='true' declared in <application> tag."
            })

        # 2. Cleartext traffic check
        if app_attrs.get("usesCleartextTraffic", "").lower() == "true":
            rule = next(r for r in MANIFEST_RULES if r["id"] == "RULE-MAN-CLEARTEXT")
            findings.append({
                **rule,
                "target_file": "AndroidManifest.xml",
                "line_number": 1,
                "evidence": "android:usesCleartextTraffic='true' declared in <application> tag."
            })

        # 3. Allow Backup check
        if app_attrs.get("allowBackup", "true").lower() == "true":
            rule = next(r for r in MANIFEST_RULES if r["id"] == "RULE-MAN-BACKUP")
            findings.append({
                **rule,
                "target_file": "AndroidManifest.xml",
                "line_number": 1,
                "evidence": "android:allowBackup='true' declared or defaulted in <application> tag."
            })

        # 4. Outdated Target SDK
        if target_sdk < 33:
            rule = next(r for r in MANIFEST_RULES if r["id"] == "RULE-MAN-OUTDATED-SDK")
            findings.append({
                **rule,
                "target_file": "AndroidManifest.xml",
                "line_number": 1,
                "evidence": f"targetSdkVersion is set to {target_sdk} (recommended >= 33)."
            })

        # 5. Exported Activities
        for act in components.get("activities", []):
            if act.get("exported") and not act.get("permission"):
                rule = next(r for r in MANIFEST_RULES if r["id"] == "RULE-MAN-EXPORTED-ACTIVITY")
                findings.append({
                    **rule,
                    "target_file": "AndroidManifest.xml",
                    "line_number": act.get("line", 1),
                    "evidence": f"Activity '{act.get('name')}' is exported without an android:permission guard."
                })

        # 6. Exported Services
        for srv in components.get("services", []):
            if srv.get("exported") and not srv.get("permission"):
                rule = next(r for r in MANIFEST_RULES if r["id"] == "RULE-MAN-EXPORTED-SERVICE")
                findings.append({
                    **rule,
                    "target_file": "AndroidManifest.xml",
                    "line_number": srv.get("line", 1),
                    "evidence": f"Service '{srv.get('name')}' is exported without permission protection."
                })

        # 7. Exported Receivers
        for rec in components.get("receivers", []):
            if rec.get("exported") and not rec.get("permission"):
                rule = next(r for r in MANIFEST_RULES if r["id"] == "RULE-MAN-EXPORTED-RECEIVER")
                findings.append({
                    **rule,
                    "target_file": "AndroidManifest.xml",
                    "line_number": rec.get("line", 1),
                    "evidence": f"BroadcastReceiver '{rec.get('name')}' is exported without permission."
                })

        # 8. Exported Providers
        for prv in components.get("providers", []):
            if prv.get("exported") and not prv.get("permission"):
                rule = next(r for r in MANIFEST_RULES if r["id"] == "RULE-MAN-EXPORTED-PROVIDER")
                findings.append({
                    **rule,
                    "target_file": "AndroidManifest.xml",
                    "line_number": prv.get("line", 1),
                    "evidence": f"ContentProvider '{prv.get('name')}' is exported without read/write permissions."
                })

        # 9. Dangerous Permissions
        dangerous_list = [
            "android.permission.READ_SMS",
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.RECORD_AUDIO",
            "android.permission.CAMERA",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.READ_CONTACTS"
        ]
        matched_dangerous = [p for p in permissions if p in dangerous_list]
        if len(matched_dangerous) >= 3:
            rule = next(r for r in MANIFEST_RULES if r["id"] == "RULE-MAN-DANGEROUS-PERMS")
            findings.append({
                **rule,
                "target_file": "AndroidManifest.xml",
                "line_number": 1,
                "evidence": f"Application requests multiple high-risk permissions: {', '.join(matched_dangerous)}"
            })

        return findings
