import pytest
import os
import zipfile
import io
import struct
from fastapi.testclient import TestClient

def create_synthetic_apk(
    manifest_xml: str,
    dex_classes: list = None,
    extra_files: dict = None
) -> bytes:
    """Helper to build a valid in-memory APK archive"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest_xml.encode("utf-8"))
        
        # Build mock DEX header with string identifiers
        dex_buf = bytearray(b"dex\n035\x00")
        dex_buf.extend(b"\x00" * 104)  # pad header to 112 bytes
        
        strings = [
            "Lcom/example/vulnerable/MainActivity;",
            "AKIAIOSFODNN7EXAMPLE",
            'Cipher.getInstance("AES/ECB/PKCS5Padding");'
        ]
        if dex_classes:
            strings.extend(dex_classes)
            
        str_ids_off = len(dex_buf)
        struct.pack_into("<I", dex_buf, 56, len(strings))  # string_ids_size
        struct.pack_into("<I", dex_buf, 60, str_ids_off)     # string_ids_off
        
        # Space for string_ids offsets
        dex_buf.extend(b"\x00" * (len(strings) * 4))
        
        data_offsets = []
        data_section = bytearray()
        for s in strings:
            data_offsets.append(len(dex_buf) + len(data_section))
            encoded = s.encode("utf-8")
            data_section.append(len(encoded))  # length
            data_section.extend(encoded)
            data_section.append(0)  # null terminator
            
        for idx, off in enumerate(data_offsets):
            struct.pack_into("<I", dex_buf, str_ids_off + (idx * 4), off)
            
        dex_buf.extend(data_section)
        zf.writestr("classes.dex", bytes(dex_buf))
        
        if extra_files:
            for fname, content in extra_files.items():
                zf.writestr(fname, content)
                
    buf.seek(0)
    return buf.getvalue()

def test_real_apk_upload_and_pipeline_execution(client):
    manifest_content = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.droidsleuth.testapp"
    android:versionCode="10"
    android:versionName="1.0.0">
    
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="28" />
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.READ_SMS" />
    <uses-permission android:name="android.permission.SEND_SMS" />
    <uses-permission android:name="android.permission.RECORD_AUDIO" />
    
    <application
        android:allowBackup="true"
        android:debuggable="true"
        android:usesCleartextTraffic="true">
        
        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        
        <receiver
            android:name=".InsecureReceiver"
            android:exported="true" />
            
        <provider
            android:name=".InsecureProvider"
            android:exported="true" />
    </application>
</manifest>"""

    apk_bytes = create_synthetic_apk(manifest_content)

    # Upload actual APK via POST /api/v1/analyses
    response = client.post(
        "/api/v1/analyses",
        files={"file": ("vulnerable_app.apk", apk_bytes, "application/vnd.android.package-archive")}
    )
    assert response.status_code == 202
    data = response.json()
    analysis_id = data["id"]
    assert data["filename"] == "vulnerable_app.apk"

    # Query finalized analysis details (BackgroundTasks executes in TestClient)
    detail_resp = client.get(f"/api/v1/analyses/{analysis_id}")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()

    assert detail["status"] == "COMPLETED"
    assert detail["risk_score"] > 50  # Flagged critical vulnerabilities
    assert detail["metadata"] is not None
    assert detail["metadata"]["package_name"] == "com.droidsleuth.testapp"
    assert detail["metadata"]["version_code"] == 10
    assert detail["metadata"]["target_sdk"] == 28
    assert "android.permission.READ_SMS" in detail["metadata"]["permissions"]

    # Verify specific detection rules triggered
    finding_rule_ids = [f["rule_id"] for f in detail["findings"]]
    assert "RULE-MAN-DEBUGGABLE" in finding_rule_ids
    assert "RULE-MAN-CLEARTEXT" in finding_rule_ids
    assert "RULE-MAN-BACKUP" in finding_rule_ids
    assert "RULE-MAN-EXPORTED-ACTIVITY" in finding_rule_ids
    assert "RULE-MAN-EXPORTED-RECEIVER" in finding_rule_ids
    assert "RULE-MAN-EXPORTED-PROVIDER" in finding_rule_ids
    assert "RULE-MAN-OUTDATED-SDK" in finding_rule_ids
    assert "RULE-SRC-AWS-KEY" in finding_rule_ids
    assert "RULE-SRC-ECB-CIPHER" in finding_rule_ids

def test_security_rejections(client):
    # 1. Non-APK extension
    resp_ext = client.post(
        "/api/v1/analyses",
        files={"file": ("malware.exe", b"MZ\x90\x00", "application/octet-stream")}
    )
    assert resp_ext.status_code == 400
    assert "Only Android package (.apk) files are accepted" in resp_ext.json()["detail"]

    # 2. Spoofed APK extension with invalid magic bytes
    resp_magic = client.post(
        "/api/v1/analyses",
        files={"file": ("fake.apk", b"NOT_A_ZIP_HEADER_DATA", "application/vnd.android.package-archive")}
    )
    assert resp_magic.status_code == 400
    assert "Invalid file signature" in resp_magic.json()["detail"]
