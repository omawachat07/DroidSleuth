# DroidSleuth — Software Requirements Specification (SRS)

## 1. Product Purpose & Problem Statement
Android applications frequently suffer from insecure configurations, exposed IPC components, leaked API keys, and weak cryptographic practices. DroidSleuth provides an automated, explainable static application security testing (SAST) platform tailored for security researchers, penetration testers, and DevSecOps pipelines.

## 2. Functional Requirements (FR)

### FR-01: APK Ingestion & Integrity
- Accept `.apk` packages via multipart HTTP upload.
- Validate file magic bytes (`PK\x03\x04`).
- Enforce configurable file size restrictions (default 50MB limit).
- Calculate cryptographic fingerprints: SHA-256 and MD5.
- Store ingestion records with status `QUEUED`.

### FR-02: Android Manifest & Configuration Audit
- Parse binary `AndroidManifest.xml` safely into an abstract syntax tree (AST).
- Extract package metadata: `package`, `versionCode`, `versionName`, `minSdkVersion`, `targetSdkVersion`.
- Extract declared permissions and categorize by Android protection levels (`normal`, `dangerous`, `signature`).
- Detect exported components (`activity`, `service`, `receiver`, `provider`) lacking explicit permission guards.
- Inspect application flags: `android:debuggable`, `android:usesCleartextTraffic`, `android:allowBackup`.

### FR-03: Decompilation & Static Code Scanning
- Run controlled decompilation of Dalvik Executables (`.dex`) into Java source trees.
- Run static security rules against decompiled code:
  - Hardcoded secrets and API keys (AWS, Google, Slack, Private Keys, JWTs).
  - Insecure cryptography (AES in ECB mode, static DES, static IVs, weak MD5/SHA-1).
  - Insecure networking (TrustAllCerts, AllowAllHostnameVerifier, unencrypted HTTP endpoints).
  - Sensitive logging (`Log.d`, `Log.v` dumping PII or secrets).
  - Insecure local storage (`MODE_WORLD_READABLE`, `MODE_WORLD_WRITEABLE`, plain SQLite databases).

### FR-04: Evidence-Backed Findings
- Every detection must generate an immutable finding record.
- Findings must link to: file path, line number, extracted code context/evidence snippet, and remediation guidance.

### FR-05: Explainable Risk Scoring
- Calculate a composite risk score (0 to 100).
- Decouple **Severity** (Impact: Critical, High, Medium, Low, Info) from **Confidence** (Accuracy: Confirmed, High, Medium, Low).
- Deduplicate overlapping matches to avoid score inflation.

### FR-06: Security Reporting
- Export structured machine-readable JSON reports.
- Generate formatted, executive-ready PDF security reports.

## 3. Non-Functional Requirements (NFR)

### NFR-01: Defensive Isolation & Hardening
- Reject Zip Slip traversal vectors (`../../`).
- Guard against Zip Bomb decompression explosions (maximum uncompressed ratio of 10:1 or 300MB ceiling).
- Zero host execution of APK binaries.

### NFR-02: Resource Boundaries
- Limit decompilation execution time to 120 seconds.
- Limit JVM heap allocations to 2048MB.
- Kill subprocess groups cleanly upon timeout.

### NFR-03: Asynchronous Non-Blocking Web Tier
- Initial upload API acknowledges within 500ms and returns an asynchronous polling ticket.
- Analysis tasks execute asynchronously in background worker processes.

### NFR-04: Ephemeral Workspace Hygiene
- Decompiled source files reside in isolated temporary directories (`/tmp/droidsleuth/{analysis_id}`).
- Temporary workspaces are completely purged upon job termination or failure.

## 4. System Boundaries & Non-Goals (v1)
- No dynamic runtime instrumentation (Frida, Xposed).
- No network traffic interception or live device emulation.
- No binary modification, patching, or re-signing.
