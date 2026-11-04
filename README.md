# DroidSleuth — Static Android APK Security Assessment Platform

[![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.14-blue.svg)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18-61DAFB.svg)](https://react.dev)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.0+-3178C6.svg)](https://www.typescriptlang.org)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind-3.4-38B2AC.svg)](https://tailwindcss.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

DroidSleuth is a static application security testing (SAST) platform tailored for Android mobile applications. It unpacks `.apk` archives, validates archive safety (Zip Slip and Zip Bomb defenses), decodes binary Android manifests, supervises Dalvik bytecode decompilation (JADX), evaluates static security rules, calculates explainable risk scores (0–100), and exports stakeholder-ready PDF reports and machine-readable JSON data.

---

## 🛡️ Architecture & Pipeline Overview

```
+-----------------------------------------------------------------------------------------+
|                                    CLIENT TIER                                          |
|                       React 18 + TypeScript + Vite + Tailwind CSS                       |
|   [Public Landing Page]  [Floating App Dashboard]  [Analysis Studio]  [Findings Viewer] |
+--------------------------------------------+--------------------------------------------+
                                             | HTTPS / JSON REST
                                             v
+-----------------------------------------------------------------------------------------+
|                             API GATEWAY TIER (FastAPI)                                  |
|   - Request Validation (Pydantic v2)                                                    |
|   - Upload Guard (Magic bytes PK\x03\x04 / 50MB ceiling)                                |
|   - Task Broker Dispatcher & Status Query Handlers                                      |
+----------------------+-----------------------------------+------------------------------+
                       |                                   |
                       | Writes Initial Job                | Enqueues Task ID
                       v                                   v
+--------------------------------------+   +----------------------------------------------+
|      DATA TIER (PostgreSQL / SQLite) |   |             TASK BROKER / WORKER             |
|   - Analysis Run Records             |   |   - Stage 1: Archive Guard & Hash Verifier   |
|   - APK Metadata & Hash Registry     |   |   - Stage 2: Manifest & XML Inspector        |
|   - Normalized Findings & Evidence   |   |   - Stage 3: JADX Decompiler Supervisor      |
|   - Detection Rule Catalogue         |   |   - Stage 4: Static Rule Engine (AST/Regex)  |
|   - Report Artifact Registry         |   |   - Stage 5: Risk Engine & Normalization     |
|                                      |   |   - Stage 6: Ephemeral Workspace Purge       |
+--------------------------------------+   +----------------------------------------------+
```

---

## 🚀 Key Engineering Highlights

### 1. Zero-Execution & Archive Hardening
- **Magic-Byte Verification**: Rejects spoofed extensions before unpacking.
- **Zip Slip Defense**: Canonicalizes member paths with `os.path.commonpath` to prevent path traversal (`../../`).
- **Zip Bomb Defense**: Evaluates compression ratios and uncompressed size bounds prior to extraction.
- **Strictly Static**: Never executes or installs APK binaries on host systems.

### 2. Pure Python Binary AndroidManifest Parser
- Parses raw AXML binary chunks (StringPool, ResourceIDs, Start/EndElement tags) directly from the APK without requiring native AAPT or Android SDK dependencies.
- Extracts package identity, SDK bounds, permissions, and flags (`debuggable`, `allowBackup`, `usesCleartextTraffic`).
- Identifies exported Activities, Services, Broadcast Receivers, and Content Providers.

### 3. Decompiler Supervisor with DEX Fallback
- Spawns JADX via `subprocess.Popen` with argument arrays (`shell=False`), wall-clock timeouts (120s), and JVM heap caps (`-Xmx2048m`).
- Seamlessly falls back to an internal, pure Python DEX string pool parser if JADX is not installed.

### 4. Explainable Risk Engine
- Calculates composite risk ratings (0–100) using a transparent formula decoupling **Severity** (Impact) from **Confidence** (Accuracy):
  $$\text{Score} = \min\left(100, \sum \text{Weight}_{\text{Severity}} \times \text{Multiplier}_{\text{Confidence}}\right)$$
- Mapped against CWEs and OWASP MASVS (Mobile Application Security Verification Standard).

### 5. Professional Reporting
- Compiles executive-ready PDF security reports with styled data tables using **ReportLab**.
- Generates machine-readable JSON exports for CI/CD integration.

---

## 🛠️ Quickstart & Local Development

### Prerequisites
- Python 3.11+ (or Python 3.14)
- Node.js 18+ and npm
- (Optional) OpenJDK 17 + JADX for full Java source decompilation

### 1. Backend Setup
```bash
cd backend
python -m venv venv
# On Windows:
.\venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate

pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```
API Documentation will be available at [http://localhost:8000/docs](http://localhost:8000/docs).

### 2. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```
Open [http://localhost:5173](http://localhost:5173) in your browser.

---

## 🧪 Automated Testing

Run the automated backend test suite:
```bash
# From workspace root:
$env:PYTHONPATH="."
.\backend\venv\Scripts\pytest .\backend\tests -v
```

Tests cover:
- Zip Slip path traversal defenses
- Zip bomb decompression explosion guards
- Static secret & crypto pattern detection
- Risk score calculation & deduplication
- Health probes, Demo benchmark ingestion, and PDF/JSON exports

---

## 🐳 Docker Deployment

Run the complete multi-tier stack (PostgreSQL + FastAPI + Vite Nginx) using Docker Compose:
```bash
docker-compose up --build
```
- Frontend UI: `http://localhost:3000`
- Backend API: `http://localhost:8000`
- API Docs: `http://localhost:8000/docs`

---

## 📋 Security Detection Rules

| Rule ID | Title | Severity | CWE | Category |
| :--- | :--- | :--- | :--- | :--- |
| `RULE-MAN-DEBUGGABLE` | Application Is Debuggable | CRITICAL | CWE-215 | Manifest |
| `RULE-MAN-CLEARTEXT` | Cleartext Traffic Allowed | HIGH | CWE-319 | Network |
| `RULE-MAN-BACKUP` | Application Backup Enabled | MEDIUM | CWE-200 | Storage |
| `RULE-MAN-EXPORTED-ACTIVITY`| Exported Activity Without Guard | HIGH | CWE-926 | Manifest |
| `RULE-MAN-EXPORTED-PROVIDER`| Exported Content Provider | CRITICAL | CWE-926 | Manifest |
| `RULE-SRC-AWS-KEY` | Hardcoded AWS Access Key | CRITICAL | CWE-798 | Crypto |
| `RULE-SRC-GOOGLE-API` | Exposed Google API Key | HIGH | CWE-798 | Crypto |
| `RULE-SRC-PRIVATE-KEY` | Embedded Private Key | CRITICAL | CWE-312 | Crypto |
| `RULE-SRC-ECB-CIPHER` | Insecure ECB Cipher Mode | HIGH | CWE-327 | Crypto |
| `RULE-SRC-TRUST-ALL-CERTS` | TLS Certificate Validation Disabled | CRITICAL | CWE-295 | Network |
| `RULE-SRC-WORLD-READABLE` | Insecure File Creation (MODE_WORLD) | HIGH | CWE-732 | Storage |

---

## 📄 License
This project is licensed under the MIT License.
