# DroidSleuth — System Architecture

## 1. High-Level Architecture

DroidSleuth is composed of four decoupled subsystems:
1. **Frontend**: React 18, TypeScript, Vite, Tailwind CSS, Recharts, Framer Motion, and Lucide React.
2. **API Layer**: FastAPI asynchronous web gateway providing REST endpoints at `/api/v1/`.
3. **Analysis Engine**: Independent static analysis pipeline with safe archive handling, binary XML AST parsing, supervised JADX execution, regex/AST pattern matching, and explainable risk calculation.
4. **Data Persistence**: SQLAlchemy 2.0 ORM with PostgreSQL in production (and SQLite for local development).

## 2. Component Diagram

```mermaid
flowchart TD
    Client["Client Browser\n(Floating UI: React / Vite / Tailwind)"]
    API["API Gateway (FastAPI)\n- Rate Limiting\n- Payload Validation\n- Async Task Dispatch"]
    DB[("Database\n(PostgreSQL / SQLite)\n- Analyses\n- Metadata\n- Findings\n- Rules\n- Reports")]
    Worker["Analysis Worker\n- Zip Guard & Hash\n- Manifest AST Parser\n- JADX Supervisor\n- Static Rule Engine\n- Risk Scoring Matrix"]
    TempStore["Ephemeral Scratch Disk\n(/tmp/droidsleuth/{id})"]

    Client <-->|"HTTPS / REST"| API
    API <-->|"SQLAlchemy 2.0"| DB
    API -->|"Task Trigger"| Worker
    Worker <-->|"Status & Findings"| DB
    Worker <-->|"Extract & Scan"| TempStore
```

## 3. Storage Hierarchy
- **Database**: Persistent storage of normalized findings, APK metadata, and executive reports.
- **Ephemeral Storage**: Raw uploaded APK and decompiled source code exist strictly for the duration of the analysis job and are purged in a deterministic `finally` block.
