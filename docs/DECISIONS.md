# DroidSleuth — Architecture Decision Records (ADR)

## ADR-01: Framework Selection — FastAPI + Pydantic v2
- **Context**: Need high-throughput asynchronous request handling and strict validation of uploaded files and security reports.
- **Decision**: Adopt FastAPI with Pydantic v2 schemas.
- **Consequences**: Automatic OpenAPI/Swagger generation, sub-millisecond route dispatch, and compile-time type safety.

## ADR-02: Database & ORM — SQLAlchemy 2.0 with PostgreSQL/SQLite Dual Support
- **Context**: Need local development ergonomics without requiring a Dockerized PostgreSQL instance for every quick test, while remaining 100% production-ready for Render Managed PostgreSQL.
- **Decision**: Use SQLAlchemy 2.0 with `Mapped[]` typed models. Default to SQLite (`sqlite:///./droidsleuth.db`) when `DATABASE_URL` is omitted, and seamlessly target PostgreSQL when configured.
- **Consequences**: Zero changes needed in query logic between test environments and cloud deployment.

## ADR-03: APK Manifest Parsing — Pure Python Binary XML Parser + Fallback
- **Context**: Invoking external AAPT/Apktool binaries introduces external system dependencies that can be brittle in containerized and cloud environments.
- **Decision**: Implement a pure Python binary AndroidManifest.xml decoder that parses the string pool, resource IDs, and XML chunk tags directly from the zip stream, with external tool integration when available.
- **Consequences**: High-speed, zero-native-dependency manifest analysis.

## ADR-04: Static Source Analysis — Supervised JADX with Built-in DEX Fallback
- **Context**: JADX may not be available on all minimal host environments or during zero-dependency local runs.
- **Decision**: Build a JADX process supervisor with strict timeouts, alongside a native DEX string and class inspector that extracts string pools and candidate patterns directly from `classes*.dex` if JADX is unavailable.
- **Consequences**: Resilience across environments; never crashes when JADX is absent.
