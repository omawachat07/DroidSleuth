from fastapi import APIRouter
from backend.app.api.v1.endpoints import health, analyses, findings, reports

api_router = APIRouter()

api_router.include_router(health.router)
api_router.include_router(analyses.router)
api_router.include_router(findings.router)
api_router.include_router(reports.router)
