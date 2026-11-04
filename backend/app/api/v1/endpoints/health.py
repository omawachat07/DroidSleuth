from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import text
from backend.app.db.base import get_db
from backend.app.core.config import settings
from backend.app.engine.decompiler.supervisor import DecompilerSupervisor

router = APIRouter()

@router.get("/health", tags=["Health"])
def health_check(db: Session = Depends(get_db)):
    db_status = "connected"
    try:
        db.execute(text("SELECT 1"))
    except Exception as e:
        db_status = f"unhealthy: {str(e)}"

    return {
        "status": "healthy",
        "service": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "database": db_status,
        "jadx_available": DecompilerSupervisor.is_jadx_available(),
        "public_uploads_enabled": settings.ENABLE_PUBLIC_UPLOADS
    }
