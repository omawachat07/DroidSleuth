from typing import List, Union
from pydantic import AnyHttpUrl, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
import tempfile
import os

class Settings(BaseSettings):
    PROJECT_NAME: str = "DroidSleuth"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"
    
    # Database
    DATABASE_URL: str = "sqlite:///./droidsleuth.db"
    
    # Upload & Worker
    MAX_UPLOAD_SIZE_MB: int = 50
    TEMP_DIR: str = os.path.join(tempfile.gettempdir(), "droidsleuth")
    JADX_PATH: str = "jadx"
    JADX_TIMEOUT_SECONDS: int = 120
    
    # CORS
    BACKEND_CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "*"
    ]
    
    # Security & Abuse controls
    ENABLE_PUBLIC_UPLOADS: bool = True
    MAX_UNCOMPRESSED_RATIO: float = 10.0
    MAX_UNCOMPRESSED_BYTES: int = 300 * 1024 * 1024  # 300 MB
    
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore"
    )

settings = Settings()
