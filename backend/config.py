from pydantic_settings import BaseSettings
from functools import lru_cache
from typing import Optional
import os


class Settings(BaseSettings):
    """Application settings loaded from environment variables"""
    
    # MongoDB Configuration
    mongodb_url: str = "mongodb://localhost:27017"
    mongodb_db_name: str = "ai_security_scanner"
    
    # Google Gemini API
    gemini_api_key: str
    
    # FastAPI Configuration
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    api_secret_key: str
    
    # CORS Settings
    allowed_origins: str = "http://localhost,http://localhost:8080"
    
    # WPScan API (optional - for enhanced plugin vulnerability scanning)
    wpscan_api_key: Optional[str] = None
    
    # Scanning Configuration
    max_scan_depth: int = 10
    scan_timeout: int = 300
    max_concurrent_scans: int = 3
    
    # Local WordPress Configuration
    # Auto-detect: Go up two levels from backend/ (where this file is) to reach plugins/
    wp_plugin_dir: str = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
    
    class Config:
        env_file = ".env"
        case_sensitive = False
    
    def get_allowed_origins_list(self) -> list:
        """Convert comma-separated origins to list"""
        return [origin.strip() for origin in self.allowed_origins.split(",")]


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance"""
    return Settings()
