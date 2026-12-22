import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()


def _as_bool(value: str, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


class Config:
    """Application configuration loaded from environment variables."""

    SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-change-this-secret-key-before-deployment")
    DEBUG = _as_bool(os.getenv("FLASK_DEBUG"), False)

    # MySQL database settings
    MYSQL_HOST = os.getenv("MYSQL_HOST", "localhost")
    MYSQL_PORT = int(os.getenv("MYSQL_PORT", "3306"))
    MYSQL_USER = os.getenv("MYSQL_USER", "root")
    MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD", "")
    MYSQL_DATABASE = os.getenv("MYSQL_DATABASE", "health_camp_db")

    # Session & cookie security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _as_bool(os.getenv("SESSION_COOKIE_SECURE"), False)
    PERMANENT_SESSION_LIFETIME = timedelta(hours=int(os.getenv("SESSION_HOURS", "8")))

    # Pagination / display defaults
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024  # 2 MB safety limit
    APP_NAME = "Smart Community Health Camp Management System"
    SHORT_NAME = "HealthCamp Pro"
    ORG_EMAIL = os.getenv("ORG_EMAIL", "care@smarthealthcamp.org")
    ORG_PHONE = os.getenv("ORG_PHONE", "+91 80 4120 8890")
    ORG_ADDRESS = os.getenv("ORG_ADDRESS", "Community Health Directorate, MG Road, Bengaluru 560001")
