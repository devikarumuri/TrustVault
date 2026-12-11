"""Application configuration classes for TrustVault.

All secrets and environment-specific credentials are loaded from environment
variables. No default secret keys or database passwords are hardcoded.
"""

from datetime import timedelta
import os
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

load_dotenv(override=False)

BASE_DIR = Path(__file__).resolve().parent


def _parse_bool(value: str | None, default: bool = False) -> bool:
    """Parse common boolean strings from environment variables."""
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: str | None, default: int, *, min_value: int = 1) -> int:
    """Parse a positive integer configuration value from an environment variable."""
    if value is None or not value.strip():
        return default
    try:
        parsed = int(value.strip())
    except ValueError as exc:
        raise ValueError(f"Expected integer configuration value, got {value!r}.") from exc
    if parsed < min_value:
        raise ValueError(f"Configuration value {parsed} must be >= {min_value}.")
    return parsed


def normalize_database_uri(uri: str | None) -> str | None:
    """Normalize hosted PostgreSQL URIs (`postgres://` / `postgresql://` -> `postgresql+psycopg2://`)."""
    if uri is None:
        return None
    if not isinstance(uri, str):
        return uri
    cleaned = uri.strip()
    if not cleaned:
        return cleaned
    lowered = cleaned.lower()
    if lowered.startswith("postgres://"):
        return "postgresql+psycopg2://" + cleaned[len("postgres://") :]
    if lowered.startswith("postgresql://"):
        return "postgresql+psycopg2://" + cleaned[len("postgresql://") :]
    return cleaned


def redact_database_uri(uri: str | None) -> str:
    """Return a database URI string with any password masked for safe diagnostics."""
    if not uri:
        return "<unset>"
    try:
        return make_url(normalize_database_uri(uri)).render_as_string(hide_password=True)
    except ArgumentError:
        return "<invalid-database-uri>"


class BaseConfig:
    """Shared base configuration across all environments."""

    SECRET_KEY = os.environ.get("SECRET_KEY")

    # PostgreSQL / SQLAlchemy configuration
    SQLALCHEMY_DATABASE_URI = normalize_database_uri(os.environ.get("DATABASE_URL"))
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
    }
    DB_POOL_SIZE = _parse_int(os.environ.get("DB_POOL_SIZE"), 5)
    DB_MAX_OVERFLOW = _parse_int(os.environ.get("DB_MAX_OVERFLOW"), 10, min_value=0)
    DB_POOL_RECYCLE = _parse_int(os.environ.get("DB_POOL_RECYCLE"), 1800)
    DB_POOL_TIMEOUT = _parse_int(os.environ.get("DB_POOL_TIMEOUT"), 30)
    ENABLE_PROXY_FIX = _parse_bool(os.environ.get("ENABLE_PROXY_FIX"), default=False)

    # Server-side SQLAlchemy session configuration (Flask-Session)
    SESSION_TYPE = "sqlalchemy"
    SESSION_SQLALCHEMY_TABLE = "sessions"
    SESSION_KEY_PREFIX = "trustvault:"
    SESSION_PERMANENT = True
    SESSION_USE_SIGNER = False
    SESSION_CLEANUP_N_REQUESTS = 100
    SESSION_COOKIE_NAME = "trustvault_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _parse_bool(
        os.environ.get("SESSION_COOKIE_SECURE"), default=True
    )
    PERMANENT_SESSION_LIFETIME = timedelta(
        minutes=_parse_int(os.environ.get("SESSION_LIFETIME_MINUTES"), 30)
    )
    SESSION_REFRESH_EACH_REQUEST = True

    # CSRF protection (Flask-WTF)
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # Private document storage outside app/static/
    _raw_upload_folder = Path(os.environ.get("UPLOAD_FOLDER", str(BASE_DIR / "uploads")))
    UPLOAD_FOLDER = str(
        (
            _raw_upload_folder
            if _raw_upload_folder.is_absolute()
            else BASE_DIR / _raw_upload_folder
        ).resolve()
    )
    MAX_CONTENT_LENGTH = _parse_int(
        os.environ.get("MAX_CONTENT_LENGTH_BYTES"), 16 * 1024 * 1024
    )
    ALLOWED_DOCUMENT_EXTENSIONS = {"pdf", "docx", "txt", "png"}
    ALLOWED_DOCUMENT_MIME_TYPES = {
        "pdf": "application/pdf",
        "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "txt": "text/plain",
        "png": "image/png",
    }

    # Audit log HMAC key for tamper-evident chaining
    AUDIT_HMAC_KEY = os.environ.get("AUDIT_HMAC_KEY")


class DevelopmentConfig(BaseConfig):
    """Local development configuration."""

    DEBUG = True
    TESTING = False
    # Allow explicit local override via env var when running on HTTP localhost
    SESSION_COOKIE_SECURE = _parse_bool(
        os.environ.get("SESSION_COOKIE_SECURE"), default=False
    )


class TestingConfig(BaseConfig):
    """Automated testing configuration for Pytest."""

    DEBUG = False
    TESTING = True
    SQLALCHEMY_DATABASE_URI = normalize_database_uri(os.environ.get("TEST_DATABASE_URL"))
    SESSION_COOKIE_SECURE = False
    WTF_CSRF_ENABLED = False


class ProductionConfig(BaseConfig):
    """Hardened production configuration."""

    DEBUG = False
    TESTING = False
    SESSION_COOKIE_SECURE = True
    PREFERRED_URL_SCHEME = "https"
    WTF_CSRF_ENABLED = True
    ENABLE_PROXY_FIX = _parse_bool(os.environ.get("ENABLE_PROXY_FIX"), default=True)


CONFIG_MAP: dict[str, type[BaseConfig]] = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}
