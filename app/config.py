from pydantic import Field
from pydantic_settings import BaseSettings
from typing import Optional

class Settings(BaseSettings):
    redis_url: str = "redis://localhost:6379/0"
    mongo_url: str = "mongodb://localhost:27017"
    mongo_db: str = "forensics"
    vt_api_key: Optional[str] = None
    mobsf_url: str = "http://mobsf:8000"
    mobsf_api_key: Optional[str] = None
    secret_key: str = "dev-secret-change-in-production"  # must be overridden outside dev
    living_intel_url: str = "http://living-intel:8080"
    misp_url: Optional[str] = None
    api_keys: str = ""  # Comma separated. Each entry is "key" (admin) or "key=owner" (bound to one user_id), see app/auth.py
    allow_open_dev: bool = False  # Explicit opt in to run with no API key (local dev only)
    living_intel_api_key: Optional[str] = None  # Sent as X-API-Key to the Living Intel service
    max_upload_mb: int = Field(200, gt=0, le=2048)
    strict_apk_check: bool = True  # reject uploads whose zip end record is missing (truncated files)
    misp_ca_cert: Optional[str] = None  # CA bundle path for MISP TLS verification
    upload_dir: str = "/data/uploads"
    # Privacy settings. Nothing leaves the machine unless these are switched on.
    retention_days: int = 30  # age limit for uploads and artifacts, 0 disables the purge
    scan_retention_days: int = 90  # age limit for scan records, 0 disables
    audit_retention_days: int = 365  # age limit for audit log entries, 0 disables
    delete_after_scan: bool = True  # securely remove the sample once the scan finishes
    share_samples_externally: bool = False  # allow sample uploads to third party services
    hash_lookups_enabled: bool = False  # allow hash only lookups (no file content)
    artifact_dir: str = "/tmp"  # where decompiler output is written
    
    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        extra = "ignore"


DEV_SECRET_KEY = "dev-secret-change-in-production"
MIN_SECRET_LENGTH = 16
_PLACEHOLDERS = {"changeme", "change-me", "secret", "password", "your-secret-key", "your_secret_key", "replace-me"}


def check_secret_key(s: "Settings") -> None:
    """Refuse to start with an empty or default SECRET_KEY unless open dev mode is on."""
    if s.allow_open_dev:
        return
    key = s.secret_key.strip()
    if not key or s.secret_key == DEV_SECRET_KEY or key.lower() in _PLACEHOLDERS:
        raise RuntimeError("SECRET_KEY is empty or a placeholder. Set a strong random value.")
    if len(key) < MIN_SECRET_LENGTH:
        raise RuntimeError(f"SECRET_KEY is shorter than {MIN_SECRET_LENGTH} characters. Set a strong random value.")


settings = Settings()