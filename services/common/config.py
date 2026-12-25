"""Central configuration and outbound allowlist enforcement for MausamShield."""

import os
from pathlib import Path
from urllib.parse import urlparse


BASE_DIR = Path(__file__).resolve().parent.parent.parent


def _load_dotenv() -> None:
    """Load .env file if present without overriding existing environment vars."""
    env_path = BASE_DIR / ".env"
    if not env_path.exists():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        os.environ.setdefault(key.strip(), val.strip())


_load_dotenv()


def _resolve_path(env_key: str, default_rel: str) -> Path:
    raw = os.environ.get(env_key, default_rel)
    p = Path(raw)
    if not p.is_absolute():
        p = (BASE_DIR / p).resolve()
    return p


class Settings:
    """Runtime settings loaded from environment variables."""

    MAUSAM_ENV: str = os.environ.get("MAUSAM_ENV", "local")
    MAUSAM_BIND_HOST: str = os.environ.get("MAUSAM_BIND_HOST", "127.0.0.1")

    APP_SECRET_KEY: str = os.environ.get(
        "APP_SECRET_KEY", "dev-insecure-fallback-change-me-immediately-0000"
    )
    DATA_ENCRYPTION_KEY: str = os.environ.get(
        "DATA_ENCRYPTION_KEY", "8kP9vX2mQ5nR7tW4yZ1bC6dF3gH0jL9mN2pQ5rS8tU4="
    )
    WARNING_SIGNING_SECRET: str = os.environ.get(
        "WARNING_SIGNING_SECRET", "dev-warning-signing-secret-change-me-0000"
    )

    ADMIN_USERNAME: str = os.environ.get("ADMIN_USERNAME", "admin")
    ADMIN_INITIAL_PASSWORD: str = os.environ.get(
        "ADMIN_INITIAL_PASSWORD", "Mausam@Shield#2026!"
    )
    ADMIN_TOTP_SECRET: str = os.environ.get("ADMIN_TOTP_SECRET", "JBSWY3DPEHPK3PXP")

    DEMO_SIMULATOR_ENABLED: bool = (
        os.environ.get("DEMO_SIMULATOR_ENABLED", "true").lower() == "true"
        and os.environ.get("MAUSAM_ENV", "local") == "local"
    )
    SHIELD_DEFAULT_ON: bool = (
        os.environ.get("SHIELD_DEFAULT_ON", "true").lower() == "true"
    )

    PRIVATE_DB_PATH: Path = _resolve_path(
        "PRIVATE_DB_PATH", "./runtime/private/mausam_private.db"
    )
    PUBLIC_DB_PATH: Path = _resolve_path(
        "PUBLIC_DB_PATH", "./runtime/public/mausam_public.db"
    )
    PUBLIC_RADAR_DIR: Path = _resolve_path(
        "PUBLIC_RADAR_DIR", "./runtime/public/radar"
    )
    PRIVATE_RADAR_DIR: Path = _resolve_path(
        "PRIVATE_RADAR_DIR", "./runtime/private/radar"
    )
    BACKUP_DIR: Path = _resolve_path("BACKUP_DIR", "./runtime/backups")
    APPEND_ONLY_BACKUP_DIR: Path = _resolve_path(
        "APPEND_ONLY_BACKUP_DIR", "./runtime/append_only_backups"
    )
    EVIDENCE_DIR: Path = _resolve_path("EVIDENCE_DIR", "./runtime/evidence")
    QUARANTINE_DIR: Path = _resolve_path("QUARANTINE_DIR", "./runtime/quarantine")
    UPLOAD_DIR: Path = _resolve_path("UPLOAD_DIR", "./runtime/uploads")

    DATA_SERVICE_URL: str = os.environ.get("DATA_SERVICE_URL", "http://127.0.0.1:5001")
    API_MAIN_URL: str = os.environ.get("API_MAIN_URL", "http://127.0.0.1:5002")
    API_STANDBY_URL: str = os.environ.get("API_STANDBY_URL", "http://127.0.0.1:5003")
    ADMIN_API_URL: str = os.environ.get("ADMIN_API_URL", "http://127.0.0.1:5004")
    MONITOR_URL: str = os.environ.get("MONITOR_URL", "http://127.0.0.1:5005")
    BACKUP_URL: str = os.environ.get("BACKUP_URL", "http://127.0.0.1:5006")
    GATEWAY_URL: str = os.environ.get("GATEWAY_URL", "http://127.0.0.1:8080")

    TELEGRAM_BOT_TOKEN: str = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    TELEGRAM_ADMIN_CHAT_ID: str = os.environ.get("TELEGRAM_ADMIN_CHAT_ID", "")
    GEMINI_API_KEY: str = os.environ.get("GEMINI_API_KEY", "")

    OUTBOUND_ALLOWLIST: tuple[str, ...] = tuple(
        h.strip().lower()
        for h in os.environ.get(
            "OUTBOUND_ALLOWLIST",
            "api.open-meteo.com,api.telegram.org,generativelanguage.googleapis.com,sachet.ndma.gov.in",
        ).split(",")
        if h.strip()
    )


def ensure_runtime_dirs() -> None:
    """Create required runtime directories if missing."""
    for p in (
        Settings.PRIVATE_DB_PATH.parent,
        Settings.PUBLIC_DB_PATH.parent,
        Settings.PUBLIC_RADAR_DIR,
        Settings.PRIVATE_RADAR_DIR,
        Settings.BACKUP_DIR,
        Settings.APPEND_ONLY_BACKUP_DIR,
        Settings.EVIDENCE_DIR,
        Settings.QUARANTINE_DIR,
        Settings.UPLOAD_DIR,
    ):
        p.mkdir(parents=True, exist_ok=True)


def is_outbound_allowed(url: str) -> bool:
    """Enforce outbound allowlist: only approved external hosts or local service mesh."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    internal_hosts = {
        "127.0.0.1",
        "localhost",
        "data-service",
        "api-main",
        "api-standby",
        "admin-api",
        "monitor",
        "backup",
        "gateway",
    }
    if host in internal_hosts:
        return True
    return host in Settings.OUTBOUND_ALLOWLIST
