"""
Configuration module: loads settings from environment variables and/or YAML config file.
Secrets should never be hardcoded; use env vars or a secure config store.
"""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml
from dotenv import load_dotenv


@dataclass
class CyberArkConfig:
    """CyberArk EPV REST API configuration."""

    base_url: str
    app_id: str
    safe: str
    object_name: str
    folder: str = "Root"
    username: Optional[str] = None  # For logon; may use cert instead
    password: Optional[str] = None
    cert_path: Optional[str] = None
    cert_key_path: Optional[str] = None
    verify_ssl: bool = True
    timeout_seconds: int = 30


@dataclass
class VaultConfig:
    """HashiCorp Vault configuration (token-based auth)."""

    url: str
    token: str
    mount_point: str = "secret"
    secret_path: str = ""
    verify_ssl: bool = True
    timeout_seconds: int = 30


@dataclass
class DatabaseConfig:
    """Optional database connection configuration."""

    enabled: bool = False
    driver: str = "postgresql"  # postgresql, mssql, oracle, etc.
    host: str = ""
    port: int = 5432
    database: str = ""
    username: str = ""
    # Password comes from CyberArk or Vault, not from config
    use_cyberark_password: bool = True  # If False, use Vault secret
    query: str = "SELECT 1"
    timeout_seconds: int = 10


@dataclass
class RetryConfig:
    """Retry behavior for API and DB calls."""

    max_attempts: int = 3
    min_wait_seconds: float = 1.0
    max_wait_seconds: float = 10.0


@dataclass
class AppConfig:
    """Application configuration aggregate."""

    cyberark: CyberArkConfig = field(default_factory=lambda: CyberArkConfig("", "", "", ""))
    vault: VaultConfig = field(default_factory=lambda: VaultConfig("", ""))
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    retry: RetryConfig = field(default_factory=RetryConfig)
    log_level: str = "INFO"
    config_path: Optional[str] = None


def _get_env(key: str, default: Optional[str] = None) -> Optional[str]:
    """Get environment variable; empty string treated as missing."""
    value = os.environ.get(key, default)
    return value if value else default


def load_config(config_path: Optional[str] = None) -> AppConfig:
    """
    Load configuration from (in order of precedence):
    1. Environment variables
    2. Optional YAML config file (path from env CONFIG_PATH or argument)
    """
    load_dotenv()

    path = config_path or _get_env("CONFIG_PATH")
    if path and Path(path).exists():
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
    else:
        data = {}

    # Environment overrides for secrets and URLs (never commit these)
    cyberark_data = data.get("cyberark", {})
    vault_data = data.get("vault", {})
    db_data = data.get("database", {})
    retry_data = data.get("retry", {})

    cyberark = CyberArkConfig(
        base_url=_get_env("CYBERARK_BASE_URL") or cyberark_data.get("base_url", ""),
        app_id=_get_env("CYBERARK_APP_ID") or cyberark_data.get("app_id", ""),
        safe=_get_env("CYBERARK_SAFE") or cyberark_data.get("safe", ""),
        object_name=_get_env("CYBERARK_OBJECT_NAME") or cyberark_data.get("object_name", ""),
        folder=cyberark_data.get("folder", "Root"),
        username=_get_env("CYBERARK_USERNAME") or cyberark_data.get("username"),
        password=_get_env("CYBERARK_PASSWORD") or cyberark_data.get("password"),
        cert_path=_get_env("CYBERARK_CERT_PATH") or cyberark_data.get("cert_path"),
        cert_key_path=_get_env("CYBERARK_CERT_KEY_PATH") or cyberark_data.get("cert_key_path"),
        verify_ssl=cyberark_data.get("verify_ssl", True),
        timeout_seconds=int(cyberark_data.get("timeout_seconds", 30)),
    )

    vault = VaultConfig(
        url=_get_env("VAULT_ADDR") or vault_data.get("url", ""),
        token=_get_env("VAULT_TOKEN") or vault_data.get("token", ""),
        mount_point=vault_data.get("mount_point", "secret"),
        secret_path=vault_data.get("secret_path", ""),
        verify_ssl=vault_data.get("verify_ssl", True),
        timeout_seconds=int(vault_data.get("timeout_seconds", 30)),
    )

    database = DatabaseConfig(
        enabled=db_data.get("enabled", False),
        driver=db_data.get("driver", "postgresql"),
        host=_get_env("DB_HOST") or db_data.get("host", ""),
        port=int(_get_env("DB_PORT") or db_data.get("port", 5432)),
        database=_get_env("DB_NAME") or db_data.get("database", ""),
        username=_get_env("DB_USER") or db_data.get("username", ""),
        use_cyberark_password=db_data.get("use_cyberark_password", True),
        query=db_data.get("query", "SELECT 1"),
        timeout_seconds=int(db_data.get("timeout_seconds", 10)),
    )

    retry = RetryConfig(
        max_attempts=int(retry_data.get("max_attempts", 3)),
        min_wait_seconds=float(retry_data.get("min_wait_seconds", 1.0)),
        max_wait_seconds=float(retry_data.get("max_wait_seconds", 10.0)),
    )

    log_level = _get_env("LOG_LEVEL") or data.get("log_level", "INFO")

    return AppConfig(
        cyberark=cyberark,
        vault=vault,
        database=database,
        retry=retry,
        log_level=log_level,
        config_path=path,
    )
