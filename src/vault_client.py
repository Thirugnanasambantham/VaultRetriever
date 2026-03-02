"""
HashiCorp Vault client for token-based authentication.
Reads secrets from KV v1 or v2 engine.
"""

import logging
from typing import Any, Optional

import hvac
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from .config import RetryConfig, VaultConfig

logger = logging.getLogger(__name__)


class VaultClientError(Exception):
    """Raised when Vault read or auth fails."""

    pass


class VaultClient:
    """
    HashiCorp Vault client using token authentication.
    Supports KV secrets engine v1 and v2 with retry logic.
    """

    def __init__(self, config: VaultConfig, retry_config: Optional[RetryConfig] = None):
        self.config = config
        self.retry_config = retry_config or RetryConfig()
        self._client: Optional[hvac.Client] = None

    def _get_client(self) -> hvac.Client:
        """Lazy-initialize and return the HVAC client."""
        if self._client is None:
            if not self.config.url or not self.config.token:
                raise VaultClientError("Vault url and token must be set")
            self._client = hvac.Client(
                url=self.config.url,
                token=self.config.token,
                verify=self.config.verify_ssl,
                timeout=self.config.timeout_seconds,
            )
            if not self._client.is_authenticated():
                raise VaultClientError("Vault token is invalid or expired")
            logger.info("Vault client initialized and authenticated")
        return self._client

    @retry(
        retry=retry_if_exception_type((hvac.exceptions.VaultDown, hvac.exceptions.InternalServerError)),
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=10),
        reraise=True,
    )
    def read_secret(self, path: Optional[str] = None, key: Optional[str] = None) -> Any:
        """
        Read a secret from Vault KV engine.
        :param path: Override config secret_path (e.g. 'myapp/db')
        :param key: Optional key within the secret (e.g. 'password'). If None, returns full secret dict.
        :return: Secret value (string if key given) or dict of the secret.
        """
        client = self._get_client()
        secret_path = path or self.config.secret_path
        if not secret_path:
            raise VaultClientError("Vault secret_path is not configured")

        mount = self.config.mount_point
        # HVAC read_secret_version for KV v2, read_secret for KV v1
        try:
            response = client.secrets.kv.v2.read_secret_version(
                path=secret_path,
                mount_point=mount,
            )
            data = response.get("data", {}).get("data", response.get("data", {}))
        except hvac.exceptions.InvalidPath:
            # Fallback to KV v1
            try:
                response = client.secrets.kv.v1.read_secret(path=secret_path, mount_point=mount)
                data = response.get("data", {})
            except Exception as e:
                raise VaultClientError(f"Vault read failed for path={secret_path}: {e}") from e
        except Exception as e:
            raise VaultClientError(f"Vault read failed for path={secret_path}: {e}") from e

        if not data:
            raise VaultClientError(f"Empty secret at path={secret_path}")

        if key:
            if key not in data:
                raise VaultClientError(f"Key '{key}' not found in secret at path={secret_path}")
            value = data[key]
            logger.info("Secret key '%s' retrieved from Vault successfully", key)
            return value
        logger.info("Secret retrieved from Vault successfully")
        return data

    def get_password(self, path: Optional[str] = None, key: str = "password") -> str:
        """
        Convenience method to return the password field from a secret.
        :param path: Override secret path.
        :param key: Key name for password (default 'password').
        :return: Password string.
        """
        value = self.read_secret(path=path, key=key)
        if not isinstance(value, str):
            raise VaultClientError(f"Expected string for key '{key}', got {type(value)}")
        return value
