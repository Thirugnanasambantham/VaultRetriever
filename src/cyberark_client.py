"""
CyberArk EPV (Enterprise Password Vault) REST API client.
Retrieves account passwords using the Accounts API (Get Password).
Uses Application ID authentication or user/password (or certificate) as required.
"""

import logging
from typing import Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .config import CyberArkConfig, RetryConfig

logger = logging.getLogger(__name__)


class CyberArkClientError(Exception):
    """Raised when CyberArk API returns an error or request fails."""

    pass


class CyberArkClient:
    """
    Client for CyberArk EPV REST API to retrieve account passwords.
    Implements retry logic for transient failures and proper error handling.
    """

    # Common EPV REST endpoints (may vary by CyberArk version)
    AUTH_ENDPOINT = "PasswordVault/API/auth/cyberark/logon"
    ACCOUNTS_API = "PasswordVault/api/Accounts"

    def __init__(self, config: CyberArkConfig, retry_config: Optional[RetryConfig] = None):
        self.config = config
        self.retry_config = retry_config or RetryConfig()
        self._session = self._build_session()
        self._token: Optional[str] = None

    def _build_session(self) -> requests.Session:
        """
        Build a requests session with retry strategy and optional client certificate.
        When cert_path (and optionally cert_key_path) are set, the certificate is
        supplied for mTLS on all CyberArk API calls (logon, account search, password retrieve).
        """
        session = requests.Session()
        retry = Retry(
            total=self.retry_config.max_attempts,
            backoff_factor=self.retry_config.min_wait_seconds,
            status_forcelist={500, 502, 503, 504},
            allowed_methods=["GET", "POST", "HEAD"],
        )
        adapter = HTTPAdapter(max_retries=retry)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        session.verify = self.config.verify_ssl
        # Client certificate for mTLS: tuple (cert, key) or single path to PEM with both
        if self.config.cert_path and self.config.cert_key_path:
            session.cert = (self.config.cert_path, self.config.cert_key_path)
        elif self.config.cert_path:
            session.cert = self.config.cert_path  # Single file (cert + key in one PEM)
        return session

    def _base_url(self) -> str:
        """Normalize base URL (no trailing slash)."""
        url = self.config.base_url.rstrip("/")
        return url

    def _auth_headers(self) -> dict:
        """Return authorization headers (token or basic)."""
        if self._token:
            return {"Authorization": self._token}
        # Some EPV setups use Basic auth for the API user
        if self.config.username and self.config.password:
            from requests.auth import HTTPBasicAuth

            self._session.auth = HTTPBasicAuth(self.config.username, self.config.password)
        return {}

    def logon(self) -> None:
        """
        Authenticate to CyberArk and obtain session token.
        Uses /PasswordVault/API/auth/cyberark/logon with username/password.
        Both username and password must be set in config (or env).
        """
        base = self._base_url()
        if not base:
            raise CyberArkClientError("CyberArk base_url is not configured")
        if not self.config.username or not self.config.password:
            raise CyberArkClientError("CyberArk username and password are required for logon")

        url = f"{base}/{self.AUTH_ENDPOINT}"
        payload = {
            "username": self.config.username,
            "password": self.config.password,
        }
        headers = {"Content-Type": "application/json"}
        if self.config.app_id:
            headers["CyberArkLogonRequestType"] = "API"
        resp = self._session.post(
            url,
            json=payload,
            headers=headers,
            verify=self.config.verify_ssl,
            timeout=self.config.timeout_seconds,
        )
        resp.raise_for_status()
        self._token = resp.text.strip('"')
        logger.info("CyberArk logon successful")

    def get_password(self, account_id: Optional[str] = None) -> str:
        """
        Retrieve the password for the configured safe/object, or by account ID.
        If account_id is not provided, looks up by safe + object name (and optional folder).
        """
        base = self._base_url()
        if not base:
            raise CyberArkClientError("CyberArk base_url is not configured")

        if not self._token and (self.config.username and self.config.password):
            self.logon()
        if not self._token:
            raise CyberArkClientError("Not authenticated to CyberArk; provide username/password or logon first")

        if account_id:
            # Direct retrieval by account ID
            url = f"{base}/{self.ACCOUNTS_API}/{account_id}/Password/Retrieve"
        else:
            # Find account by safe + object name
            search_url = f"{base}/{self.ACCOUNTS_API}"
            params = {
                "search": self.config.object_name,
                "safe": self.config.safe,
            }
            search_resp = self._session.get(
                search_url,
                params=params,
                headers={"Authorization": self._token, "Content-Type": "application/json"},
                verify=self.config.verify_ssl,
                timeout=self.config.timeout_seconds,
            )
            search_resp.raise_for_status()
            results = search_resp.json().get("value") or search_resp.json().get("Accounts") or []
            if not results:
                raise CyberArkClientError(
                    f"No account found for safe={self.config.safe}, object={self.config.object_name}"
                )
            # Use first match; in production you may match folder too
            account_id = results[0].get("id") or results[0].get("AccountID")
            if not account_id:
                raise CyberArkClientError("Account response missing id")
            url = f"{base}/{self.ACCOUNTS_API}/{account_id}/Password/Retrieve"

        resp = self._session.post(
            url,
            json={},
            headers={"Authorization": self._token, "Content-Type": "application/json"},
            verify=self.config.verify_ssl,
            timeout=self.config.timeout_seconds,
        )
        resp.raise_for_status()
        password = resp.text.strip('"')
        logger.info("Password retrieved from CyberArk successfully")
        return password

    def logout(self) -> None:
        """Invalidate session token."""
        if not self._token:
            return
        base = self._base_url()
        url = f"{base}/PasswordVault/API/auth/logoff"
        try:
            self._session.post(
                url,
                headers={"Authorization": self._token},
                verify=self.config.verify_ssl,
                timeout=5,
            )
        except Exception as e:
            logger.warning("CyberArk logoff request failed: %s", e)
        finally:
            self._token = None

    def __enter__(self) -> "CyberArkClient":
        if self.config.username and self.config.password:
            self.logon()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.logout()
