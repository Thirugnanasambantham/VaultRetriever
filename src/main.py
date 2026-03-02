"""
Main orchestrator: retrieves secrets from CyberArk and Vault,
and optionally runs a database query using the retrieved password.
"""

import logging
import sys
from typing import Optional

from .config import load_config
from .cyberark_client import CyberArkClient, CyberArkClientError
from .database import DatabaseError, DatabaseRunner
from .vault_client import VaultClient, VaultClientError

# Configure logging before use
def _setup_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        stream=sys.stdout,
    )


def run(
    config_path: Optional[str] = None,
    *,
    skip_cyberark: bool = False,
    skip_vault: bool = False,
    skip_db: bool = False,
) -> dict:
    """
    Main workflow:
    1. Load config from env and optional config file.
    2. Retrieve password from CyberArk EPV (unless skipped).
    3. Retrieve secret from HashiCorp Vault (unless skipped).
    4. If database is enabled and not skipped, run SELECT using the chosen password.

    :return: Dict with keys: cyberark_password, vault_secret, db_rows (if applicable).
    """
    config = load_config(config_path)
    _setup_logging(config.log_level)
    logger = logging.getLogger(__name__)

    result: dict = {
        "cyberark_password": None,
        "vault_secret": None,
        "db_rows": None,
    }

    cyberark_password: Optional[str] = None
    vault_password: Optional[str] = None

    # --- 1. CyberArk ---
    if not skip_cyberark and config.cyberark.base_url and config.cyberark.safe and config.cyberark.object_name:
        try:
            with CyberArkClient(config.cyberark, config.retry) as client:
                cyberark_password = client.get_password()
            result["cyberark_password"] = "[RETRIEVED]"  # Never log or return actual secret
        except CyberArkClientError as e:
            logger.exception("CyberArk retrieval failed")
            raise
    else:
        if skip_cyberark:
            logger.info("Skipping CyberArk (requested)")
        else:
            logger.info("Skipping CyberArk (incomplete config)")

    # --- 2. Vault ---
    if not skip_vault and config.vault.url and config.vault.token and config.vault.secret_path:
        try:
            vault_client = VaultClient(config.vault, config.retry)
            vault_password = vault_client.get_password()
            result["vault_secret"] = "[RETRIEVED]"
        except VaultClientError as e:
            logger.exception("Vault retrieval failed")
            raise
    else:
        if skip_vault:
            logger.info("Skipping Vault (requested)")
        else:
            logger.info("Skipping Vault (incomplete config)")

    # --- 3. Database (optional) ---
    if (
        not skip_db
        and config.database.enabled
        and config.database.host
        and config.database.database
        and config.database.username
    ):
        # Choose which password to use for DB
        db_password = (
            cyberark_password
            if config.database.use_cyberark_password and cyberark_password
            else vault_password
        )
        if not db_password:
            logger.warning(
                "Database enabled but no password available (CyberArk or Vault). Skipping DB step."
            )
        else:
            try:
                runner = DatabaseRunner(config.database, config.retry)
                rows = runner.execute_query(db_password)
                result["db_rows"] = rows
                logger.info("Database query returned %s row(s)", len(rows))
            except DatabaseError as e:
                logger.exception("Database step failed")
                raise
    else:
        if skip_db or not config.database.enabled:
            logger.info("Skipping database (disabled or not configured)")
        else:
            logger.info("Skipping database (incomplete DB config)")

    return result


def main() -> int:
    """CLI entry point."""
    import argparse

    parser = argparse.ArgumentParser(description="Retrieve secrets from CyberArk and Vault; optionally run DB query.")
    parser.add_argument("--config", "-c", help="Path to YAML config file")
    parser.add_argument("--skip-cyberark", action="store_true", help="Do not call CyberArk")
    parser.add_argument("--skip-vault", action="store_true", help="Do not call Vault")
    parser.add_argument("--skip-db", action="store_true", help="Do not connect to database")
    args = parser.parse_args()

    try:
        run(
            config_path=args.config,
            skip_cyberark=args.skip_cyberark,
            skip_vault=args.skip_vault,
            skip_db=args.skip_db,
        )
        return 0
    except (CyberArkClientError, VaultClientError, DatabaseError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
