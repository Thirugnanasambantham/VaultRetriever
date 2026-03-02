"""
Optional database connectivity: run a simple SELECT using a password
retrieved from CyberArk or Vault. Supports PostgreSQL and SQL Server via standard drivers.
"""

import logging
from contextlib import contextmanager
from typing import Any, Generator, List, Optional, Tuple

from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from .config import DatabaseConfig, RetryConfig

logger = logging.getLogger(__name__)


class DatabaseError(Exception):
    """Raised when database connection or query fails."""

    pass


class DatabaseRunner:
    """
    Execute a simple SELECT query using a cursor.
    Password is injected from the orchestrator (CyberArk or Vault); never stored here.
    """

    def __init__(self, config: DatabaseConfig, retry_config: Optional[RetryConfig] = None):
        self.config = config
        self.retry_config = retry_config or RetryConfig()

    def _connection_params(self, password: str) -> dict:
        """Build connection parameters for the configured driver."""
        if self.config.driver == "postgresql":
            return {
                "host": self.config.host,
                "port": self.config.port,
                "dbname": self.config.database,
                "user": self.config.username,
                "password": password,
                "connect_timeout": self.config.timeout_seconds,
            }
        if self.config.driver == "mssql":
            return {
                "driver": "{ODBC Driver 17 for SQL Server}",
                "server": f"{self.config.host},{self.config.port}",
                "database": self.config.database,
                "uid": self.config.username,
                "pwd": password,
            }
        raise DatabaseError(f"Unsupported database driver: {self.config.driver}")

    @contextmanager
    def connect(self, password: str) -> Generator[Any, None, None]:
        """
        Context manager that yields a connection (or cursor-ready object).
        Caller must close cursor/connection when done.
        """
        conn = None
        try:
            if self.config.driver == "postgresql":
                import psycopg2

                conn = psycopg2.connect(**self._connection_params(password))
                yield conn
            elif self.config.driver == "mssql":
                import pyodbc

                params = self._connection_params(password)
                conn_str = (
                    f"DRIVER={params['driver']};"
                    f"SERVER={params['server']};"
                    f"DATABASE={params['database']};"
                    f"UID={params['uid']};"
                    f"PWD={params['pwd']}"
                )
                conn = pyodbc.connect(conn_str, timeout=self.config.timeout_seconds)
                yield conn
            else:
                raise DatabaseError(f"Unsupported driver: {self.config.driver}")
        finally:
            if conn:
                try:
                    conn.close()
                except Exception as e:
                    logger.warning("Error closing database connection: %s", e)

    @retry(
        retry=retry_if_exception_type((ConnectionError, TimeoutError)),
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=10),
        reraise=True,
    )
    def execute_query(self, password: str) -> List[Tuple[Any, ...]]:
        """
        Execute the configured SELECT query and return rows as list of tuples.
        :param password: Database password (from CyberArk or Vault).
        :return: List of rows; each row is a tuple of column values.
        """
        if not self.config.enabled:
            raise DatabaseError("Database is not enabled in configuration")
        if not password:
            raise DatabaseError("Password is required for database connection")

        with self.connect(password) as conn:
            cursor = conn.cursor()
            try:
                cursor.execute(self.config.query)
                rows = cursor.fetchall()
                logger.info("Query executed successfully, %s row(s) returned", len(rows))
                return rows
            finally:
                cursor.close()
