# VaultRetriever

Production-ready Python solution to retrieve secrets from **CyberArk EPV** and **HashiCorp Vault**, with optional database connectivity using the retrieved credentials.

## Features

- **CyberArk EPV**: REST API authentication and password retrieval by safe/object name
- **HashiCorp Vault**: Token-based authentication and secret retrieval (KV v1/v2)
- **Optional database**: Run a simple SELECT query using the password from CyberArk or Vault
- **Enterprise-grade**: Modular design, retry handling, structured logging, config via env or YAML
- **Secure**: No hardcoded credentials; use environment variables or a secure config store

## Project Structure

```
VaultRetriever/
├── src/
│   ├── __init__.py
│   ├── config.py           # Configuration (env + YAML)
│   ├── cyberark_client.py  # CyberArk EPV REST client
│   ├── vault_client.py     # HashiCorp Vault client
│   ├── database.py         # Optional DB connection and query
│   └── main.py             # Orchestrator and CLI
├── run.py                  # Entry point
├── requirements.txt
├── config.example.yaml     # Example YAML config
├── .env.example            # Example environment variables
└── README.md
```

## Installation

### 1. Create a virtual environment (recommended)

```bash
python -m venv .venv
.venv\Scripts\activate   # Windows
# source .venv/bin/activate   # Linux/macOS
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Database drivers (only if using database feature)

Install the driver for your database:

```bash
# PostgreSQL
pip install psycopg2-binary

# SQL Server
pip install pyodbc
```

## Configuration

Configuration is loaded in this order (later overrides earlier):

1. **Environment variables** (recommended for secrets)
2. **YAML config file** (path via `CONFIG_PATH` or `--config`)

### Environment variables

Copy `.env.example` to `.env` and set values. **Never commit `.env`.**

| Variable | Description |
|----------|-------------|
| `CONFIG_PATH` | Path to YAML config (optional) |
| `CYBERARK_BASE_URL` | CyberArk EPV base URL |
| `CYBERARK_SAFE` | Safe name |
| `CYBERARK_OBJECT_NAME` | Account object name |
| `CYBERARK_USERNAME` | API logon username |
| `CYBERARK_PASSWORD` | API logon password |
| `CYBERARK_CERT_PATH` | Client cert for mTLS (path to PEM; or cert+key combined) |
| `CYBERARK_CERT_KEY_PATH` | Client cert private key (omit if using single PEM in `CYBERARK_CERT_PATH`) |
| `VAULT_ADDR` | Vault server URL |
| `VAULT_TOKEN` | Vault authentication token |
| `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER` | Database connection (if enabled) |
| `LOG_LEVEL` | Logging level (default: INFO) |

### YAML config

Copy `config.example.yaml` to `config.yaml` and fill in values. Prefer env vars for secrets.

```yaml
cyberark:
  base_url: "https://cyberark.example.com"
  safe: "MySafe"
  object_name: "MyAccount"
vault:
  url: "https://vault.example.com"
  mount_point: "secret"
  secret_path: "myapp/db"
database:
  enabled: true
  driver: "postgresql"
  host: "localhost"
  port: 5432
  database: "mydb"
  username: "app_user"
  use_cyberark_password: true
  query: "SELECT 1"
```

## Usage

### Run full workflow (CyberArk + Vault + optional DB)

```bash
python run.py
# Or with explicit config:
python run.py --config config.yaml
```

### Skip specific steps

```bash
python run.py --skip-vault        # Only CyberArk (and DB if enabled)
python run.py --skip-cyberark     # Only Vault (and DB if enabled)
python run.py --skip-db           # No database connection
```

### Programmatic use

```python
from src.main import run

result = run(config_path="config.yaml")
# result["cyberark_password"] / result["vault_secret"] = "[RETRIEVED]"
# result["db_rows"] = list of rows if DB was run
```

## Security Notes

- **CyberArk certificate**: When `CYBERARK_CERT_PATH` (and optionally `CYBERARK_CERT_KEY_PATH`) are set, the client certificate is sent for mTLS on every CyberArk API request. Use two files (cert + key) or a single PEM containing both.
- **Secrets**: Store credentials in environment variables, a secrets manager, or CI/CD secrets—never in committed config files.
- **Logging**: Passwords are never logged; only placeholders like `[RETRIEVED]` appear in results.
- **TLS**: Use `verify_ssl: true` in production; set `verify_ssl: false` only for local/dev with self-signed certs.
- **Vault token**: Prefer short-lived tokens or dynamic auth (e.g. approle) where possible.

## Error Handling and Retries

- **CyberArk / Vault**: Transient HTTP errors (5xx) are retried with exponential backoff (configurable in `retry` section).
- **Database**: Connection and timeout errors are retried via tenacity.
- Exceptions: `CyberArkClientError`, `VaultClientError`, `DatabaseError` are raised on failure.

## License

Use as needed for your organization.
