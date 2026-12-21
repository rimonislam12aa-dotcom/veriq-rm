from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import quote, urlencode

DEFAULT_STORAGE_BACKEND = 'postgres'
DEFAULT_CRAWLER_DATA_DIR = 'data'
DEFAULT_SQLITE_FILENAME = 'veriq_crawler_temp.sqlite3'
DEFAULT_SQLITE_PATH = f'{DEFAULT_CRAWLER_DATA_DIR}/{DEFAULT_SQLITE_FILENAME}'


def resolve_postgres_dsn_from_env() -> str:
    """
    Resolve a PostgreSQL connection URI strictly from canonical PostgreSQL parameters:
      1. DATABASE_URL
      2. Standard libpq parameters: PGHOST, PGPORT, PGDATABASE, PGUSER, PGPASSWORD,
         PGSSLMODE, PGSSLROOTCERT, PGSSLCERT, PGSSLKEY
    """
    direct = os.environ.get('DATABASE_URL', '').strip()
    if direct:
        return direct

    host = os.environ.get('PGHOST', '').strip()
    database = os.environ.get('PGDATABASE', '').strip()
    if not host or not database:
        return ''

    raw_port = os.environ.get('PGPORT', '5432').strip() or '5432'
    try:
        port = int(raw_port)
    except ValueError as exc:
        raise ValueError('Invalid PGPORT value; expected integer between 1 and 65535.') from exc
    if port < 1 or port > 65535:
        raise ValueError('Invalid PGPORT value; expected integer between 1 and 65535.')

    user = os.environ.get('PGUSER', '').strip()
    password = os.environ.get('PGPASSWORD', '')
    auth = ''
    if user:
        auth = quote(user, safe='')
        if password:
            auth = f'{auth}:{quote(password, safe="")}'
        auth = f'{auth}@'

    formatted_host = f'[{host}]' if ':' in host and not host.startswith('[') else host
    base_uri = f'postgresql://{auth}{formatted_host}:{port}/{quote(database, safe="")}'

    params: dict[str, str] = {}
    for env_key, query_key in (
        ('PGSSLMODE', 'sslmode'),
        ('PGSSLROOTCERT', 'sslrootcert'),
        ('PGSSLCERT', 'sslcert'),
        ('PGSSLKEY', 'sslkey'),
    ):
        val = os.environ.get(env_key, '').strip()
        if val:
            params[query_key] = val

    return f'{base_uri}?{urlencode(params)}' if params else base_uri


@dataclass(frozen=True, slots=True)
class CrawlerConfig:
    """Crawler runtime storage configuration defaulting to PostgreSQL."""

    storage_backend: str = DEFAULT_STORAGE_BACKEND
    sqlite_path: str = DEFAULT_SQLITE_PATH
    data_dir: str = DEFAULT_CRAWLER_DATA_DIR
    postgres_dsn: str = ''


def load_crawler_config() -> CrawlerConfig:
    """
    Resolve crawler settings defaulting strictly to PostgreSQL.
    Canonical variables:
      - VERIQ_STORAGE_BACKEND (defaults to 'postgres'; set 'sqlite' only for explicit local/offline runs)
      - DATABASE_URL or standard PGHOST/PGPORT/PGDATABASE/PGUSER/PGPASSWORD/PGSSL* parameters
      - CRAWLER_DATA_DIR / VERIQ_SQLITE_PATH (used only when VERIQ_STORAGE_BACKEND=sqlite)
    """
    backend = (
        os.environ.get('VERIQ_STORAGE_BACKEND')
        or DEFAULT_STORAGE_BACKEND
    ).strip().lower()

    data_dir = (
        os.environ.get('CRAWLER_DATA_DIR')
        or DEFAULT_CRAWLER_DATA_DIR
    ).strip() or DEFAULT_CRAWLER_DATA_DIR
    default_db_file = f'{data_dir.rstrip("/")}/{DEFAULT_SQLITE_FILENAME}'

    sqlite_path = (
        os.environ.get('VERIQ_SQLITE_PATH') or default_db_file
    ).strip() or default_db_file

    postgres_dsn = resolve_postgres_dsn_from_env()

    return CrawlerConfig(
        storage_backend=backend,
        sqlite_path=sqlite_path,
        data_dir=data_dir,
        postgres_dsn=postgres_dsn,
    )
