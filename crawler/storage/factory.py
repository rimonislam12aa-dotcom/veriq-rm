from __future__ import annotations

from typing import Optional

from crawler.config import DEFAULT_SQLITE_PATH, load_crawler_config
from crawler.storage.base import CrawlerStorageAdapter
from crawler.storage.postgres_adapter import PostgresStorageAdapter
from crawler.storage.sqlite_adapter import SqliteTemporaryStorageAdapter


def create_storage_adapter(
    backend: Optional[str] = None,
    sqlite_path: Optional[str] = None,
    postgres_dsn: Optional[str] = None,
) -> CrawlerStorageAdapter:
    """
    Factory returning the active storage adapter.
    Defaults to 'postgres' using DATABASE_URL or standard PGHOST/PGDATABASE parameters.
    SQLite is selected only when explicitly requested via backend='sqlite' or
    VERIQ_STORAGE_BACKEND=sqlite (for offline/test runs).
    """
    cfg = load_crawler_config()
    selected = (backend or cfg.storage_backend or 'postgres').strip().lower()

    if selected in ('sqlite', 'temp', 'temporary'):
        path = (sqlite_path or cfg.sqlite_path or DEFAULT_SQLITE_PATH).strip()
        return SqliteTemporaryStorageAdapter(db_path=path)

    if selected in ('postgres', 'postgresql', 'pg'):
        dsn = postgres_dsn if postgres_dsn is not None else cfg.postgres_dsn
        return PostgresStorageAdapter(dsn=dsn)

    raise ValueError(
        f'Unsupported storage backend: {selected!r}. Expected "postgres" or "sqlite".'
    )

