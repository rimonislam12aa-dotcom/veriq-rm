from __future__ import annotations

import os
from typing import Optional

from crawler.config import (
    DEFAULT_SQLITE_PATH,
    load_crawler_config,
    validate_crawler_postgres_dsn,
)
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
    Defaults to 'postgres' using strictly CRAWLER_DATABASE_URL (never falls back
    to DATABASE_URL or ambient PG* variables) and validates isolation settings
    before opening any connection pool.
    SQLite is selected only when explicitly requested via backend='sqlite' or
    VERIQ_STORAGE_BACKEND=sqlite (for offline/test runs).
    """
    cfg = load_crawler_config()
    selected = (backend or cfg.storage_backend or 'postgres').strip().lower()

    if selected in ('sqlite', 'temp', 'temporary'):
        path = (sqlite_path or cfg.sqlite_path or DEFAULT_SQLITE_PATH).strip()
        return SqliteTemporaryStorageAdapter(db_path=path)

    if selected in ('postgres', 'postgresql', 'pg'):
        if postgres_dsn is not None:
            return PostgresStorageAdapter(dsn=postgres_dsn)
        dsn = cfg.postgres_dsn
        if not dsn:
            return PostgresStorageAdapter(dsn='')
        target = validate_crawler_postgres_dsn(dsn, env=os.environ)
        return PostgresStorageAdapter(dsn=dsn, isolation_target=target)

    raise ValueError(
        f'Unsupported storage backend: {selected!r}. Expected "postgres" or "sqlite".'
    )
