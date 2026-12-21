"""Modular storage adapters for the VERIQ Web Crawler."""

from .base import CrawlerStorageAdapter
from .factory import create_storage_adapter
from .postgres_adapter import PostgresConfigurationError, PostgresStorageAdapter
from .sqlite_adapter import SqliteTemporaryStorageAdapter

__all__ = [
    'CrawlerStorageAdapter',
    'PostgresConfigurationError',
    'PostgresStorageAdapter',
    'SqliteTemporaryStorageAdapter',
    'create_storage_adapter',
]
