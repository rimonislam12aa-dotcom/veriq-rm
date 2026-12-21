from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Optional

CategoryHint = Literal[
    'Government & Official',
    'Academic & Scientific',
    'International Organization',
    'Reputable Journalism',
    'Policy & Think Tank',
    'Other Web Source',
]

DomainLanguage = Literal['bn', 'en', 'bilingual']
DocumentLanguage = Literal['bn', 'en', 'mixed']
ContentDepth = Literal['full_text', 'snippet']
ContentFormat = Literal['html_article', 'pdf_document']
CrawlUrlStatus = Literal[
    'pending',
    'queued',
    'processing',
    'retry_scheduled',
    'fetched',
    'completed',
    'skipped_robots',
    'skipped_policy',
    'failed',
    'blocked_ssrf',
]
PublicationDateSource = Literal[
    'meta_tag',
    'json_ld',
    'rss_feed',
    'html_time',
    'http_header',
    'doi_metadata',
]

MAX_PILOT_DOCUMENTS = 1000
MAX_PILOT_CONTENT_CHARS = 25_000
MAX_PUBLIC_EXCERPT_CHARS = 1_000


@dataclass(slots=True)
class CrawlDomain:
    domain: str
    display_name: str
    base_url: str
    category_hint: CategoryHint = 'Other Web Source'
    primary_language: DomainLanguage = 'en'
    is_enabled: bool = True
    crawl_delay_ms: int = 2000
    max_pages_per_run: int = 100
    robots_allowed: bool = True
    robots_checked_at: Optional[str] = None
    copyright_policy: str = 'excerpt_and_index_only'
    authority_score: int = 50
    notes: Optional[str] = None
    id: Optional[int] = None


@dataclass(slots=True)
class CrawlUrl:
    domain_id: int
    canonical_url: str
    url_hash: str
    status: CrawlUrlStatus = 'pending'
    discovered_from_url: Optional[str] = None
    depth: int = 0
    http_status: Optional[int] = None
    content_type: Optional[str] = None
    etag: Optional[str] = None
    last_modified_header: Optional[str] = None
    retry_count: int = 0
    attempt_count: int = 0
    last_error_code: Optional[str] = None
    error_category: Optional[str] = None
    last_crawled_at: Optional[str] = None
    last_attempt_at: Optional[str] = None
    next_retry_at: Optional[str] = None
    lease_owner: Optional[str] = None
    lease_expires_at: Optional[str] = None
    last_heartbeat_at: Optional[str] = None
    job_id: Optional[str] = None
    priority: int = 100
    id: Optional[int] = None


@dataclass(slots=True)
class FrontierMetrics:
    pending: int = 0
    processing: int = 0
    completed: int = 0
    failed: int = 0
    retry_scheduled: int = 0
    active_workers: int = 0
    active_leases: int = 0
    last_successful_processing_at: Optional[str] = None


@dataclass(slots=True)
class CrawledDocument:
    domain_id: int
    canonical_url: str
    url_hash: str
    title_original: str
    title_normalized: str
    domain: str
    category_hint: CategoryHint
    language: DocumentLanguage
    extracted_text: str
    normalized_text: str
    content_sha256: str
    excerpt: str = ''
    crawl_url_id: Optional[int] = None
    doi: Optional[str] = None
    fetched_url: Optional[str] = None
    publisher: Optional[str] = None
    authors: list[str] = field(default_factory=list)
    metadata_provenance: Optional[dict[str, str]] = None
    publication_date: Optional[str] = None
    publication_date_raw: Optional[str] = None
    publication_date_source: Optional[PublicationDateSource] = None
    content_depth: ContentDepth = 'full_text'
    content_format: ContentFormat = 'html_article'
    word_count: int = 0
    simhash64: Optional[int] = None
    authority_tier: int = 50
    is_indexable: bool = True
    id: Optional[str] = None


@dataclass(slots=True)
class CrawlRunStats:
    run_id: Optional[str] = None
    pages_fetched: int = 0
    documents_inserted: int = 0
    documents_updated: int = 0
    duplicates_skipped: int = 0
    robots_skipped: int = 0
    disallowed_domains_skipped: int = 0
    ssrf_blocked: int = 0
    skipped_urls_count: int = 0
    errors_count: int = 0
    cancelled: bool = False
    timed_out: bool = False
    blocked_urls: list[str] = field(default_factory=list)
    skipped_urls: list[dict[str, str]] = field(default_factory=list)



@dataclass(slots=True)
class SearchHit:
    id: str
    canonical_url: str
    title_original: str
    domain: str
    category_hint: CategoryHint
    language: DocumentLanguage
    publication_date: Optional[str]
    excerpt: str
    content_depth: ContentDepth
    word_count: int
    score: float
