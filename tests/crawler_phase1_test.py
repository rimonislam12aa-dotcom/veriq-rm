from __future__ import annotations

import os
import socket
import sqlite3
import ssl
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

import crawler.security as crawler_security
from crawler.cli import run_offline_smoke_test
from crawler.dedup import (
    canonicalize_url,
    compute_simhash64,
    hamming_distance_64,
    normalize_domain_host,
    sha256_hex,
)
from crawler.engine import VeriqBasicCrawler
from crawler.extractor import extract_html_page
from crawler.models import MAX_PILOT_CONTENT_CHARS, CrawlDomain, CrawledDocument
from crawler.normalization import (
    detect_document_language,
    normalize_for_search,
    normalize_unicode_and_digits,
)
from crawler.robots import RobotsPolicy
from crawler.security import (
    USER_AGENT,
    HttpResponseData,
    classify_fetch_error,
    safe_http_fetch,
    validate_public_fetch_target,
    validate_public_http_url,
)
from crawler.storage.factory import create_storage_adapter
from crawler.storage.postgres_adapter import PostgresConfigurationError
from crawler.storage.sqlite_adapter import SqliteTemporaryStorageAdapter
from crawler.worker import load_seed_domains


def _fake_public_getaddrinfo(host, port, *args, **kwargs):
    if host in ('sreda.gov.bd', 'who.int', 'www.who.int', 'bn.wikipedia.org', 'example.org', 'unlisted-disallowed.test'):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', port or 443))]
    if host == 'evil-rebind.example':
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('10.0.0.12', port or 80))]
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', port or 80))]


class VeriqCrawlerPhase1Test(unittest.TestCase):
    def test_storage_factory_defaults_to_postgres_and_supports_pg_params(self) -> None:
        from crawler.config import CrawlerDatabaseIsolationError, resolve_postgres_dsn_from_env

        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(PostgresConfigurationError):
                create_storage_adapter()

        # Main app DATABASE_URL and ambient PG* vars must NEVER be used as crawler fallback
        with patch.dict(
            os.environ,
            {
                'DATABASE_URL': 'postgresql://veriq_crawler_rw:secret@ep-prod-main.us-east-2.aws.neon.tech:5432/neondb?sslmode=verify-full',
                'PGHOST': '2001:db8::2',
                'PGPORT': '6432',
                'PGDATABASE': 'veriq_hybrid',
                'PGUSER': 'veriq@role',
                'PGPASSWORD': 'p:w/s?e#t',
                'PGSSLMODE': 'verify-full',
            },
            clear=True,
        ):
            self.assertEqual(resolve_postgres_dsn_from_env(), '')
            with self.assertRaises(PostgresConfigurationError):
                create_storage_adapter()

        # Dedicated CRAWLER_DATABASE_URL is strictly required and isolation-checked
        with patch.dict(
            os.environ,
            {
                'CRAWLER_DATABASE_URL': 'postgresql://veriq_crawler_rw:secret@ep-test-branch.us-east-2.aws.neon.tech:5432/neondb?sslmode=verify-full',
            },
            clear=True,
        ):
            self.assertIn('ep-test-branch.us-east-2.aws.neon.tech', resolve_postgres_dsn_from_env())
            with self.assertRaises(CrawlerDatabaseIsolationError):
                create_storage_adapter()

        # Explicit SQLite opt-in still works for offline tests
        with patch.dict(os.environ, {'VERIQ_STORAGE_BACKEND': 'sqlite'}, clear=True):
            adapter = create_storage_adapter()
            self.assertIsInstance(adapter, SqliteTemporaryStorageAdapter)
            self.assertEqual(adapter.db_path, 'data/veriq_crawler_temp.sqlite3')

            mem_adapter = create_storage_adapter(backend='sqlite', sqlite_path=':memory:')
            self.assertIsInstance(mem_adapter, SqliteTemporaryStorageAdapter)
            mem_adapter.initialize()
            self.assertEqual(mem_adapter.get_stats()['documents'], 0)
            mem_adapter.close()

        with patch.dict(
            os.environ,
            {'VERIQ_STORAGE_BACKEND': 'sqlite', 'CRAWLER_DATA_DIR': '/tmp/veriq_canonical_dir'},
            clear=True,
        ):
            canonical_adapter = create_storage_adapter()
            self.assertIsInstance(canonical_adapter, SqliteTemporaryStorageAdapter)
            self.assertEqual(canonical_adapter.db_path, '/tmp/veriq_canonical_dir/veriq_crawler_temp.sqlite3')

    @patch('crawler.storage.postgres_adapter.ConnectionPool', create=True)
    @patch('crawler.storage.postgres_adapter.HAS_PSYCOPG', True)
    def test_postgres_backend_rejects_missing_or_placeholder_dsn_without_fake_fallback(self, mock_pool_cls: MagicMock) -> None:
        with self.assertRaises(PostgresConfigurationError):
            create_storage_adapter(backend='postgres', postgres_dsn='')
        with self.assertRaises(PostgresConfigurationError):
            create_storage_adapter(
                backend='postgres',
                postgres_dsn='postgresql://veriq_crawler_rw:CHANGE_ME@127.0.0.1:5432/veriq_hybrid',
            )
        with patch.dict(
            os.environ,
            {
                'VERIQ_STORAGE_BACKEND': 'postgres',
                'CRAWLER_DATABASE_URL': 'postgresql://veriq_crawler_rw:pass@ep-test-branch.us-east-2.aws.neon.tech:5432/neondb?sslmode=verify-full',
                'CRAWLER_EXPECTED_DB_HOST': 'ep-test-branch.us-east-2.aws.neon.tech',
                'CRAWLER_EXPECTED_NEON_PROJECT_ID': 'proj-test-123',
                'CRAWLER_EXPECTED_NEON_BRANCH_ID': 'br-test-456',
            },
            clear=True,
        ):
            pg_adapter = create_storage_adapter()
            self.assertEqual(pg_adapter.backend_name, 'postgres')

    def test_ssrf_blocks_private_loopback_metadata_dns_and_redirects(self) -> None:
        unsafe_urls = [
            'http://127.0.0.1/admin',
            'http://localhost:3000/api/health',
            'http://169.254.169.254/latest/meta-data/',
            'http://10.0.0.5/',
            'http://192.168.1.1/',
            'http://[::1]:8080/',
            'http://[::ffff:127.0.0.1]/',
            'https://user:pass@example.org/secret',
            'file:///etc/passwd',
            'javascript:alert(1)',
        ]
        for u in unsafe_urls:
            ok, _ = validate_public_http_url(u)
            self.assertFalse(ok, f'Expected unsafe URL blocked: {u}')

        with patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_fake_public_getaddrinfo):
            ok_dns_private, reason = validate_public_fetch_target('https://evil-rebind.example/page')
            self.assertFalse(ok_dns_private)
            self.assertEqual(reason, 'dns_resolved_private_ip')

            ok_dns_public, _ = validate_public_fetch_target('https://sreda.gov.bd/news')
            self.assertTrue(ok_dns_public)

        # Verify redirect SSRF protection blocks 302 -> 127.0.0.1 using IP-pinned connections
        class _RedirectResp:
            status = 302

            def getheaders(self):
                return [('Location', 'http://127.0.0.1:3000/internal')]

            def read(self, _n=-1):
                return b''

        class _FakePinnedConn:
            def __init__(self, *args, **kwargs):
                pass

            def request(self, *args, **kwargs):
                pass

            def getresponse(self):
                return _RedirectResp()

            def close(self):
                pass

        with (
            patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_fake_public_getaddrinfo),
            patch.object(crawler_security, '_PinnedHTTPSConnection', _FakePinnedConn),
        ):
            with self.assertRaises(ValueError) as ctx:
                safe_http_fetch('https://example.org/redir')
            self.assertIn('SSRF_BLOCKED', str(ctx.exception))

    def test_bangla_and_english_normalization_and_simhash(self) -> None:
        raw_bn = 'বাংলাদেশ\u200c সরকার ২০৩০ সালের সৌরবিদ্যুৎ লক্ষ্যমাত্রাগুলো'
        digits_norm = normalize_unicode_and_digits(raw_bn)
        self.assertIn('2030', digits_norm)
        self.assertNotIn('\u200c', digits_norm)

        fts_bn = normalize_for_search(raw_bn)
        self.assertIn('বাংলাদেশ', fts_bn)
        self.assertIn('2030', fts_bn)
        self.assertIn('লক্ষ্যমাত্রা', fts_bn)

        canon = canonicalize_url('https://www.Example.org/policy/?utm_source=x&id=5#sec')
        self.assertEqual(canon, 'https://www.example.org/policy?id=5')
        self.assertEqual(normalize_domain_host('www.Example.org'), 'example.org')

        s1 = compute_simhash64(normalize_for_search('Bangladesh solar energy target 2030 policy roadmap SREDA'))
        s2 = compute_simhash64(normalize_for_search('Bangladesh solar energy target 2030 policy roadmap SREDA report'))
        self.assertLessEqual(hamming_distance_64(s1, s2), 16)

    def test_sqlite_adapter_enforces_25k_limit_and_date_provenance(self) -> None:
        storage = SqliteTemporaryStorageAdapter(':memory:')
        storage.initialize()
        try:
            dom_id = storage.upsert_domain(
                CrawlDomain(
                    domain='example.org',
                    display_name='Example',
                    base_url='https://example.org',
                    category_hint='Policy & Think Tank',
                )
            )
            oversized = CrawledDocument(
                domain_id=dom_id,
                canonical_url='https://example.org/too-long',
                url_hash=sha256_hex('https://example.org/too-long'),
                title_original='Too Long',
                title_normalized='too long',
                domain='example.org',
                category_hint='Policy & Think Tank',
                language='en',
                extracted_text='a' * (MAX_PILOT_CONTENT_CHARS + 1),
                normalized_text='a',
                content_sha256=sha256_hex('a'),
            )
            with self.assertRaises(ValueError):
                storage.save_document(oversized)

            unverified_date_doc = CrawledDocument(
                domain_id=dom_id,
                canonical_url='https://example.org/bad-date',
                url_hash=sha256_hex('https://example.org/bad-date'),
                title_original='Bad Date',
                title_normalized='bad date',
                domain='example.org',
                category_hint='Policy & Think Tank',
                language='en',
                publication_date='2025-01-01',
                publication_date_source=None,
                extracted_text='Valid body text',
                normalized_text='valid body text',
                content_sha256=sha256_hex('valid body text'),
            )
            with self.assertRaises(ValueError):
                storage.save_document(unverified_date_doc)
        finally:
            storage.close()

    def test_crawler_respects_robots_noindex_dedup_and_search(self) -> None:
        pages = {
            'https://example.org/robots.txt': HttpResponseData(
                final_url='https://example.org/robots.txt',
                status=200,
                headers={'content-type': 'text/plain'},
                body=b'User-agent: *\nDisallow: /private/\n',
            ),
            'https://example.org/private/secret': HttpResponseData(
                final_url='https://example.org/private/secret',
                status=200,
                headers={'content-type': 'text/html'},
                body=b'<title>Secret</title><body>Should not be fetched</body>',
            ),
            'https://example.org/noindex-page': HttpResponseData(
                final_url='https://example.org/noindex-page',
                status=200,
                headers={'content-type': 'text/html', 'x-robots-tag': 'noindex'},
                body=b'<title>NoIndex</title><body>Do not store</body>',
            ),
            'https://example.org/article-1': HttpResponseData(
                final_url='https://example.org/article-1',
                status=200,
                headers={'content-type': 'text/html'},
                body=(
                    '<html><head><title>Solar Microgrid Expansion</title>'
                    '<meta name="pubdate" content="2025-01-15">'
                    '</head><body><p>Rural solar microgrids improve clean electricity reliability across coastal districts.</p></body></html>'
                ).encode('utf-8'),
            ),
            'https://example.org/article-1-dup': HttpResponseData(
                final_url='https://example.org/article-1-dup',
                status=200,
                headers={'content-type': 'text/html'},
                body=(
                    '<html><head><title>Solar Microgrid Expansion</title></head>'
                    '<body><p>Rural solar microgrids improve clean electricity reliability across coastal districts.</p></body></html>'
                ).encode('utf-8'),
            ),
        }

        def mock_fetch(url: str, _timeout: int) -> HttpResponseData:
            return pages[url]

        with (
            patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_fake_public_getaddrinfo),
            tempfile.TemporaryDirectory() as tmp_dir,
        ):
            db_file = str(Path(tmp_dir) / 'temp_crawler.sqlite3')
            storage = create_storage_adapter(backend='sqlite', sqlite_path=db_file)
            storage.initialize()
            try:
                crawler = VeriqBasicCrawler(storage=storage, fetcher=mock_fetch, enforce_rate_limit=False)
                crawler.register_domains([
                    CrawlDomain(
                        domain='example.org',
                        display_name='Example Policy',
                        base_url='https://example.org',
                        category_hint='Policy & Think Tank',
                    )
                ])
                stats = crawler.crawl_urls([
                    'https://example.org/private/secret',
                    'https://example.org/noindex-page',
                    'https://example.org/article-1?utm_source=test',
                    'https://example.org/article-1-dup',
                    'https://unlisted-disallowed.test/page',
                    'http://169.254.169.254/latest/meta-data/',
                ])
                self.assertEqual(stats.robots_skipped, 2)
                self.assertEqual(stats.disallowed_domains_skipped, 1)
                self.assertEqual(stats.ssrf_blocked, 1)
                self.assertEqual(stats.duplicates_skipped, 1)
                self.assertEqual(stats.documents_inserted, 1)
                self.assertEqual(stats.skipped_urls_count, 5)
                reasons = {item['reason'] for item in stats.skipped_urls}
                self.assertIn('disallowed_domain', reasons)
                self.assertIn('robots_disallow', reasons)
                self.assertIn('noindex_directive', reasons)

                hits = storage.search_documents('microgrid electricity')
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0].publication_date, '2025-01-15')
                self.assertEqual(hits[0].canonical_url, 'https://example.org/article-1')
            finally:
                storage.close()

    def test_html_extractor_removes_navigation_breadcrumbs_css_tokens_and_language_sidebars(self) -> None:
        html = (
            '<html lang="bn"><head>'
            '<title>সৌরশক্তি - উইকিপিডিয়া</title>'
            '<meta name="description" content="নবায়নযোগ্য সৌরবিদ্যুৎ ও ২০৩১ সালের কর্মপরিকল্পনা।">'
            '</head><body>'
            '<header class="mw-header"><a class="mw-jump-link" href="#content">বিষয়বস্তুতে চলুন</a>'
            '<form><input placeholder="অনুসন্ধান"><button>অনুসন্ধান</button></form></header>'
            '<nav class="vector-toc-landmark">সূচিপত্র</nav>'
            '<main id="content">'
            '<header class="mw-body-header">'
            '<div id="p-lang-btn">113টি ভাষা <ul><li class="interlanguage-link">Afrikaans Alemannisch Español Français Deutsch Italiano</li></ul></div>'
            '</header>'
            '<div class="breadcrumb"><p>Home</p><p><a href="https://www.worldbank.org/ext/en/home">https://www.worldbank.org/ext/en/home</a></p></div>'
            '<div class="lp-heading"><div>false</div><div>lp-heading-top-xxlarge</div><div>lp-heading-bottom-xlarge</div></div>'
            '<div id="mw-content-text"><p>সৌরশক্তি বলতে সূর্য থেকে প্রাপ্ত আলোক ও তাপ শক্তিকে বোঝায়। '
            'বাংলাদেশে প্রায় ২৫০ MW সক্ষমতার সৌরবিদ্যুৎ কেন্দ্র ও ছাদে সৌর প্যানেল স্থাপিত হয়েছে।</p></div>'
            '</main>'
            '<footer>Footer copyright notice</footer>'
            '</body></html>'
        ).encode('utf-8')

        extracted = extract_html_page(html, 'https://bn.wikipedia.org/wiki/Solar')
        self.assertIn('সৌরশক্তি বলতে সূর্য', extracted.extracted_text)
        self.assertNotIn('Afrikaans', extracted.extracted_text)
        self.assertNotIn('বিষয়বস্তুতে চলুন', extracted.extracted_text)
        self.assertNotIn('lp-heading-top-xxlarge', extracted.extracted_text)
        self.assertNotIn('https://www.worldbank.org', extracted.extracted_text)
        self.assertNotIn('Footer copyright', extracted.extracted_text)
        self.assertNotIn('false', extracted.extracted_text.lower().split())

    def test_language_classification_handles_bangla_with_technical_latin_and_true_bilingual(self) -> None:
        bn_with_tech = (
            'সৌরশক্তি হলো সূর্য থেকে প্রাপ্ত নবায়নযোগ্য শক্তি। '
            'বাংলাদেশে ৩০০ MW সৌরবিদ্যুৎ উৎপাদন হচ্ছে এবং DC থেকে AC রূপান্তর হয়। '
            'আরও তথ্য https://en.wikipedia.org/wiki/Solar_power পাতায় রয়েছে।'
        )
        self.assertEqual(detect_document_language(bn_with_tech), 'bn')

        en_article = 'World Health Organization guidelines address fine particulate matter air pollution across urban centers.'
        self.assertEqual(detect_document_language(en_article), 'en')

        bn_with_trailing_refs = (
            ('বাংলাদেশে সৌরশক্তি উৎপাদন ও নবায়নযোগ্য জ্বালানি সম্প্রসারণের গুরুত্ব ক্রমেই বাড়ছে। ' * 35)
            + ' References: Solar Energy Policy Assessment Journal Volume 12, International Renewable Energy Review 2024.' * 18
        )
        self.assertEqual(detect_document_language(bn_with_trailing_refs), 'bn')

        bilingual = (
            'বাংলাদেশ সরকার নবায়নযোগ্য জ্বালানি সম্প্রসারণ এবং জাতীয় গ্রিডে সৌরবিদ্যুৎ যুক্ত করার পরিকল্পনা করেছে। '
            'Bangladesh is expanding clean renewable solar power generation capacity across coastal and rural energy networks.'
        )
        self.assertEqual(detect_document_language(bilingual), 'mixed')

    def test_sqlite_fts5_indexes_excerpt_and_migrates_legacy_schema(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_file = str(Path(tmp_dir) / 'legacy.sqlite3')
            conn = sqlite3.connect(db_file)
            conn.executescript(
                """
                CREATE TABLE crawl_domains (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  domain TEXT NOT NULL UNIQUE,
                  display_name TEXT NOT NULL,
                  base_url TEXT NOT NULL,
                  category_hint TEXT NOT NULL,
                  primary_language TEXT NOT NULL DEFAULT 'en',
                  is_enabled INTEGER NOT NULL DEFAULT 1,
                  crawl_delay_ms INTEGER NOT NULL DEFAULT 2000,
                  max_pages_per_run INTEGER NOT NULL DEFAULT 100,
                  robots_checked_at TEXT,
                  robots_allowed INTEGER NOT NULL DEFAULT 1,
                  copyright_policy TEXT NOT NULL DEFAULT 'excerpt_and_index_only',
                  authority_score INTEGER NOT NULL DEFAULT 50,
                  notes TEXT,
                  created_at TEXT NOT NULL DEFAULT (datetime('now')),
                  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                );
                CREATE TABLE crawl_urls (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  domain_id INTEGER NOT NULL,
                  canonical_url TEXT NOT NULL UNIQUE,
                  url_hash TEXT NOT NULL UNIQUE,
                  discovered_from_url TEXT,
                  depth INTEGER NOT NULL DEFAULT 0,
                  status TEXT NOT NULL DEFAULT 'pending',
                  http_status INTEGER,
                  content_type TEXT,
                  etag TEXT,
                  last_modified_header TEXT,
                  retry_count INTEGER NOT NULL DEFAULT 0,
                  last_error_code TEXT,
                  last_crawled_at TEXT,
                  created_at TEXT NOT NULL DEFAULT (datetime('now')),
                  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                );
                CREATE TABLE documents (
                  id TEXT PRIMARY KEY,
                  domain_id INTEGER NOT NULL,
                  crawl_url_id INTEGER UNIQUE,
                  canonical_url TEXT NOT NULL UNIQUE,
                  url_hash TEXT NOT NULL UNIQUE,
                  doi TEXT,
                  title_original TEXT NOT NULL,
                  title_normalized TEXT NOT NULL,
                  publisher TEXT,
                  domain TEXT NOT NULL,
                  category_hint TEXT NOT NULL,
                  language TEXT NOT NULL,
                  publication_date TEXT,
                  publication_date_raw TEXT,
                  publication_date_source TEXT,
                  excerpt TEXT NOT NULL DEFAULT '',
                  extracted_text TEXT NOT NULL,
                  normalized_text TEXT NOT NULL,
                  content_depth TEXT NOT NULL DEFAULT 'full_text',
                  content_format TEXT NOT NULL DEFAULT 'html_article',
                  word_count INTEGER NOT NULL DEFAULT 0,
                  content_sha256 TEXT NOT NULL UNIQUE,
                  simhash64 INTEGER,
                  authority_tier INTEGER NOT NULL DEFAULT 50,
                  is_indexable INTEGER NOT NULL DEFAULT 1,
                  fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
                  created_at TEXT NOT NULL DEFAULT (datetime('now')),
                  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                );
                CREATE TABLE crawl_runs (
                  id TEXT PRIMARY KEY,
                  run_label TEXT NOT NULL DEFAULT 'pilot',
                  status TEXT NOT NULL DEFAULT 'running',
                  max_documents_limit INTEGER NOT NULL DEFAULT 1000,
                  pages_fetched INTEGER NOT NULL DEFAULT 0,
                  documents_inserted INTEGER NOT NULL DEFAULT 0,
                  documents_updated INTEGER NOT NULL DEFAULT 0,
                  duplicates_skipped INTEGER NOT NULL DEFAULT 0,
                  robots_skipped INTEGER NOT NULL DEFAULT 0,
                  ssrf_blocked INTEGER NOT NULL DEFAULT 0,
                  errors_count INTEGER NOT NULL DEFAULT 0,
                  notes TEXT,
                  started_at TEXT NOT NULL DEFAULT (datetime('now')),
                  finished_at TEXT
                );
                CREATE VIRTUAL TABLE documents_fts USING fts5(
                  doc_id UNINDEXED,
                  title_normalized,
                  normalized_text,
                  tokenize = 'unicode61'
                );
                """
            )
            conn.execute(
                "INSERT INTO crawl_domains (id, domain, display_name, base_url, category_hint) VALUES (1, 'worldbank.org', 'World Bank', 'https://www.worldbank.org', 'International Organization')"
            )
            conn.execute(
                """
                INSERT INTO documents (
                  id, domain_id, canonical_url, url_hash, title_original, title_normalized,
                  domain, category_hint, language, excerpt, extracted_text, normalized_text,
                  content_sha256
                ) VALUES (
                  'doc-legacy-1', 1, 'https://www.worldbank.org/en/country/bangladesh/overview', ?,
                  'Bangladesh Overview', 'bangladesh overview', 'worldbank.org',
                  'International Organization', 'en',
                  'Supports Bangladesh upper-middle income target by 2031.',
                  'Economic development update for South Asia.',
                  'economic development update for south asia', ?
                )
                """,
                (
                    sha256_hex('https://www.worldbank.org/en/country/bangladesh/overview'),
                    sha256_hex('economic development update for south asia'),
                ),
            )
            conn.commit()
            conn.close()

            adapter = SqliteTemporaryStorageAdapter(db_file)
            adapter.initialize()
            try:
                hits = adapter.search_documents('2031', limit=5)
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0].id, 'doc-legacy-1')

                # Bangla digit query '২০৩১' normalizes to '2031' and matches the indexed excerpt
                bn_digit_hits = adapter.search_documents('২০৩১', limit=5)
                self.assertEqual(len(bn_digit_hits), 1)
            finally:
                adapter.close()

    def test_robots_parser_supports_multiple_user_agents_blank_lines_and_wildcards(self) -> None:
        robots_txt = """
        User-agent: BadBot
        Disallow: /

        User-agent: *
        Allow: /

        # Blank line above must not break rules in this User-agent group
        Disallow: /apps/
        Disallow: /*/news/factsheet/201
        Allow: /apps/public/
        Crawl-delay: 2

        User-agent: Googlebot
        Disallow: /no-google/
        """
        policy = RobotsPolicy.parse(robots_txt)
        self.assertTrue(policy.can_fetch(USER_AGENT, 'https://www.worldbank.org/en/country/bangladesh'))
        self.assertFalse(policy.can_fetch(USER_AGENT, 'https://www.worldbank.org/apps/secret'))
        self.assertTrue(policy.can_fetch(USER_AGENT, 'https://www.worldbank.org/apps/public/open'))
        self.assertFalse(policy.can_fetch(USER_AGENT, 'https://www.worldbank.org/en/news/factsheet/2019/doc'))
        self.assertEqual(policy.crawl_delay(USER_AGENT), 2.0)

        specific_robots = """
        User-agent: VERIQ-Crawler
        Allow: /verified/
        Disallow: /private/

        User-agent: *
        Disallow: /
        """
        specific_policy = RobotsPolicy.parse(specific_robots)
        self.assertTrue(specific_policy.can_fetch(USER_AGENT, 'https://example.org/verified/report'))
        self.assertFalse(specific_policy.can_fetch(USER_AGENT, 'https://example.org/private/draft'))

    def test_www_redirect_dedup_and_ssl_error_classification_preserve_security(self) -> None:
        ssl_err = urllib.error.URLError(
            ssl.SSLCertVerificationError(
                1,
                '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate',
            )
        )
        self.assertEqual(classify_fetch_error(ssl_err), 'ssl_incomplete_cert_chain')

        pages = {
            'https://who.int/robots.txt': HttpResponseData(
                final_url='https://who.int/robots.txt',
                status=200,
                headers={'content-type': 'text/plain'},
                body=b'User-agent: *\nAllow: /\n',
            ),
            'https://www.who.int/robots.txt': HttpResponseData(
                final_url='https://www.who.int/robots.txt',
                status=200,
                headers={'content-type': 'text/plain'},
                body=b'User-agent: *\nAllow: /\n',
            ),
            'https://who.int/news/item': HttpResponseData(
                final_url='https://www.who.int/news/item',
                status=200,
                headers={'content-type': 'text/html'},
                body=b'<title>WHO News</title><body><main><p>Global urban air quality monitoring update for South Asian cities.</p></main></body>',
            ),
            'https://sreda.gov.bd/robots.txt': HttpResponseData(
                final_url='https://sreda.gov.bd/robots.txt',
                status=200,
                headers={'content-type': 'text/plain'},
                body=b'User-agent: *\nAllow: /\n',
            ),
        }

        def mock_fetch(url: str, _timeout: int) -> HttpResponseData:
            if url == 'https://sreda.gov.bd/':
                raise ssl_err
            return pages[url]

        with patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_fake_public_getaddrinfo):
            storage = SqliteTemporaryStorageAdapter(':memory:')
            storage.initialize()
            try:
                crawler = VeriqBasicCrawler(storage=storage, fetcher=mock_fetch, enforce_rate_limit=False)
                crawler.register_domains([
                    CrawlDomain(
                        domain='who.int',
                        display_name='WHO',
                        base_url='https://www.who.int',
                        category_hint='International Organization',
                    ),
                    CrawlDomain(
                        domain='sreda.gov.bd',
                        display_name='SREDA',
                        base_url='https://sreda.gov.bd',
                        category_hint='Government & Official',
                    ),
                ])
                stats = crawler.crawl_urls([
                    'https://who.int/news/item',
                    'https://www.who.int/news/item',
                    'https://sreda.gov.bd/',
                ])
                self.assertEqual(stats.documents_inserted, 1)
                self.assertEqual(stats.duplicates_skipped, 1)
                self.assertEqual(stats.errors_count, 1)

                hits = storage.search_documents('monitoring')
                self.assertEqual(hits[0].canonical_url, 'https://www.who.int/news/item')

                failed_row = storage._conn.execute(
                    "SELECT status, last_error_code FROM crawl_urls WHERE canonical_url = 'https://sreda.gov.bd/'"
                ).fetchone()
                self.assertIsNotNone(failed_row)
                self.assertEqual(failed_row['status'], 'failed')
                self.assertEqual(failed_row['last_error_code'], 'ssl_incomplete_cert_chain')
            finally:
                storage.close()

    def test_offline_cli_smoke_test_runs_cleanly(self) -> None:
        with patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_fake_public_getaddrinfo):
            summary = run_offline_smoke_test(sqlite_path=':memory:')
        self.assertEqual(summary['backend'], 'sqlite-temporary')
        self.assertEqual(summary['documents_inserted'], 2)
        self.assertEqual(summary['disallowed_domains_skipped'], 1)
        self.assertEqual(summary['ssrf_blocked'], 1)
        self.assertEqual(summary['bn_hits'], 1)
        self.assertEqual(summary['en_hits'], 1)

    def test_extractor_excludes_nested_boilerplate_links_and_preserves_article_links(self) -> None:
        html = (
            '<html><head><title>WHO Climate Update</title></head><body>'
            '<header><a class="skip-link" href="/skip">Skip</a>'
            '<nav><a href="/nav-top">Top Nav</a><div><a href="/nav-nested">Nested Nav</a></div></nav>'
            '</header>'
            '<div class="breadcrumb"><nav><ul><li><a href="/home">Home</a></li></ul></nav></div>'
            '<div role="navigation"><a href="/role-nav">Role Nav</a></div>'
            '<div aria-hidden="true"><a href="/hidden-link">Hidden</a></div>'
            '<main><article>'
            '<aside><div class="related"><a href="/aside-related">Aside Related</a></div></aside>'
            '<p>Read the <a href="/news/clean-air-report">Clean Air Report</a> and '
            '<a href="https://www.who.int/publications/guidance">Guidance</a>.</p>'
            '<p><a href="#section-2">Jump</a> <a href="javascript:void(0)">JS</a> '
            '<a href="mailto:press@who.int">Mail</a></p>'
            '<footer><a href="/article-footer">Article Footer</a></footer>'
            '</article></main>'
            '<footer><div><a href="/site-footer">Site Footer</a></div></footer>'
            '</body></html>'
        ).encode('utf-8')

        extracted = extract_html_page(html, 'https://www.who.int/news/item/overview')
        self.assertEqual(
            extracted.discovered_links,
            [
                'https://www.who.int/news/clean-air-report',
                'https://www.who.int/publications/guidance',
            ],
        )

    def test_extractor_publication_date_ignores_http_last_modified_and_prefers_trustworthy_metadata(self) -> None:
        cdn_headers = {
            'last-modified': 'Mon, 14 Dec 2026 08:00:00 GMT',
            'cf-cache-status': 'HIT',
        }

        # Case 1: Only HTTP Last-Modified present (no article publication metadata) -> publication_date must be None
        no_pubdate_html = (
            '<html><head><title>WHO Air Quality Topic</title></head>'
            '<body><main><p>Evergreen air pollution overview without article publish date.</p></main></body></html>'
        ).encode('utf-8')
        extracted_none = extract_html_page(no_pubdate_html, 'https://www.who.int/health-topics/air-pollution', cdn_headers)
        self.assertIsNone(extracted_none.publication_date)
        self.assertIsNone(extracted_none.publication_date_raw)
        self.assertIsNone(extracted_none.publication_date_source)
        self.assertEqual(extracted_none.resource_last_modified, 'Mon, 14 Dec 2026 08:00:00 GMT')

        # Verify SQLite storage persists publication_date as NULL rather than HTTP Last-Modified
        storage = SqliteTemporaryStorageAdapter(':memory:')
        storage.initialize()
        try:
            storage.upsert_domain(
                CrawlDomain(
                    domain='who.int',
                    display_name='WHO',
                    base_url='https://www.who.int',
                    category_hint='International Organization',
                )
            )
            with patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_fake_public_getaddrinfo):
                crawler = VeriqBasicCrawler(
                    storage=storage,
                    fetcher=lambda url, _t: HttpResponseData(
                        final_url=url,
                        status=200,
                        headers={'content-type': 'text/plain'} if url.endswith('/robots.txt') else {'content-type': 'text/html', **cdn_headers},
                        body=b'Allow: /\n' if url.endswith('/robots.txt') else no_pubdate_html,
                    ),
                    enforce_rate_limit=False,
                )
                stats = crawler.crawl_urls(['https://www.who.int/health-topics/air-pollution'])
                self.assertEqual(stats.documents_inserted, 1)
                row = storage._conn.execute(
                    'SELECT publication_date, publication_date_source FROM documents'
                ).fetchone()
                self.assertIsNone(row['publication_date'])
                self.assertIsNone(row['publication_date_source'])
                url_row = storage._conn.execute(
                    'SELECT last_modified_header FROM crawl_urls'
                ).fetchone()
                self.assertEqual(url_row['last_modified_header'], 'Mon, 14 Dec 2026 08:00:00 GMT')
        finally:
            storage.close()

        # Case 2: JSON-LD @graph datePublished beats CDN Last-Modified & ignores WebSite dateModified
        json_ld_html = (
            '<html><head><title>WHO Policy Release</title>'
            '<script type="application/ld+json">'
            '{"@context":"https://schema.org","@graph":['
            '{"@type":"WebSite","dateModified":"2026-12-14T08:00:00Z"},'
            '{"@type":"NewsArticle","datePublished":"2024-09-18T10:00:00Z","dateModified":"2026-12-14T08:00:00Z"}'
            ']}</script></head>'
            '<body><main><p>Published policy brief content.</p></main></body></html>'
        ).encode('utf-8')
        extracted_jsonld = extract_html_page(json_ld_html, 'https://www.who.int/news/brief', cdn_headers)
        self.assertEqual(extracted_jsonld.publication_date, '2024-09-18')
        self.assertEqual(extracted_jsonld.publication_date_source, 'json_ld')
        self.assertEqual(extracted_jsonld.resource_last_modified, 'Mon, 14 Dec 2026 08:00:00 GMT')

        # Case 3: JSON-LD with ONLY dateModified + Last-Modified must not fabricate publication_date
        modified_only_html = (
            '<html><head><title>Modified Only</title>'
            '<script type="application/ld+json">{"@type":"WebPage","dateModified":"2026-12-14T08:00:00Z"}</script>'
            '</head><body><main><p>No publication date exists here.</p></main></body></html>'
        ).encode('utf-8')
        extracted_mod = extract_html_page(modified_only_html, 'https://www.who.int/modified-only', cdn_headers)
        self.assertIsNone(extracted_mod.publication_date)
        self.assertIsNone(extracted_mod.publication_date_source)

        # Case 4: Semantic <time> inside <main> preferred over chrome <aside>/<footer> <time> and Last-Modified
        time_html = (
            '<html><head><title>Time Tag Article</title></head><body>'
            '<aside><time datetime="2026-12-14">Dec 14, 2026</time></aside>'
            '<main><article><time datetime="2023-11-05" pubdate>Nov 5, 2023</time>'
            '<p>Verified article body.</p></article></main>'
            '<footer><time datetime="2026-01-01">2026</time></footer>'
            '</body></html>'
        ).encode('utf-8')
        extracted_time = extract_html_page(time_html, 'https://www.who.int/time-article', cdn_headers)
        self.assertEqual(extracted_time.publication_date, '2023-11-05')
        self.assertEqual(extracted_time.publication_date_source, 'html_time')

    def test_sreda_seed_domain_disabled_by_default_and_strict_tls_preserved(self) -> None:
        domains = {d.domain: d for d in load_seed_domains()}
        self.assertIn('sreda.gov.bd', domains)
        self.assertFalse(domains['sreda.gov.bd'].is_enabled)
        self.assertIsNotNone(domains['sreda.gov.bd'].notes)
        self.assertIn('intermediate CA', domains['sreda.gov.bd'].notes or '')
        self.assertTrue(domains['who.int'].is_enabled)
        self.assertTrue(domains['worldbank.org'].is_enabled)
        self.assertTrue(domains['bn.wikipedia.org'].is_enabled)

        # Strict TLS verification must remain enabled in crawler.security (never unverified context)
        sec_source = Path(crawler_security.__file__).read_text(encoding='utf-8')
        self.assertNotIn('_create_unverified_context', sec_source)
        self.assertNotIn('CERT_NONE', sec_source)

        # Default crawler run skips sreda.gov.bd cleanly as disallowed_domain without attempting TLS fetch
        fetched_urls: list[str] = []

        def tracked_fetcher(url: str, _t: int) -> HttpResponseData:
            fetched_urls.append(url)
            return HttpResponseData(final_url=url, status=200, headers={}, body=b'')

        with patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_fake_public_getaddrinfo):
            storage = SqliteTemporaryStorageAdapter(':memory:')
            storage.initialize()
            try:
                crawler = VeriqBasicCrawler(storage=storage, fetcher=tracked_fetcher, enforce_rate_limit=False)
                crawler.register_domains(domains.values())
                stats = crawler.crawl_urls(['https://sreda.gov.bd/'])
                self.assertEqual(stats.disallowed_domains_skipped, 1)
                self.assertEqual(stats.pages_fetched, 0)
                self.assertEqual(fetched_urls, [])
            finally:
                storage.close()

    def test_phase2_worker_executes_job_prevents_concurrent_and_cancels(self) -> None:
        import json
        import tempfile
        import uuid
        from crawler.worker import run_crawl_job, verify_worker_hmac

        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = os.path.join(tmpdir, 'phase2_worker.sqlite3')
            adapter = SqliteTemporaryStorageAdapter(db_file)
            adapter.initialize()
            job_id = str(uuid.uuid4())
            adapter._conn.execute(
                """
                INSERT INTO crawl_jobs (
                  id, run_label, status, seed_urls_json, urls_hash,
                  max_documents, max_depth, follow_links, timeout_sec, requested_by
                ) VALUES (?, 'worker-test', 'queued', ?, ?, 5, 0, 0, 60, 'admin_sec');
                """,
                (
                    job_id,
                    json.dumps(['https://who.int/news/air-quality-2025']),
                    sha256_hex('who-job'),
                ),
            )
            adapter._conn.commit()
            adapter.close()

            pages = {
                'https://who.int/robots.txt': HttpResponseData(
                    final_url='https://who.int/robots.txt',
                    status=200,
                    headers={'content-type': 'text/plain'},
                    body=b'User-agent: *\nAllow: /\n',
                ),
                'https://who.int/news/air-quality-2025': HttpResponseData(
                    final_url='https://who.int/news/air-quality-2025',
                    status=200,
                    headers={'content-type': 'text/html'},
                    body=b'<title>WHO Urban Air</title><body><main><p>Particulate pollution monitoring update.</p></main></body>',
                ),
            }

            with patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_fake_public_getaddrinfo):
                res = run_crawl_job(
                    job_id,
                    storage_backend='sqlite',
                    sqlite_path=db_file,
                    fetcher=lambda url, _t: pages[url],
                    enforce_rate_limit=False,
                )

            self.assertTrue(res['ok'])
            self.assertEqual(res['status'], 'completed')
            self.assertEqual(res['stats']['documents_inserted'], 1)

            check_adapter = SqliteTemporaryStorageAdapter(db_file)
            check_adapter.initialize()
            try:
                row = check_adapter._conn.execute(
                    'SELECT status, crawl_run_id, worker_pid FROM crawl_jobs WHERE id = ?',
                    (job_id,),
                ).fetchone()
                self.assertEqual(row['status'], 'completed')
                self.assertIsNotNone(row['crawl_run_id'])
                self.assertIsNotNone(row['worker_pid'])

                job2 = str(uuid.uuid4())
                job_blocker = str(uuid.uuid4())
                check_adapter._conn.execute(
                    """
                    INSERT INTO crawl_jobs (id, run_label, status, seed_urls_json, urls_hash, requested_by)
                    VALUES (?, 'active-blocker', 'running', '["https://who.int/"]', ?, 'admin_sec')
                    """,
                    (job_blocker, sha256_hex('blocker')),
                )
                check_adapter._conn.execute(
                    """
                    INSERT INTO crawl_jobs (id, run_label, status, seed_urls_json, urls_hash, requested_by)
                    VALUES (?, 'queued-second', 'queued', '["https://who.int/news/air-quality-2025"]', ?, 'admin_sec')
                    """,
                    (job2, sha256_hex('job2')),
                )
                check_adapter._conn.commit()
            finally:
                check_adapter.close()

            conflict = run_crawl_job(job2, storage_backend='sqlite', sqlite_path=db_file, enforce_rate_limit=False)
            self.assertFalse(conflict['ok'])
            self.assertEqual(conflict['error_code'], 'CONCURRENT_JOB_ACTIVE')

            import hmac as _hmac
            import hashlib as _hashlib
            import time as _time

            secret = 'x' * 40
            ts = str(int(_time.time()))
            body = json.dumps({'jobId': job_id}).encode('utf-8')
            sig = _hmac.new(secret.encode('utf-8'), f'{ts}.'.encode('utf-8') + body, _hashlib.sha256).hexdigest()
            self.assertTrue(verify_worker_hmac(secret, ts, body, sig))
            self.assertFalse(verify_worker_hmac(secret, ts, b'{"jobId":"tampered"}', sig))
            self.assertFalse(verify_worker_hmac(secret, str(int(_time.time()) - 600), body, sig))

    def test_phase2_worker_handles_cancel_requested_and_timeout(self) -> None:
        import json
        import tempfile
        import time as _time
        import uuid
        from crawler.worker import run_crawl_job

        with tempfile.TemporaryDirectory() as tmpdir:
            db_file = os.path.join(tmpdir, 'phase2_cancel_timeout.sqlite3')
            adapter = SqliteTemporaryStorageAdapter(db_file)
            adapter.initialize()
            cancel_id = str(uuid.uuid4())
            timeout_id = str(uuid.uuid4())
            adapter._conn.execute(
                """
                INSERT INTO crawl_jobs (id, run_label, status, seed_urls_json, urls_hash, timeout_sec, requested_by)
                VALUES (?, 'cancel-test', 'queued', '["https://who.int/a", "https://who.int/b"]', ?, 60, 'admin_sec')
                """,
                (cancel_id, sha256_hex('cancel')),
            )
            adapter._conn.execute(
                """
                INSERT INTO crawl_jobs (id, run_label, status, seed_urls_json, urls_hash, timeout_sec, requested_by)
                VALUES (?, 'timeout-test', 'queued', '["https://who.int/a", "https://who.int/b"]', ?, 10, 'admin_sec')
                """,
                (timeout_id, sha256_hex('timeout')),
            )
            adapter._conn.commit()

            def cancelling_fetcher(url: str, _t: int) -> HttpResponseData:
                if url.endswith('/robots.txt'):
                    return HttpResponseData(final_url=url, status=200, headers={'content-type': 'text/plain'}, body=b'Allow: /\n')
                adapter._conn.execute(
                    "UPDATE crawl_jobs SET status = 'cancel_requested' WHERE id = ?",
                    (cancel_id,),
                )
                adapter._conn.commit()
                return HttpResponseData(
                    final_url=url,
                    status=200,
                    headers={'content-type': 'text/html'},
                    body=b'<title>WHO Page</title><body><main><p>Valid public health content paragraph.</p></main></body>',
                )

            with patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_fake_public_getaddrinfo):
                cancel_res = run_crawl_job(
                    cancel_id,
                    storage_backend='sqlite',
                    sqlite_path=db_file,
                    fetcher=cancelling_fetcher,
                    enforce_rate_limit=False,
                )
            self.assertEqual(cancel_res['status'], 'cancelled')
            self.assertEqual(cancel_res['error_code'], 'CANCELLED_BY_REQUEST')

            def slow_fetcher(url: str, _t: int) -> HttpResponseData:
                if url.endswith('/robots.txt'):
                    return HttpResponseData(final_url=url, status=200, headers={'content-type': 'text/plain'}, body=b'Allow: /\n')
                _time.sleep(0.05)
                return HttpResponseData(
                    final_url=url,
                    status=200,
                    headers={'content-type': 'text/html'},
                    body=b'<title>WHO Slow Page</title><body><main><p>Valid public health content paragraph.</p></main></body>',
                )

            with patch.object(crawler_security.socket, 'getaddrinfo', side_effect=_fake_public_getaddrinfo):
                timeout_res = run_crawl_job(
                    timeout_id,
                    storage_backend='sqlite',
                    sqlite_path=db_file,
                    fetcher=slow_fetcher,
                    enforce_rate_limit=False,
                    max_runtime_override=0,
                )
            adapter.close()
            self.assertEqual(timeout_res['status'], 'failed')
            self.assertEqual(timeout_res['error_code'], 'JOB_TIMEOUT')


if __name__ == '__main__':
    unittest.main()
