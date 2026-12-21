from __future__ import annotations

import json
import os
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from crawler.dedup import sha256_hex
from crawler.models import CrawlDomain, CrawledDocument, CrawlUrl
from crawler.storage.postgres_adapter import PostgresStorageAdapter

try:
    import psycopg
    from psycopg.rows import dict_row
    HAS_PSYCOPG = True
except ImportError:
    psycopg = None  # type: ignore
    dict_row = None  # type: ignore
    HAS_PSYCOPG = False


LIVE_ENABLED = os.environ.get('VERIQ_PG16_LIVE_TESTS', '').strip() == '1'
CRAWLER_DSN = os.environ.get('VERIQ_PG16_CRAWLER_DSN', '').strip()
RO_DSN = os.environ.get('VERIQ_PG16_RO_DSN', '').strip()
ADMIN_DSN = os.environ.get('VERIQ_PG16_ADMIN_DSN', '').strip()
CLEANUP_DSN = os.environ.get('VERIQ_PG16_CLEANUP_DSN', '').strip()


def _assert_loopback_dsn(dsn: str, label: str) -> None:
    parsed = urlparse(dsn)
    if parsed.scheme not in ('postgresql', 'postgres'):
        raise ValueError(f'{label} must use postgresql:// or postgres:// scheme')
    host = (parsed.hostname or '').strip().lower()
    if host not in ('127.0.0.1', 'localhost', '::1'):
        raise ValueError(
            f'ABORT: Refusing live integration test against non-loopback {label} host {host!r}'
        )


@unittest.skipUnless(
    LIVE_ENABLED,
    'Live PostgreSQL 16 integration tests require VERIQ_PG16_LIVE_TESTS=1 (invoked by scripts/verify-pg16.sh).',
)
class TestPostgresLiveIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not HAS_PSYCOPG:
            raise RuntimeError('psycopg and psycopg_pool must be installed for live PG16 tests.')
        if not CRAWLER_DSN or not RO_DSN:
            raise RuntimeError(
                'VERIQ_PG16_CRAWLER_DSN and VERIQ_PG16_RO_DSN must be set when VERIQ_PG16_LIVE_TESTS=1.'
            )
        _assert_loopback_dsn(CRAWLER_DSN, 'VERIQ_PG16_CRAWLER_DSN')
        _assert_loopback_dsn(RO_DSN, 'VERIQ_PG16_RO_DSN')
        if ADMIN_DSN:
            _assert_loopback_dsn(ADMIN_DSN, 'VERIQ_PG16_ADMIN_DSN')
        if CLEANUP_DSN:
            _assert_loopback_dsn(CLEANUP_DSN, 'VERIQ_PG16_CLEANUP_DSN')

        cls.test_ns = f'pylive-{uuid.uuid4().hex[:10]}'
        cls.domain_host = f'{cls.test_ns}.example.org'

    @classmethod
    def tearDownClass(cls) -> None:
        if not CLEANUP_DSN:
            return
        try:
            with psycopg.connect(CLEANUP_DSN, autocommit=True) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        'DELETE FROM public.documents WHERE domain = %s;',
                        (cls.domain_host,),
                    )
                    cur.execute(
                        """
                        DELETE FROM public.crawl_urls
                        WHERE domain_id IN (SELECT id FROM public.crawl_domains WHERE domain = %s);
                        """,
                        (cls.domain_host,),
                    )
                    cur.execute(
                        'DELETE FROM public.crawl_domains WHERE domain = %s;',
                        (cls.domain_host,),
                    )
                    cur.execute(
                        'DELETE FROM public.crawler_workers WHERE worker_id LIKE %s;',
                        (f'{cls.test_ns}%',),
                    )
        except Exception:
            # Disposable CI databases are also dropped by verify-pg16.sh trap
            pass

    def _make_adapter(self, min_size: int = 1, max_size: int = 4) -> PostgresStorageAdapter:
        adapter = PostgresStorageAdapter(CRAWLER_DSN, min_size=min_size, max_size=max_size)
        adapter.initialize()
        return adapter

    def _ensure_domain(self, adapter: PostgresStorageAdapter) -> int:
        return adapter.upsert_domain(
            CrawlDomain(
                domain=self.domain_host,
                display_name='VERIQ Live Test Portal',
                base_url=f'https://{self.domain_host}',
                category_hint='Academic & Scientific',
                primary_language='bilingual',
                crawl_delay_ms=500,
                authority_score=88,
            )
        )

    def test_01_save_document_uuid_retrieval_metadata_and_dedup(self) -> None:
        adapter = self._make_adapter(min_size=1, max_size=3)
        try:
            dom_id = self._ensure_domain(adapter)
            fetched = adapter.get_domain_by_host(self.domain_host)
            self.assertIsNotNone(fetched)
            assert fetched is not None
            self.assertEqual(fetched.id, dom_id)

            url1 = f'https://{self.domain_host}/studies/salinity-2025'
            content1 = 'Coastal salinity intrusion monitoring and safe drinking water engineering in Khulna.'
            doc1 = CrawledDocument(
                domain_id=dom_id,
                canonical_url=url1,
                url_hash=sha256_hex(url1),
                fetched_url=f'{url1}?print=1',
                doi='10.2471/veriq.2025.001',
                title_original='Coastal Salinity Drinking Water Study 2025',
                title_normalized='coastal salinity drinking water study 2025',
                publisher='VERIQ Research Lab',
                authors=['Dr. Nafisa Chowdhury', 'Prof. Tareq Hasan'],
                metadata_provenance={
                    'canonical_url_status': 'accepted',
                    'canonical_url_source': 'link_canonical',
                    'author_source': 'citation_meta',
                    'doi_source': 'citation_meta',
                },
                domain=self.domain_host,
                category_hint='Academic & Scientific',
                language='en',
                publication_date='2025-04-12',
                publication_date_source='meta_tag',
                excerpt='Empirical assessment of Khulna coastal salinity drinking water.',
                extracted_text=content1,
                normalized_text=content1.lower(),
                content_sha256=sha256_hex(content1),
                word_count=11,
                authority_tier=90,
            )

            doc_id, inserted = adapter.save_document(doc1)
            self.assertTrue(inserted)
            parsed_uuid = uuid.UUID(doc_id)
            self.assertEqual(parsed_uuid.version, 4)
            self.assertTrue(adapter.has_content_hash(doc1.content_sha256))

            # Direct psycopg retrieval verifies Phase 2.3B enrichment columns in PG16
            with psycopg.connect(CRAWLER_DSN, row_factory=dict_row) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT id::text, canonical_url, fetched_url, doi, authors_json, metadata_json,
                               publication_date::text AS pub_date, publication_date_source
                        FROM public.documents
                        WHERE id = %s::uuid;
                        """,
                        (doc_id,),
                    )
                    row = cur.fetchone()
                    self.assertIsNotNone(row)
                    assert row is not None
                    self.assertEqual(row['canonical_url'], url1)
                    self.assertEqual(row['fetched_url'], f'{url1}?print=1')
                    self.assertEqual(row['doi'], '10.2471/veriq.2025.001')
                    self.assertEqual(row['authors_json'], ['Dr. Nafisa Chowdhury', 'Prof. Tareq Hasan'])
                    self.assertEqual(row['metadata_json']['doi_source'], 'citation_meta')
                    self.assertEqual(row['pub_date'], '2025-04-12')
                    self.assertEqual(row['publication_date_source'], 'meta_tag')

            # Re-saving same canonical_url updates in place without duplicate insert
            doc1.excerpt = 'Updated empirical assessment of coastal salinity drinking water.'
            doc_id_upd, inserted_upd = adapter.save_document(doc1)
            self.assertFalse(inserted_upd)
            self.assertEqual(doc_id_upd, doc_id)

            # Different canonical_url with identical content_sha256 deduplicates cleanly
            dup_url = f'https://{self.domain_host}/studies/salinity-2025-mirror'
            dup_doc = CrawledDocument(
                domain_id=dom_id,
                canonical_url=dup_url,
                url_hash=sha256_hex(dup_url),
                title_original='Mirror Salinity Study',
                title_normalized='mirror salinity study',
                domain=self.domain_host,
                category_hint='Academic & Scientific',
                language='en',
                extracted_text=content1,
                normalized_text=content1.lower(),
                content_sha256=doc1.content_sha256,
                word_count=11,
            )
            dup_id, dup_inserted = adapter.save_document(dup_doc)
            self.assertFalse(dup_inserted)
            self.assertEqual(dup_id, doc_id)
        finally:
            adapter.close()

    def test_02_bilingual_fts_mixed_queries_and_parameterization(self) -> None:
        adapter = self._make_adapter()
        try:
            dom_id = self._ensure_domain(adapter)

            # English doc
            en_url = f'https://{self.domain_host}/fts/en-grid'
            en_text = 'Photovoltaic grid battery storage policies improve regional power reliability.'
            adapter.save_document(
                CrawledDocument(
                    domain_id=dom_id,
                    canonical_url=en_url,
                    url_hash=sha256_hex(en_url),
                    title_original='Grid Battery Storage Reliability 2025',
                    title_normalized='grid battery storage reliability 2025',
                    domain=self.domain_host,
                    category_hint='Academic & Scientific',
                    language='en',
                    excerpt='Executive summary on photovoltaic grid battery reliability.',
                    extracted_text=en_text,
                    normalized_text=en_text.lower(),
                    content_sha256=sha256_hex(f'{self.test_ns}:{en_text}'),
                    word_count=9,
                    authority_tier=85,
                )
            )

            # Bangla doc (normalized digits + stemmed tokens in normalized_text/title_normalized)
            bn_url = f'https://{self.domain_host}/fts/bn-solar'
            bn_body = 'বাংলাদেশে নবায়নযোগ্য সৌরবিদ্যুৎ গ্রিড সম্প্রসারণ ও ২০৩০ লক্ষ্যমাত্রা বিশ্লেষণ।'
            adapter.save_document(
                CrawledDocument(
                    domain_id=dom_id,
                    canonical_url=bn_url,
                    url_hash=sha256_hex(bn_url),
                    title_original='বাংলাদেশ সৌরবিদ্যুৎ নীতিমালা ২০৩০',
                    title_normalized='বাংলাদেশ সৌরবিদ্যুৎ নীতিমালা 2030',
                    domain=self.domain_host,
                    category_hint='Academic & Scientific',
                    language='bn',
                    excerpt='বাংলাদেশ ছাদে সৌরবিদ্যুৎ ও নবায়নযোগ্য জ্বালানি সারসংক্ষেপ।',
                    extracted_text=bn_body,
                    normalized_text='বাংলাদেশ নবায়নযোগ্য সৌরবিদ্যুৎ গ্রিড সম্প্রসারণ 2030 লক্ষ্যমাত্রা বিশ্লেষণ',
                    content_sha256=sha256_hex(f'{self.test_ns}:{bn_body}'),
                    word_count=9,
                    authority_tier=86,
                )
            )

            # Mixed-language doc
            mx_url = f'https://{self.domain_host}/fts/mixed-climate'
            mx_body = 'বাংলাদেশ coastal climate adaptation resilience financing framework 2030.'
            adapter.save_document(
                CrawledDocument(
                    domain_id=dom_id,
                    canonical_url=mx_url,
                    url_hash=sha256_hex(mx_url),
                    title_original='বাংলাদেশ Climate Adaptation Resilience 2030',
                    title_normalized='বাংলাদেশ climate adaptation resilience 2030',
                    domain=self.domain_host,
                    category_hint='Academic & Scientific',
                    language='mixed',
                    excerpt='Bilingual climate adaptation review for Bangladesh.',
                    extracted_text=mx_body,
                    normalized_text='বাংলাদেশ coastal climate adaptation resilience financing framework 2030',
                    content_sha256=sha256_hex(f'{self.test_ns}:{mx_body}'),
                    word_count=8,
                    authority_tier=92,
                )
            )

            # Unindexable doc must never appear in search_documents
            hidden_url = f'https://{self.domain_host}/fts/hidden-draft'
            hidden_body = 'Photovoltaic grid battery storage confidential draft.'
            adapter.save_document(
                CrawledDocument(
                    domain_id=dom_id,
                    canonical_url=hidden_url,
                    url_hash=sha256_hex(hidden_url),
                    title_original='Hidden Grid Battery Draft',
                    title_normalized='hidden grid battery draft',
                    domain=self.domain_host,
                    category_hint='Academic & Scientific',
                    language='en',
                    extracted_text=hidden_body,
                    normalized_text=hidden_body.lower(),
                    content_sha256=sha256_hex(f'{self.test_ns}:{hidden_body}'),
                    is_indexable=False,
                    word_count=6,
                )
            )

            en_hits = adapter.search_documents('photovoltaic battery reliability', limit=10, language='en')
            en_urls = [h.canonical_url for h in en_hits]
            self.assertIn(en_url, en_urls)
            self.assertNotIn(hidden_url, en_urls)

            bn_hits = adapter.search_documents('বাংলাদেশের\u200c সৌরবিদ্যুৎ ২০৩০', limit=10, language='bn')
            self.assertTrue(any(h.canonical_url == bn_url for h in bn_hits))

            mx_hits = adapter.search_documents('বাংলাদেশের climate adaptation ২০৩০', limit=10, language='mixed')
            self.assertTrue(any(h.canonical_url == mx_url for h in mx_hits))

            # SQL injection payload stays strictly parameterized and cannot drop/modify documents
            inj_hits = adapter.search_documents("battery'; DROP TABLE public.documents; --", limit=5)
            self.assertIsInstance(inj_hits, list)
            with psycopg.connect(CRAWLER_DSN) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        'SELECT COUNT(*) FROM public.documents WHERE domain = %s;',
                        (self.domain_host,),
                    )
                    cnt = cur.fetchone()
                    self.assertIsNotNone(cnt)
                    assert cnt is not None
                    self.assertGreaterEqual(int(cnt[0]), 4)
        finally:
            adapter.close()

    def test_03_readonly_role_transaction_rollback_and_pool_behavior(self) -> None:
        # 1. Read-only role enforcement via live psycopg connection
        with psycopg.connect(RO_DSN, row_factory=dict_row) as ro_conn:
            with ro_conn.cursor() as cur:
                cur.execute('SELECT current_user AS u, count(*)::int AS cnt FROM public.documents;')
                row = cur.fetchone()
                self.assertIsNotNone(row)
                assert row is not None
                self.assertEqual(row['u'], 'veriq_api_ro')
                self.assertGreaterEqual(row['cnt'], 1)

            with self.assertRaises(psycopg.errors.Error):
                with ro_conn.cursor() as cur:
                    cur.execute("DELETE FROM public.documents WHERE domain = %s;", (self.domain_host,))
            ro_conn.rollback()

            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                with ro_conn.cursor() as cur:
                    cur.execute('SELECT count(*) FROM public.crawl_urls;')
            ro_conn.rollback()

            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                with ro_conn.cursor() as cur:
                    cur.execute('SELECT count(*) FROM public.audit_logs;')
            ro_conn.rollback()

        # 2. Transaction rollback verification
        rollback_domain = f'rollback-{self.test_ns}.example.org'
        with psycopg.connect(CRAWLER_DSN, autocommit=False) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.crawl_domains (domain, display_name, base_url, category_hint)
                    VALUES (%s, 'Rollback Test', %s, 'Other Web Source');
                    """,
                    (rollback_domain, f'https://{rollback_domain}'),
                )
            conn.rollback()

        with psycopg.connect(CRAWLER_DSN) as verify_conn:
            with verify_conn.cursor() as cur:
                cur.execute(
                    'SELECT count(*) FROM public.crawl_domains WHERE domain = %s;',
                    (rollback_domain,),
                )
                cnt_row = cur.fetchone()
                self.assertEqual(cnt_row[0], 0)  # type: ignore[index]

        # 3. Connection pool reuse & concurrent pooled queries
        adapter = self._make_adapter(min_size=2, max_size=4)
        try:
            pool = adapter._get_pool()

            def run_pooled_query(idx: int) -> int:
                with pool.connection() as pconn:
                    with pconn.cursor() as pcur:
                        pcur.execute('SELECT %s::int AS val;', (idx,))
                        r = pcur.fetchone()
                        assert r is not None
                        return int(r['val'])

            with ThreadPoolExecutor(max_workers=6) as executor:
                results = list(executor.map(run_pooled_query, range(12)))
            self.assertEqual(results, list(range(12)))
        finally:
            adapter.close()

    def test_04_persistent_frontier_retry_leases_fencing_and_skip_locked_concurrency(self) -> None:
        adapter = self._make_adapter(min_size=2, max_size=4)
        try:
            dom_id = self._ensure_domain(adapter)

            # A. Frontier enqueue + duplicate URL protection + completed preservation
            u_prio = f'https://{self.domain_host}/frontier/prio'
            u_retry = f'https://{self.domain_host}/frontier/retry'
            u_lease = f'https://{self.domain_host}/frontier/lease'
            items = [
                CrawlUrl(
                    domain_id=dom_id,
                    canonical_url=u_prio,
                    url_hash=sha256_hex(u_prio),
                    priority=10,
                ),
                CrawlUrl(
                    domain_id=dom_id,
                    canonical_url=u_retry,
                    url_hash=sha256_hex(u_retry),
                    priority=20,
                ),
                CrawlUrl(
                    domain_id=dom_id,
                    canonical_url=u_lease,
                    url_hash=sha256_hex(u_lease),
                    priority=30,
                ),
                # Duplicate in same batch
                CrawlUrl(
                    domain_id=dom_id,
                    canonical_url=u_prio,
                    url_hash=sha256_hex(u_prio),
                    priority=10,
                ),
            ]
            enq = adapter.enqueue_frontier_urls(items)
            self.assertEqual(enq['inserted'], 3)
            self.assertEqual(enq['already_existing'], 1)

            # Claim priority item and complete it
            w1 = f'{self.test_ns}-w1'
            w2 = f'{self.test_ns}-w2'
            claimed_1 = adapter.claim_frontier_batch(w1, limit=1, lease_sec=60.0)
            self.assertEqual(len(claimed_1), 1)
            self.assertEqual(claimed_1[0].canonical_url, u_prio)
            self.assertEqual(claimed_1[0].attempt_count, 1)
            assert claimed_1[0].id is not None
            self.assertTrue(adapter.complete_frontier_url(claimed_1[0].id, w1, final_status='fetched', http_status=200))

            # Re-enqueue completed URL -> already_completed == 1
            re_enq = adapter.enqueue_frontier_urls([
                CrawlUrl(domain_id=dom_id, canonical_url=u_prio, url_hash=sha256_hex(u_prio))
            ])
            self.assertEqual(re_enq['inserted'], 0)
            self.assertEqual(re_enq['already_completed'], 1)

            # B. Retry scheduling + max_attempts enforcement
            t0 = '2026-12-16T10:00:00Z'
            t1 = '2026-12-16T10:00:05Z'
            t2 = '2026-12-16T10:00:20Z'
            t3 = '2026-12-16T10:00:40Z'

            claimed_retry = adapter.claim_frontier_batch(w1, limit=1, lease_sec=60.0, now_iso=t0)
            self.assertEqual(len(claimed_retry), 1)
            self.assertEqual(claimed_retry[0].canonical_url, u_retry)
            retry_id = claimed_retry[0].id
            assert retry_id is not None

            # Fail attempt 1 -> retry_scheduled at t2
            ok_r1, st_r1 = adapter.fail_frontier_url(
                retry_id,
                w1,
                retryable=True,
                max_attempts=2,
                error_code='http_503',
                error_category='transient_http',
                next_retry_at=t2,
                http_status=503,
                now_iso=t0,
            )
            self.assertTrue(ok_r1)
            self.assertEqual(st_r1, 'retry_scheduled')

            # Claiming u_lease now leaves queue empty at t1 (u_retry is deferred until t2)
            claimed_lease = adapter.claim_frontier_batch(w1, limit=1, lease_sec=10.0, now_iso=t1)
            self.assertEqual(len(claimed_lease), 1)
            self.assertEqual(claimed_lease[0].canonical_url, u_lease)
            lease_id = claimed_lease[0].id
            assert lease_id is not None

            # Before t2, u_retry is NOT claimed
            self.assertEqual(adapter.claim_frontier_batch(w1, limit=1, lease_sec=60.0, now_iso=t1), [])

            # C. Lease renewal + Expired lease recovery + Stale-worker fencing
            self.assertTrue(adapter.renew_frontier_lease(lease_id, w1, lease_sec=15.0, now_iso=t1))
            self.assertFalse(adapter.renew_frontier_lease(lease_id, w2, lease_sec=15.0, now_iso=t1))

            # At t2 (past lease_expires_at = t1 + 15s = 10:00:20? let's use t3 = 10:00:40),
            # reclaim expired lease for u_lease and also claim u_retry
            reclaimed_count = adapter.reclaim_expired_leases(max_attempts=3, now_iso=t3)
            self.assertEqual(reclaimed_count, 1)

            # Worker 2 claims both u_retry (next_retry_at=t2 <= t3) and recovered u_lease
            batch_w2 = adapter.claim_frontier_batch(w2, limit=5, lease_sec=60.0, max_attempts=3, now_iso=t3)
            self.assertEqual({x.canonical_url for x in batch_w2}, {u_retry, u_lease})
            for item in batch_w2:
                self.assertEqual(item.lease_owner, w2)
                self.assertEqual(item.attempt_count, 2)

            # Stale worker w1 is fenced from renewing, completing, or failing u_lease
            self.assertFalse(adapter.renew_frontier_lease(lease_id, w1, now_iso=t3))
            self.assertFalse(adapter.complete_frontier_url(lease_id, w1, now_iso=t3))
            ok_stale, _ = adapter.fail_frontier_url(
                lease_id, w1, retryable=False, max_attempts=3, error_code='stale', error_category='permanent_http', now_iso=t3
            )
            self.assertFalse(ok_stale)

            # Active worker w2 completes u_lease and exhausts max_attempts=2 on u_retry -> terminal failed
            self.assertTrue(adapter.complete_frontier_url(lease_id, w2, final_status='fetched', http_status=200, now_iso=t3))
            ok_r2, st_r2 = adapter.fail_frontier_url(
                retry_id,
                w2,
                retryable=True,
                max_attempts=2,
                error_code='http_503',
                error_category='transient_http',
                now_iso=t3,
            )
            self.assertTrue(ok_r2)
            self.assertEqual(st_r2, 'failed')

            # Worker heartbeat + frontier metrics
            adapter.upsert_worker_heartbeat(
                w2,
                pid=os.getpid(),
                status='running',
                active_tasks=0,
                max_concurrency=4,
                last_successful_processing_at=t3,
                now_iso=t3,
            )
            metrics = adapter.get_frontier_metrics(active_window_sec=120.0, now_iso=t3)
            self.assertGreaterEqual(metrics.completed, 2)
            self.assertGreaterEqual(metrics.failed, 1)
            self.assertGreaterEqual(metrics.active_workers, 1)

            # D. True row-lock SKIP LOCKED verification using two separate psycopg connections
            skip_urls = [
                f'https://{self.domain_host}/skiplock/1',
                f'https://{self.domain_host}/skiplock/2',
            ]
            adapter.enqueue_frontier_urls([
                CrawlUrl(domain_id=dom_id, canonical_url=u, url_hash=sha256_hex(u), priority=5)
                for u in skip_urls
            ])

            with (
                psycopg.connect(CRAWLER_DSN, autocommit=False, row_factory=dict_row) as c1,
                psycopg.connect(CRAWLER_DSN, autocommit=False, row_factory=dict_row) as c2,
            ):
                with c1.cursor() as cur1, c2.cursor() as cur2:
                    cur1.execute(
                        """
                        SELECT id, canonical_url
                        FROM public.crawl_urls
                        WHERE domain_id = %s AND status = 'pending'
                        ORDER BY priority ASC, id ASC
                        FOR UPDATE SKIP LOCKED
                        LIMIT 1;
                        """,
                        (dom_id,),
                    )
                    locked_row_1 = cur1.fetchone()
                    self.assertIsNotNone(locked_row_1)

                    # Second connection must NOT block and must immediately skip row 1 to get row 2!
                    cur2.execute("SET LOCAL lock_timeout = '500ms';")
                    cur2.execute(
                        """
                        SELECT id, canonical_url
                        FROM public.crawl_urls
                        WHERE domain_id = %s AND status = 'pending'
                        ORDER BY priority ASC, id ASC
                        FOR UPDATE SKIP LOCKED
                        LIMIT 1;
                        """,
                        (dom_id,),
                    )
                    locked_row_2 = cur2.fetchone()
                    self.assertIsNotNone(locked_row_2)
                    assert locked_row_1 is not None and locked_row_2 is not None
                    self.assertNotEqual(locked_row_1['id'], locked_row_2['id'])
                c1.rollback()
                c2.rollback()

            # Complete those two skip_urls so concurrency test starts clean
            cleanup_batch = adapter.claim_frontier_batch(w2, limit=5, lease_sec=60.0)
            for b in cleanup_batch:
                if b.id is not None:
                    adapter.complete_frontier_url(b.id, w2, final_status='fetched', http_status=200)

            # E. Multi-worker concurrent claim race across 4 separate adapters/connection pools
            total_race_urls = 24
            race_items = [
                CrawlUrl(
                    domain_id=dom_id,
                    canonical_url=f'https://{self.domain_host}/race/{i}',
                    url_hash=sha256_hex(f'https://{self.domain_host}/race/{i}'),
                    priority=50,
                )
                for i in range(total_race_urls)
            ]
            race_enq = adapter.enqueue_frontier_urls(race_items)
            self.assertEqual(race_enq['inserted'], total_race_urls)

            claimed_by_worker: dict[str, list[int]] = {f'{self.test_ns}-race-{i}': [] for i in range(4)}
            barrier = threading.Barrier(4)

            def concurrent_worker(idx: int) -> None:
                wid = f'{self.test_ns}-race-{idx}'
                worker_adapter = PostgresStorageAdapter(CRAWLER_DSN, min_size=1, max_size=2)
                worker_adapter.initialize()
                try:
                    barrier.wait(timeout=10.0)
                    while True:
                        batch = worker_adapter.claim_frontier_batch(wid, limit=2, lease_sec=60.0)
                        if not batch:
                            break
                        for item in batch:
                            assert item.id is not None
                            claimed_by_worker[wid].append(item.id)
                            ok_done = worker_adapter.complete_frontier_url(
                                item.id, wid, final_status='fetched', http_status=200
                            )
                            if not ok_done:
                                raise AssertionError(f'Worker {wid} failed fenced completion on id={item.id}')
                finally:
                    worker_adapter.close()

            with ThreadPoolExecutor(max_workers=4) as pool_exec:
                futures = [pool_exec.submit(concurrent_worker, i) for i in range(4)]
                for fut in futures:
                    fut.result()

            all_claimed = [uid for ids in claimed_by_worker.values() for uid in ids]
            self.assertEqual(len(all_claimed), total_race_urls)
            self.assertEqual(len(set(all_claimed)), total_race_urls)
        finally:
            adapter.close()


if __name__ == '__main__':
    unittest.main()
