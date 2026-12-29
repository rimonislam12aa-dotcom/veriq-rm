from __future__ import annotations

import unittest
import uuid
from unittest.mock import MagicMock, patch

with patch('crawler.storage.postgres_adapter.HAS_PSYCOPG', True):
    from crawler.storage.postgres_adapter import (
        PostgresConfigurationError,
        PostgresStorageAdapter,
    )
from crawler.dedup import sha256_hex
from crawler.models import CrawlDomain, CrawledDocument, CrawlUrl


def _make_mock_adapter() -> tuple[PostgresStorageAdapter, MagicMock, MagicMock]:
    mock_pool = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_pool.connection.return_value.__enter__.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    with (
        patch('crawler.storage.postgres_adapter.HAS_PSYCOPG', True),
        patch('crawler.storage.postgres_adapter.ConnectionPool', create=True, return_value=mock_pool),
    ):
        adapter = PostgresStorageAdapter('postgresql://veriq_admin:secret@127.0.0.1:5432/veriq_hybrid')
        adapter._get_pool()
    return adapter, mock_conn, mock_cur


class TestPostgresStorageAdapter(unittest.TestCase):
    def test_configuration_validation_rejects_empty_or_placeholders(self) -> None:
        with patch('crawler.storage.postgres_adapter.HAS_PSYCOPG', True):
            with self.assertRaises(PostgresConfigurationError):
                PostgresStorageAdapter('')
            with self.assertRaises(PostgresConfigurationError):
                PostgresStorageAdapter('postgresql://user:CHANGE_ME@localhost/db')
            with self.assertRaises(PostgresConfigurationError):
                PostgresStorageAdapter('sqlite:///:memory:')

    @patch('crawler.storage.postgres_adapter.ConnectionPool', create=True)
    @patch('crawler.storage.postgres_adapter.HAS_PSYCOPG', True)
    def test_adapter_initialization_and_pool_lifecycle(self, mock_pool_cls: MagicMock) -> None:
        mock_pool = MagicMock()
        mock_pool_cls.return_value = mock_pool

        adapter = PostgresStorageAdapter('postgresql://veriq_admin:secret@127.0.0.1:5432/veriq_hybrid')
        self.assertEqual(adapter.backend_name, 'postgres')

        adapter._get_pool()
        mock_pool_cls.assert_called_once()
        mock_pool.open.assert_called_once()

        adapter.close()
        mock_pool.close.assert_called_once()

    @patch('crawler.storage.postgres_adapter.ConnectionPool', create=True)
    @patch('crawler.storage.postgres_adapter.HAS_PSYCOPG', True)
    def test_upsert_domain_parametrized_query(self, mock_pool_cls: MagicMock) -> None:
        mock_pool = MagicMock()
        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_pool.connection.return_value.__enter__.return_value = mock_conn
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur
        mock_cur.fetchone.return_value = {'id': 42}
        mock_pool_cls.return_value = mock_pool

        adapter = PostgresStorageAdapter('postgresql://veriq_admin:secret@127.0.0.1:5432/veriq_hybrid')
        domain = CrawlDomain(
            domain='who.int',
            display_name='World Health Organization',
            base_url='https://www.who.int',
            category_hint='International Organization',
            primary_language='en',
            authority_score=92,
        )

        domain_id = adapter.upsert_domain(domain)
        self.assertEqual(domain_id, 42)
        mock_cur.execute.assert_called_once()
        sql, params = mock_cur.execute.call_args[0]
        self.assertIn('INSERT INTO public.crawl_domains', sql)
        self.assertIn('%s', sql)
        self.assertNotIn('who.int', sql)
        self.assertIn('who.int', params)
        mock_conn.commit.assert_called_once()

    def test_save_document_generates_valid_uuid4_and_preserves_explicit_id(self) -> None:
        adapter, mock_conn, mock_cur = _make_mock_adapter()
        # No existing row by canonical_url or content_sha256; INSERT ... RETURNING returns created id
        doc = CrawledDocument(
            domain_id=1,
            canonical_url='https://www.who.int/news/air-quality-2025',
            url_hash=sha256_hex('https://www.who.int/news/air-quality-2025'),
            title_original='WHO Urban Air Quality Assessment 2025',
            title_normalized='who urban air quality assessment 2025',
            domain='who.int',
            category_hint='International Organization',
            language='en',
            extracted_text='Ambient fine particulate matter exposure across urban regions.',
            normalized_text='ambient fine particulate matter exposure across urban region',
            content_sha256=sha256_hex('Ambient fine particulate matter exposure across urban regions.'),
            excerpt='Ambient fine particulate matter exposure.',
            word_count=8,
        )

        # Simulate INSERT ... ON CONFLICT DO NOTHING RETURNING id::text returning the explicit UUID
        doc.id = '11111111-1111-4111-8111-111111111111'
        mock_cur.fetchone.side_effect = [
            None,
            None,
            {'id': '11111111-1111-4111-8111-111111111111'},
        ]
        doc_id, inserted = adapter.save_document(doc)
        self.assertTrue(inserted)
        parsed = uuid.UUID(doc_id)
        self.assertEqual(parsed.version, 4)
        insert_call = mock_cur.execute.call_args_list[-1]
        insert_sql, insert_params = insert_call[0]
        self.assertIn('INSERT INTO public.documents', insert_sql)
        self.assertIn('ON CONFLICT DO NOTHING', insert_sql)
        self.assertIn('RETURNING id::text', insert_sql)
        self.assertIn('%s::uuid', insert_sql)
        self.assertEqual(insert_params[0], doc_id)
        mock_conn.commit.assert_called_once()

        # Generated UUIDv4 when doc.id is None
        doc.id = None
        mock_cur.execute.side_effect = None
        generated_holder = {'id': None}
        mock_cur.execute.side_effect = lambda sql, params=None: (
            generated_holder.__setitem__('id', params[0])
            if 'INSERT INTO public.documents' in sql and params
            else None
        )
        mock_cur.fetchone.side_effect = lambda: (
            {'id': generated_holder['id']} if generated_holder['id'] is not None else None
        )
        returned_id, inserted_generated = adapter.save_document(doc)
        self.assertTrue(inserted_generated)
        self.assertEqual(uuid.UUID(returned_id).version, 4)
        mock_cur.execute.side_effect = None
        mock_cur.fetchone.side_effect = None

    def test_search_documents_english_queries_both_vectors_and_preserves_contract(self) -> None:
        adapter, _mock_conn, mock_cur = _make_mock_adapter()
        mock_cur.fetchall.return_value = [
            {
                'id': '11111111-1111-4111-8111-111111111111',
                'canonical_url': 'https://www.who.int/news/air-quality-2025',
                'title_original': 'WHO Urban Air Quality Assessment 2025',
                'domain': 'who.int',
                'category_hint': 'International Organization',
                'language': 'en',
                'publication_date': '2025-03-01',
                'excerpt': 'Fine particulate exposure update.',
                'content_depth': 'full_text',
                'word_count': 420,
                'rank_score': 0.875,
            }
        ]

        hits = adapter.search_documents('particulate air quality', limit=5, language='en')
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].language, 'en')
        self.assertEqual(hits[0].score, 0.875)
        self.assertEqual(hits[0].publication_date, '2025-03-01')

        sql, params = mock_cur.execute.call_args[0]
        self.assertIn('search_vector_en', sql)
        self.assertIn('search_vector_simple', sql)
        self.assertIn("websearch_to_tsquery('english', %s)", sql)
        self.assertIn("websearch_to_tsquery('simple', %s)", sql)
        self.assertIn('GREATEST(', sql)
        self.assertIn('AND language = %s', sql)
        self.assertIn('ORDER BY rank_score DESC, authority_tier DESC LIMIT %s', sql)
        self.assertEqual(params[-2:], ['en', 5])

    def test_search_documents_bangla_simple_normalization(self) -> None:
        adapter, _mock_conn, mock_cur = _make_mock_adapter()
        mock_cur.fetchall.return_value = [
            {
                'id': '22222222-2222-4222-8222-222222222222',
                'canonical_url': 'https://bn.wikipedia.org/wiki/solar-roadmap-2030',
                'title_original': 'বাংলাদেশ সৌরবিদ্যুৎ লক্ষ্যমাত্রা ২০৩০',
                'domain': 'bn.wikipedia.org',
                'category_hint': 'Other Web Source',
                'language': 'bn',
                'publication_date': None,
                'excerpt': 'নবায়নযোগ্য জ্বালানি ও ছাদে সৌরবিদ্যুৎ সম্প্রসারণ।',
                'content_depth': 'full_text',
                'word_count': 210,
                'rank_score': 0.91,
            }
        ]

        hits = adapter.search_documents('বাংলাদেশের\u200c সৌরবিদ্যুৎ ২০৩০', limit=10, language='bn')
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].language, 'bn')
        self.assertAlmostEqual(hits[0].score, 0.91)

        sql, params = mock_cur.execute.call_args[0]
        self.assertIn("websearch_to_tsquery('simple', %s)", sql)
        # simple_query parameter receives normalized Bangla root & ASCII digits
        simple_param = params[1]
        self.assertIn('বাংলাদেশ', simple_param)
        self.assertIn('সৌরবিদ্যুৎ', simple_param)
        self.assertIn('2030', simple_param)
        self.assertNotIn('\u200c', simple_param)
        self.assertEqual(params[-2:], ['bn', 10])

    def test_search_documents_mixed_language_behavior(self) -> None:
        adapter, _mock_conn, mock_cur = _make_mock_adapter()
        mock_cur.fetchall.return_value = [
            {
                'id': '33333333-3333-4333-8333-333333333333',
                'canonical_url': 'https://www.worldbank.org/en/country/bangladesh/climate',
                'title_original': 'বাংলাদেশ Climate Adaptation Policy 2030',
                'domain': 'worldbank.org',
                'category_hint': 'International Organization',
                'language': 'mixed',
                'publication_date': '2025-01-10',
                'excerpt': 'Bilingual climate resilience brief.',
                'content_depth': 'full_text',
                'word_count': 640,
                'rank_score': 0.95,
            }
        ]

        hits = adapter.search_documents('বাংলাদেশের climate adaptation ২০৩০', limit=999, language='mixed')
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].language, 'mixed')

        sql, params = mock_cur.execute.call_args[0]
        self.assertIn('search_vector_en @@ websearch_to_tsquery', sql)
        self.assertIn('OR search_vector_simple @@ websearch_to_tsquery', sql)
        self.assertEqual(params[0], params[2])  # en_query bound consistently
        self.assertEqual(params[1], params[3])  # simple_query bound consistently
        self.assertIn('বাংলাদেশ', params[1])
        self.assertIn('2030', params[1])
        self.assertIn('climate', params[0])
        self.assertEqual(params[-2:], ['mixed', 50])  # limit clamped to 50

    def test_search_documents_parameterizes_sql_and_handles_empty_queries(self) -> None:
        adapter, _mock_conn, mock_cur = _make_mock_adapter()
        self.assertEqual(adapter.search_documents('   !.,?   '), [])
        self.assertEqual(adapter.search_documents('a'), [])
        mock_cur.execute.assert_not_called()

        mock_cur.fetchall.return_value = []
        payload = "solar'; DROP TABLE public.documents; --"
        adapter.search_documents(payload, language='bn')
        sql, params = mock_cur.execute.call_args[0]
        self.assertNotIn('DROP TABLE', sql)
        self.assertNotIn(payload, sql)
        self.assertIn('%s', sql)
        self.assertTrue(any('solar' in str(p) for p in params))

    def test_frontier_enqueue_claim_skip_locked_and_fenced_completion(self) -> None:
        adapter, mock_conn, mock_cur = _make_mock_adapter()

        # Enqueue frontier URLs
        mock_cur.fetchone.return_value = None
        mock_cur.rowcount = 1
        item = CrawlUrl(
            domain_id=1,
            canonical_url='https://www.who.int/news/brief',
            url_hash=sha256_hex('https://www.who.int/news/brief'),
            depth=0,
            status='pending',
            priority=50,
            job_id='11111111-1111-4111-8111-111111111111',
        )
        enq = adapter.enqueue_frontier_urls([item])
        self.assertEqual(enq['inserted'], 1)
        enq_sql, enq_params = mock_cur.execute.call_args[0]
        self.assertIn('INSERT INTO public.crawl_urls', enq_sql)
        self.assertIn('ON CONFLICT (url_hash) DO NOTHING', enq_sql)
        self.assertIn(item.canonical_url, enq_params)
        mock_conn.commit.assert_called()

        # Claim batch uses CTE + FOR UPDATE SKIP LOCKED + reclaim_expired_leases
        mock_cur.reset_mock()
        mock_cur.rowcount = 0
        mock_cur.fetchall.return_value = [
            {
                'id': 77,
                'domain_id': 1,
                'canonical_url': 'https://www.who.int/news/brief',
                'url_hash': item.url_hash,
                'discovered_from_url': None,
                'depth': 0,
                'status': 'processing',
                'http_status': None,
                'content_type': None,
                'etag': None,
                'last_modified_header': None,
                'retry_count': 0,
                'attempt_count': 1,
                'last_error_code': None,
                'error_category': None,
                'last_crawled_at': None,
                'last_attempt_at': '2026-12-16T10:00:00Z',
                'next_retry_at': None,
                'lease_owner': 'worker-pg-1',
                'lease_expires_at': '2026-12-16T10:01:00Z',
                'last_heartbeat_at': '2026-12-16T10:00:00Z',
                'job_id': '11111111-1111-4111-8111-111111111111',
                'priority': 50,
            }
        ]
        claimed = adapter.claim_frontier_batch('worker-pg-1', limit=2, lease_sec=60.0)
        self.assertEqual(len(claimed), 1)
        self.assertEqual(claimed[0].lease_owner, 'worker-pg-1')
        self.assertEqual(claimed[0].attempt_count, 1)
        executed_sqls = [call[0][0] for call in mock_cur.execute.call_args_list]
        self.assertTrue(any('FOR UPDATE SKIP LOCKED' in s for s in executed_sqls))
        self.assertTrue(any("status = 'processing'" in s for s in executed_sqls))

        # Fenced completion enforces status='processing' AND lease_owner=%s
        mock_cur.rowcount = 1
        ok_complete = adapter.complete_frontier_url(77, 'worker-pg-1', http_status=200)
        self.assertTrue(ok_complete)
        comp_sql, comp_params = mock_cur.execute.call_args[0]
        self.assertIn("WHERE id = %s AND status = 'processing' AND lease_owner = %s", comp_sql)
        self.assertEqual(comp_params[-2:], (77, 'worker-pg-1'))

        # Fenced fail respects max_attempts
        mock_cur.fetchone.side_effect = None
        mock_cur.fetchone.return_value = {'attempt_count': 3}
        mock_cur.rowcount = 1
        ok_fail, new_status = adapter.fail_frontier_url(
            77,
            'worker-pg-1',
            retryable=True,
            max_attempts=3,
            error_code='http_503',
            error_category='transient_http',
        )
        self.assertTrue(ok_fail)
        self.assertEqual(new_status, 'failed')
        fail_sql, fail_params = mock_cur.execute.call_args[0]
        self.assertEqual(fail_params[0], 'failed')
        self.assertEqual(fail_params[5], 'max_attempts_exceeded')
        self.assertIn("WHERE id = %s AND status = 'processing' AND lease_owner = %s", fail_sql)

    def test_worker_heartbeat_and_frontier_metrics_queries(self) -> None:
        adapter, mock_conn, mock_cur = _make_mock_adapter()
        adapter.upsert_worker_heartbeat(
            'worker-pg-1',
            pid=1234,
            status='running',
            active_tasks=2,
            max_concurrency=4,
            last_successful_processing_at='2026-12-16T10:00:00Z',
        )
        hb_sql, hb_params = mock_cur.execute.call_args[0]
        self.assertIn('INSERT INTO public.crawler_workers', hb_sql)
        self.assertIn('ON CONFLICT (worker_id) DO UPDATE', hb_sql)
        self.assertEqual(hb_params[:5], ('worker-pg-1', 1234, 'running', 2, 4))
        mock_conn.commit.assert_called()

        mock_cur.fetchall.return_value = [
            {'status': 'pending', 'cnt': 5},
            {'status': 'retry_scheduled', 'cnt': 2},
            {'status': 'fetched', 'cnt': 8},
            {'status': 'failed', 'cnt': 1},
        ]
        mock_cur.fetchone.side_effect = [
            {'ts': '2026-12-16T10:00:00+00:00'},
            {'cnt': 1},
            {'cnt': 0},
        ]
        metrics = adapter.get_frontier_metrics(active_window_sec=120.0)
        self.assertEqual(metrics.pending, 5)
        self.assertEqual(metrics.retry_scheduled, 2)
        self.assertEqual(metrics.completed, 8)
        self.assertEqual(metrics.failed, 1)
        self.assertEqual(metrics.active_workers, 1)
        self.assertEqual(metrics.active_leases, 0)
        self.assertEqual(metrics.last_successful_processing_at, '2026-12-16T10:00:00+00:00')

    def test_save_document_persists_phase23b_fetched_url_authors_doi_and_provenance(self) -> None:
        adapter, mock_conn, mock_cur = _make_mock_adapter()
        generated_holder = {'id': None}
        mock_cur.execute.side_effect = lambda sql, params=None: (
            generated_holder.__setitem__('id', params[0])
            if 'INSERT INTO public.documents' in sql and params
            else None
        )
        mock_cur.fetchone.side_effect = lambda: (
            {'id': generated_holder['id']} if generated_holder['id'] is not None else None
        )

        doc = CrawledDocument(
            domain_id=1,
            canonical_url='https://www.who.int/publications/report-2025',
            url_hash=sha256_hex('https://www.who.int/publications/report-2025'),
            fetched_url='https://www.who.int/publications/report-2025?page=1',
            doi='10.2471/blt.25.123456',
            title_original='Global Health Metrics 2025',
            title_normalized='global health metrics 2025',
            publisher='World Health Organization',
            authors=['Dr. Amina Rahman', 'Prof. Tareq Hasan'],
            metadata_provenance={
                'canonical_url_status': 'accepted',
                'canonical_url_source': 'link_canonical',
                'author_source': 'citation_meta',
                'doi_source': 'citation_meta',
                'encoding': 'utf-8',
            },
            domain='who.int',
            category_hint='International Organization',
            language='en',
            extracted_text='Validated report body text.',
            normalized_text='validated report body text',
            content_sha256=sha256_hex('validated report body text'),
            word_count=4,
        )

        doc_id, inserted = adapter.save_document(doc)
        self.assertTrue(inserted)
        self.assertEqual(uuid.UUID(doc_id).version, 4)

        insert_sql, insert_params = mock_cur.execute.call_args_list[-1][0]
        self.assertIn('fetched_url', insert_sql)
        self.assertIn('authors_json', insert_sql)
        self.assertIn('metadata_json', insert_sql)
        self.assertIn('%s::jsonb', insert_sql)
        self.assertIn('ON CONFLICT DO NOTHING', insert_sql)
        self.assertIn('10.2471/blt.25.123456', insert_params)
        self.assertIn('https://www.who.int/publications/report-2025?page=1', insert_params)
        self.assertTrue(any('Dr. Amina Rahman' in str(p) for p in insert_params))
        self.assertTrue(any('citation_meta' in str(p) for p in insert_params))
        mock_conn.commit.assert_called_once()

    def test_enqueue_frontier_urls_checks_rowcount_on_conflict_race(self) -> None:
        adapter, mock_conn, mock_cur = _make_mock_adapter()
        item = CrawlUrl(
            domain_id=1,
            canonical_url='https://www.who.int/news/raced',
            url_hash=sha256_hex('https://www.who.int/news/raced'),
            depth=0,
            status='pending',
            priority=100,
        )
        # First SELECT sees nothing; concurrent worker inserts before our INSERT -> rowcount=0
        mock_cur.rowcount = 0
        mock_cur.fetchone.side_effect = [None, {'status': 'pending'}]
        counts = adapter.enqueue_frontier_urls([item])
        self.assertEqual(counts['inserted'], 0)
        self.assertEqual(counts['already_existing'], 1)
        self.assertEqual(counts['already_completed'], 0)

        # If raced row already completed, count as already_completed
        mock_cur.fetchone.side_effect = [None, {'status': 'fetched'}]
        counts_done = adapter.enqueue_frontier_urls([item])
        self.assertEqual(counts_done['inserted'], 0)
        self.assertEqual(counts_done['already_completed'], 1)
        mock_conn.commit.assert_called()

    def test_save_document_concurrent_insert_conflict_returns_winner(self) -> None:
        adapter, mock_conn, mock_cur = _make_mock_adapter()
        winner_id = str(uuid.uuid4())
        doc = CrawledDocument(
            domain_id=1,
            canonical_url='https://www.who.int/news/dup-race',
            url_hash=sha256_hex('https://www.who.int/news/dup-race'),
            title_original='Concurrent Doc',
            title_normalized='concurrent doc',
            domain='who.int',
            category_hint='International Organization',
            language='en',
            extracted_text='Some concurrent body text.',
            normalized_text='some concurrent body text',
            content_sha256=sha256_hex('some concurrent body text'),
            word_count=4,
        )
        # SELECT canonical_url -> None, SELECT content_sha256 -> None,
        # INSERT ... ON CONFLICT DO NOTHING RETURNING -> None (conflict),
        # re-read winning row -> winner_id
        mock_cur.fetchone.side_effect = [None, None, None, {'id': winner_id}]
        doc_id, inserted = adapter.save_document(doc)
        self.assertFalse(inserted)
        self.assertEqual(doc_id, winner_id)
        mock_conn.commit.assert_called_once()

    def test_save_document_update_unique_violation_recovers_via_savepoint(self) -> None:
        adapter, mock_conn, mock_cur = _make_mock_adapter()
        existing_id = str(uuid.uuid4())
        winner_id = str(uuid.uuid4())
        doc = CrawledDocument(
            domain_id=1,
            canonical_url='https://www.who.int/news/update-race',
            url_hash=sha256_hex('https://www.who.int/news/update-race'),
            title_original='Update Race Doc',
            title_normalized='update race doc',
            domain='who.int',
            category_hint='International Organization',
            language='en',
            extracted_text='Updated content matching another doc.',
            normalized_text='updated content matching another doc',
            content_sha256=sha256_hex('updated content matching another doc'),
            word_count=5,
        )

        class _FakeUniqueViolation(Exception):
            sqlstate = '23505'

        def _exec(sql, params=None):
            if 'UPDATE public.documents SET' in sql:
                raise _FakeUniqueViolation('duplicate key value violates unique constraint')

        mock_cur.execute.side_effect = _exec
        mock_cur.fetchone.side_effect = [
            {'id': existing_id, 'content_sha256': '0' * 64},
            None,
            {'id': winner_id},
        ]
        doc_id, inserted = adapter.save_document(doc)
        self.assertFalse(inserted)
        self.assertEqual(doc_id, winner_id)
        sqls = [call[0][0] for call in mock_cur.execute.call_args_list]
        self.assertTrue(any('SAVEPOINT sp_doc_update' in s for s in sqls))
        self.assertTrue(any('ROLLBACK TO SAVEPOINT sp_doc_update' in s for s in sqls))
        mock_conn.commit.assert_called_once()

    def test_claim_job_uses_skip_locked_handles_jsonb_and_emits_insert_only_audit(self) -> None:
        adapter, mock_conn, mock_cur = _make_mock_adapter()
        job_id = str(uuid.uuid4())
        mock_cur.fetchall.return_value = []  # reconcile_timed_out_jobs returns 0 rows
        mock_cur.fetchone.side_effect = [
            {
                'id': job_id,
                'run_label': 'pg-pilot',
                'status': 'queued',
                'seed_urls_json': ['https://www.who.int/news/a'],
                'max_documents': 10,
                'max_depth': 1,
                'follow_links': True,
                'timeout_sec': 120,
                'requested_by': 'veriq_admin',
                'crawl_run_id': None,
                'worker_pid': None,
            },
            None,  # active_other check
        ]
        mock_cur.rowcount = 1

        res = adapter.claim_job(job_id, worker_pid=9876)
        self.assertTrue(res['ok'])
        self.assertEqual(res['status'], 'running')
        self.assertEqual(res['job']['seed_urls_json'], ['https://www.who.int/news/a'])
        self.assertEqual(res['job']['worker_pid'], 9876)

        sqls = [call[0][0] for call in mock_cur.execute.call_args_list]
        self.assertTrue(any('FOR UPDATE SKIP LOCKED' in s for s in sqls))
        self.assertTrue(any("WHERE id = %s::uuid AND status = 'queued'" in s for s in sqls))
        # Role contract: veriq_crawler_rw never inserts into crawl_jobs
        self.assertFalse(any('INSERT INTO public.crawl_jobs' in s for s in sqls))
        # Audit log is strictly INSERT-only (no RETURNING, no SELECT/UPDATE/DELETE)
        audit_sqls = [s for s in sqls if 'public.audit_logs' in s]
        self.assertEqual(len(audit_sqls), 1)
        self.assertIn('INSERT INTO public.audit_logs', audit_sqls[0])
        self.assertNotIn('RETURNING', audit_sqls[0].upper())
        mock_conn.commit.assert_called_once()

        # Invalid UUID returns not_found without querying DB
        mock_cur.reset_mock()
        bad = adapter.claim_job('not-a-uuid')
        self.assertEqual(bad, {'ok': False, 'status': 'not_found', 'error_code': 'JOB_NOT_FOUND'})
        mock_cur.execute.assert_not_called()

    def test_claim_job_concurrency_guards_locked_active_and_23505(self) -> None:
        adapter, mock_conn, mock_cur = _make_mock_adapter()
        job_id = str(uuid.uuid4())
        mock_cur.fetchall.return_value = []

        # Case 1: SKIP LOCKED returns None while non-locking SELECT sees queued -> locked by other worker
        mock_cur.fetchone.side_effect = [None, {'status': 'queued'}]
        r_locked = adapter.claim_job(job_id)
        self.assertFalse(r_locked['ok'])
        self.assertEqual(r_locked['status'], 'conflict')
        self.assertEqual(r_locked['error_code'], 'JOB_LOCKED_BY_OTHER_WORKER')
        mock_conn.rollback.assert_called()

        # Case 2: Active other job exists
        mock_conn.reset_mock()
        mock_cur.fetchone.side_effect = [
            {
                'id': job_id,
                'run_label': 'pg-pilot-2',
                'status': 'queued',
                'seed_urls_json': ['https://www.who.int/news/b'],
                'max_documents': 5,
                'max_depth': 0,
                'follow_links': False,
                'timeout_sec': 60,
                'requested_by': 'admin',
                'crawl_run_id': None,
                'worker_pid': None,
            },
            {'id': str(uuid.uuid4())},
        ]
        r_active = adapter.claim_job(job_id)
        self.assertFalse(r_active['ok'])
        self.assertEqual(r_active['error_code'], 'CONCURRENT_JOB_ACTIVE')
        mock_conn.rollback.assert_called()

        # Case 3: DB enforces idx_crawl_jobs_single_active with SQLSTATE 23505
        class _FakeSingleActiveViolation(Exception):
            sqlstate = '23505'

        def _exec_23505(sql, params=None):
            if "SET\n                              status = 'running'" in sql:
                raise _FakeSingleActiveViolation('idx_crawl_jobs_single_active')

        mock_conn.reset_mock()
        mock_cur.execute.side_effect = _exec_23505
        mock_cur.fetchone.side_effect = [
            {
                'id': job_id,
                'run_label': 'pg-pilot-3',
                'status': 'queued',
                'seed_urls_json': ['https://www.who.int/news/c'],
                'max_documents': 5,
                'max_depth': 0,
                'follow_links': False,
                'timeout_sec': 60,
                'requested_by': 'admin',
                'crawl_run_id': None,
                'worker_pid': None,
            },
            None,
        ]
        ok, err = adapter.mark_job_running(job_id, worker_pid=111)
        self.assertFalse(ok)
        self.assertEqual(err, 'CONCURRENT_JOB_ACTIVE')
        mock_conn.rollback.assert_called()

    def test_finish_fail_cancel_and_cancel_completion_race_guards(self) -> None:
        adapter, mock_conn, mock_cur = _make_mock_adapter()
        job_id = str(uuid.uuid4())
        run_id = str(uuid.uuid4())
        stats_json = '{"documents_inserted": 3, "pages_fetched": 4}'

        # 1. finish_job happy path: running -> completed
        mock_cur.fetchone.side_effect = [{'status': 'running', 'requested_by': 'veriq_admin'}]
        mock_cur.rowcount = 1
        ok, st = adapter.finish_job(job_id, crawl_run_id=run_id, stats_json=stats_json)
        self.assertTrue(ok)
        self.assertEqual(st, 'completed')
        sqls = [call[0][0] for call in mock_cur.execute.call_args_list]
        self.assertTrue(any('FOR UPDATE' in s for s in sqls))
        self.assertTrue(any("WHERE id = %s::uuid AND status = 'running'" in s for s in sqls))
        audit_sqls = [s for s in sqls if 'public.audit_logs' in s]
        self.assertEqual(len(audit_sqls), 1)
        self.assertNotIn('RETURNING', audit_sqls[0].upper())

        # 2. Race: finish_job sees cancel_requested -> transitions to cancelled, NEVER completed
        mock_cur.reset_mock()
        mock_cur.fetchone.side_effect = [{'status': 'cancel_requested', 'requested_by': 'veriq_admin'}]
        mock_cur.rowcount = 1
        ok_race, st_race = adapter.finish_job(job_id, crawl_run_id=run_id, stats_json=stats_json)
        self.assertFalse(ok_race)
        self.assertEqual(st_race, 'cancelled')
        race_sqls = [call[0][0] for call in mock_cur.execute.call_args_list]
        self.assertFalse(any("status = 'completed'" in s for s in race_sqls))
        self.assertTrue(any("status = 'cancelled'" in s for s in race_sqls))

        # 3. Race: finish_job sees already cancelled -> no UPDATE
        mock_cur.reset_mock()
        mock_cur.fetchone.side_effect = [{'status': 'cancelled', 'requested_by': 'veriq_admin'}]
        ok_c, st_c = adapter.finish_job(job_id, crawl_run_id=run_id, stats_json=stats_json)
        self.assertFalse(ok_c)
        self.assertEqual(st_c, 'cancelled')
        self.assertFalse(any('UPDATE public.crawl_jobs' in c[0][0] for c in mock_cur.execute.call_args_list))

        # 4. Race: mark_job_failed sees cancel_requested -> transitions to cancelled, NEVER failed
        mock_cur.reset_mock()
        mock_cur.fetchone.side_effect = [{'status': 'cancel_requested', 'requested_by': 'veriq_admin'}]
        mock_cur.rowcount = 1
        ok_fr, st_fr = adapter.mark_job_failed(job_id, error_code='WORKER_EXCEPTION:RuntimeError')
        self.assertFalse(ok_fr)
        self.assertEqual(st_fr, 'cancelled')
        fr_sqls = [call[0][0] for call in mock_cur.execute.call_args_list]
        self.assertFalse(any("status = 'failed'" in s for s in fr_sqls))
        self.assertTrue(any("status = 'cancelled'" in s for s in fr_sqls))

        # 5. mark_job_cancelled never overwrites completed
        mock_cur.reset_mock()
        mock_cur.fetchone.side_effect = [{'status': 'completed', 'requested_by': 'veriq_admin'}]
        ok_cc, st_cc = adapter.mark_job_cancelled(job_id)
        self.assertFalse(ok_cc)
        self.assertEqual(st_cc, 'completed')
        self.assertFalse(any('UPDATE public.crawl_jobs' in c[0][0] for c in mock_cur.execute.call_args_list))

        # 6. is_cancel_requested returns True for cancel_requested, cancelled, missing, and invalid UUID
        mock_cur.fetchone.side_effect = [{'status': 'running'}, {'status': 'cancel_requested'}, {'status': 'cancelled'}, None]
        self.assertFalse(adapter.is_cancel_requested(job_id))
        self.assertTrue(adapter.is_cancel_requested(job_id))
        self.assertTrue(adapter.is_cancel_requested(job_id))
        self.assertTrue(adapter.is_cancel_requested(job_id))
        self.assertTrue(adapter.is_cancel_requested('invalid-id'))
        mock_conn.commit.assert_called()

    def test_append_audit_log_redacts_secrets_and_omits_returning(self) -> None:
        adapter, mock_conn, mock_cur = _make_mock_adapter()
        job_id = str(uuid.uuid4())
        secret_dsn = 'postgresql://veriq_admin:SuperSecretPass123@db.example.invalid/veriq'

        adapter.append_audit_log(
            event_type='job_failed',
            actor=secret_dsn,
            role='crawler_admin',
            target_type='crawl_job',
            target_id=job_id,
            status='failure',
            detail=f'Failed connecting to {secret_dsn}',
        )
        sql, params = mock_cur.execute.call_args[0]
        self.assertIn('INSERT INTO public.audit_logs', sql)
        self.assertNotIn('RETURNING', sql.upper())
        self.assertNotIn('SuperSecretPass123', str(params))
        self.assertNotIn('db.example.invalid', str(params))
        self.assertEqual(params[2], '[REDACTED_DSN]')
        self.assertIn('[REDACTED_DSN]', str(params[7]))
        mock_conn.commit.assert_called_once()

    def test_reconcile_timed_out_jobs_preserves_cancel_requested_intent(self) -> None:
        adapter, mock_conn, mock_cur = _make_mock_adapter()
        id_failed = str(uuid.uuid4())
        id_cancelled = str(uuid.uuid4())
        mock_cur.fetchall.return_value = [
            {'id': id_failed, 'requested_by': 'admin', 'status': 'failed'},
            {'id': id_cancelled, 'requested_by': 'admin', 'status': 'cancelled'},
        ]
        count = adapter.reconcile_timed_out_jobs(now_iso='2026-12-26T10:00:00Z')
        self.assertEqual(count, 2)
        update_sql = mock_cur.execute.call_args_list[0][0][0]
        self.assertIn("WHEN status = 'cancel_requested' THEN 'cancelled' ELSE 'failed'", update_sql)
        audit_calls = [c for c in mock_cur.execute.call_args_list if 'public.audit_logs' in c[0][0]]
        self.assertEqual(len(audit_calls), 2)
        events = {c[0][1][1] for c in audit_calls}
        self.assertEqual(events, {'job_timeout_reconciled', 'job_cancelled'})
        mock_conn.commit.assert_called_once()


if __name__ == '__main__':
    unittest.main()
