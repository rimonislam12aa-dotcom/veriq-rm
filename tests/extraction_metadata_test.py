from __future__ import annotations

import json
import sqlite3
import tempfile
from pathlib import Path
import unittest

from crawler.dedup import sha256_hex
from crawler.engine import VeriqBasicCrawler
from crawler.extractor import (
    MAX_AUTHORS_PER_DOC,
    MAX_HTML_DECODE_BYTES,
    _HtmlArticleParser,
    decode_html_bytes,
    extract_html_page,
    normalize_and_validate_doi,
)
from crawler.models import CrawlDomain, CrawledDocument
from crawler.security import HttpResponseData
from crawler.storage.sqlite_adapter import SqliteTemporaryStorageAdapter


class TestPhase23bExtractionAndMetadata(unittest.TestCase):
    def test_utf8_bangla_combining_marks_and_mixed_language(self) -> None:
        html = (
            '<!doctype html><html><head><title>বাংলাদেশ সৌরবিদ্যুৎ নীতিমালা ২০২৫</title>'
            '<meta property="og:site_name" content="Ministry of Power">'
            '</head><body><main>'
            '<p>বাংলাদেশে নবায়নযোগ্য জ্বালানি ও ছাদে সৌরবিদ্যুৎ সম্প্রসারণ প্রকল্প ২০২৫। '
            'The national solar grid roadmap targets 4000 MW capacity by 2030.</p>'
            '</main></body></html>'
        ).encode('utf-8')

        page = extract_html_page(html, 'https://sreda.gov.bd/solar-2025')
        self.assertTrue(page.is_decodable)
        self.assertEqual(page.encoding_used, 'utf-8')
        # Combining marks (া, ে, ী, ্, etc.) remain intact while digits normalize cleanly
        self.assertIn('বাংলাদেশে নবায়নযোগ্য জ্বালানি', page.extracted_text)
        self.assertIn('সৌরবিদ্যুৎ', page.extracted_text)
        self.assertIn('2025', page.extracted_text)
        self.assertIn('4000 MW capacity by 2030', page.extracted_text)

    def test_valid_declared_header_and_meta_charsets(self) -> None:
        # HTTP Content-Type charset=windows-1252 with smart quotes & accented chars
        win_html = (
            '<html><head><title>Café Policy — Report</title></head>'
            '<body><main><p>“Clean” energy policy in Côte d’Ivoire.</p></main></body></html>'
        ).encode('cp1252')
        page_http = extract_html_page(
            win_html,
            'https://example.org/cafe',
            headers={'Content-Type': 'text/html; charset=windows-1252'},
        )
        self.assertTrue(page_http.is_decodable)
        self.assertEqual(page_http.encoding_used, 'cp1252')
        self.assertIn('Café Policy', page_http.title)
        self.assertIn('Côte d’Ivoire', page_http.extracted_text)

        # HTML <meta http-equiv="Content-Type" content="...; charset=iso-8859-1"> without HTTP charset
        meta_html = (
            '<html><head>'
            '<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1">'
            '<title>Résumé 2025</title></head>'
            '<body><main><p>Naïve analysis of grid resilience.</p></main></body></html>'
        ).encode('cp1252')
        page_meta = extract_html_page(meta_html, 'https://example.org/resume')
        self.assertTrue(page_meta.is_decodable)
        self.assertIn('Résumé 2025', page_meta.title)
        self.assertIn('Naïve analysis', page_meta.extracted_text)

        # UTF-16 BOM
        utf16_html = '<html><head><title>BOM UTF16</title></head><body><main><p>Unicode BOM works cleanly.</p></main></body></html>'.encode('utf-16')
        page_bom = extract_html_page(utf16_html, 'https://example.org/utf16')
        self.assertTrue(page_bom.is_decodable)
        self.assertEqual(page_bom.encoding_used, 'utf-16')
        self.assertIn('Unicode BOM works cleanly', page_bom.extracted_text)

    def test_invalid_bogus_charset_falls_back_safely_without_crashing(self) -> None:
        utf8_body = (
            '<html><head><meta charset="not-a-real-charset-999">'
            '<title>Safe Fallback</title></head>'
            '<body><main><p>বাংলা ও English fallback works without exception.</p></main></body></html>'
        ).encode('utf-8')
        page = extract_html_page(
            utf8_body,
            'https://example.org/bogus-charset',
            headers={'Content-Type': 'text/html; charset=invalid_xyz_charset'},
        )
        self.assertTrue(page.is_decodable)
        self.assertEqual(page.encoding_used, 'utf-8')
        self.assertEqual(page.encoding_warning, 'invalid_declared_charset')
        self.assertIn('বাংলা', page.extracted_text)

    def test_binary_and_undecodable_payloads_rejected_cleanly(self) -> None:
        # 1. Binary MIME type header
        pdf_res = decode_html_bytes(
            b'%PDF-1.7\n1 0 obj\n',
            headers={'Content-Type': 'application/pdf'},
        )
        self.assertFalse(pdf_res.is_decodable)
        self.assertEqual(pdf_res.warning, 'binary_content_type')
        self.assertEqual(pdf_res.text, '')

        # 2. Binary signature / NUL bytes without binary MIME
        png_res = decode_html_bytes(
            b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR',
            headers={'Content-Type': 'text/html'},
        )
        self.assertFalse(png_res.is_decodable)
        self.assertEqual(png_res.warning, 'binary_bytes_detected')

        # 3. Corrupted non-UTF-8 binary stream (invalid high-byte sequence)
        garbage = bytes([0x80, 0x81, 0x90, 0xFF, 0xFE, 0xFA, 0xFB] * 25)
        garbage_res = decode_html_bytes(garbage, headers={'Content-Type': 'text/html'})
        self.assertFalse(garbage_res.is_decodable)
        self.assertEqual(garbage_res.text, '')

    def test_malformed_html_with_closed_title_and_metadata(self) -> None:
        malformed_closed_title = (
            b'<html><head>'
            b'<title>Closed Title &amp; Policy &#8212; 2025</title>'
            b'<meta name="description" content="Malformed body recovery summary.">'
            b'<meta property="article:published_time" content="2025-05-01">'
            b'<link rel="canonical" href="/malformed-closed?utm_source=test">'
            b'<body><article><p>First paragraph<b>bold text<nav>ignore me</nav><p>Second paragraph'
        )
        page = extract_html_page(malformed_closed_title, 'https://example.org/malformed-closed?page=2')
        self.assertTrue(page.is_decodable)
        self.assertEqual(page.title, 'Closed Title & Policy — 2025')
        self.assertEqual(page.extracted_text, 'First paragraphbold text Second paragraph')
        self.assertNotIn('ignore me', page.extracted_text)
        self.assertEqual(page.excerpt, 'Malformed body recovery summary.')
        self.assertEqual(page.publication_date, '2025-05-01')
        self.assertEqual(page.canonical_url, 'https://example.org/malformed-closed')
        self.assertEqual(page.canonical_url_status, 'accepted')

    def test_unclosed_title_recovery(self) -> None:
        """
        Contract: VERIQ recovers clean titles and article body text when crawled HTML omits
        </title> before head/body structural markup, preventing Python 3.14+ HTMLParser
        RCDATA_CONTENT_ELEMENTS=('textarea', 'title') from swallowing the document body.
        """
        self.assertEqual(_HtmlArticleParser.RCDATA_CONTENT_ELEMENTS, ('textarea',))

        malformed = b'<html><head><title>Unclosed Title<body><article><p>First paragraph<b>bold text<nav>ignore me</nav><p>Second paragraph'
        page = extract_html_page(malformed, 'https://example.org/malformed')
        self.assertTrue(page.is_decodable)
        self.assertEqual(page.title, 'Unclosed Title')
        self.assertIn('First paragraph', page.extracted_text)
        self.assertIn('Second paragraph', page.extracted_text)
        self.assertNotIn('ignore me', page.extracted_text)

        unclosed_before_meta_and_head_close = (
            b'<html><head><title>Unclosed Title'
            b'<meta name="description" content="Meta summary">'
            b'</head><body><main><p>Recovered body.</p></main>'
        )
        page_meta = extract_html_page(unclosed_before_meta_and_head_close, 'https://example.org/malformed-head')
        self.assertTrue(page_meta.is_decodable)
        self.assertEqual(page_meta.title, 'Unclosed Title')
        self.assertEqual(page_meta.excerpt, 'Meta summary')
        self.assertIn('Recovered body.', page_meta.extracted_text)

    def test_pre_decode_size_cap(self) -> None:
        # Oversized payload (> MAX_HTML_DECODE_BYTES) is safely truncated pre-decode
        oversized = (
            b'<html><head><title>Large</title></head><body><main><p>'
            + (b'A' * (MAX_HTML_DECODE_BYTES + 25_000))
            + b'</p></main></body></html>'
        )
        decoded = decode_html_bytes(oversized, headers={'Content-Type': 'text/html; charset=utf-8'})
        self.assertTrue(decoded.is_decodable)
        self.assertTrue(decoded.truncated)
        self.assertLessEqual(len(decoded.text), MAX_HTML_DECODE_BYTES)

    def test_canonical_url_validation_relative_conflict_and_cross_domain_rejection(self) -> None:
        # Relative canonical URL resolved + query tracking stripped
        rel_html = (
            '<html><head>'
            '<link rel="canonical" href="/en/reports/climate-2025?utm_source=x">'
            '<title>Climate Report</title></head><body><main><p>Body text.</p></main></body></html>'
        ).encode('utf-8')
        p_rel = extract_html_page(rel_html, 'https://www.worldbank.org/en/reports/climate-2025?page=1')
        self.assertEqual(p_rel.canonical_url, 'https://www.worldbank.org/en/reports/climate-2025')
        self.assertEqual(p_rel.canonical_url_status, 'accepted')
        self.assertEqual(p_rel.canonical_url_source, 'link_canonical')
        self.assertEqual(p_rel.fetched_url, 'https://www.worldbank.org/en/reports/climate-2025?page=1')

        # Duplicate identical canonical declarations still succeed
        dup_same_html = (
            '<html><head>'
            '<link rel="alternate canonical" href="https://www.worldbank.org/en/reports/same">'
            '<link rel="canonical" href="/en/reports/same?utm_medium=email">'
            '</head><body><main><p>Body</p></main></body></html>'
        ).encode('utf-8')
        p_dup = extract_html_page(dup_same_html, 'https://www.worldbank.org/en/reports/raw')
        self.assertEqual(p_dup.canonical_url, 'https://www.worldbank.org/en/reports/same')
        self.assertEqual(p_dup.canonical_url_status, 'accepted')

        # Conflicting same-domain canonical declarations rejected
        conflict_html = (
            '<html><head>'
            '<link rel="canonical" href="https://www.worldbank.org/a">'
            '<link rel="canonical" href="https://www.worldbank.org/b">'
            '</head><body><main><p>Body</p></main></body></html>'
        ).encode('utf-8')
        p_conf = extract_html_page(conflict_html, 'https://www.worldbank.org/raw')
        self.assertIsNone(p_conf.canonical_url)
        self.assertEqual(p_conf.canonical_url_status, 'rejected_conflicting')

        # Cross-domain canonical rejected
        cross_html = (
            '<html><head>'
            '<link rel="canonical" href="https://attacker.example/spoofed">'
            '</head><body><main><p>Body</p></main></body></html>'
        ).encode('utf-8')
        p_cross = extract_html_page(cross_html, 'https://www.worldbank.org/raw')
        self.assertIsNone(p_cross.canonical_url)
        self.assertEqual(p_cross.canonical_url_status, 'rejected_cross_domain')

        # Unsafe canonical (javascript:, private IP, credentials) rejected
        for bad_href in (
            'javascript:alert(1)',
            'http://127.0.0.1/internal',
            'https://user:pass@www.worldbank.org/secret',
        ):
            unsafe_html = f'<html><head><link rel="canonical" href="{bad_href}"></head><body><p>Body</p></body></html>'.encode('utf-8')
            p_unsafe = extract_html_page(unsafe_html, 'https://www.worldbank.org/raw')
            self.assertIsNone(p_unsafe.canonical_url)
            self.assertEqual(p_unsafe.canonical_url_status, 'rejected_unsafe')

    def test_author_extraction_rejects_org_publisher_and_generic_names_with_bounds(self) -> None:
        # JSON-LD mixed Organization (rejected) + two Person authors (accepted)
        jsonld_html = (
            '<html><head>'
            '<meta property="og:site_name" content="Daily Science Portal">'
            '<script type="application/ld+json">'
            + json.dumps({
                '@context': 'https://schema.org',
                '@type': 'ScholarlyArticle',
                'publisher': {'@type': 'Organization', 'name': 'Daily Science Portal'},
                'author': [
                    {'@type': 'Organization', 'name': 'Global Climate Institute'},
                    {'@type': 'Person', 'name': 'Dr. Amina Rahman'},
                    {'@type': 'Person', 'name': 'Prof. Tareq Hasan'},
                    {'@type': 'Person', 'name': 'Admin'},
                ],
            })
            + '</script></head><body><main><p>Research article text.</p></main></body></html>'
        ).encode('utf-8')
        p_jsonld = extract_html_page(jsonld_html, 'https://science.example.org/art-1')
        self.assertEqual(p_jsonld.authors, ['Dr. Amina Rahman', 'Prof. Tareq Hasan'])
        self.assertEqual(p_jsonld.author_source, 'json_ld')

        # Multi-tag citation_author bounded to MAX_AUTHORS_PER_DOC and filters generic/URLs
        meta_tags = '\n'.join(
            f'<meta name="citation_author" content="Researcher {i}">' for i in range(1, 15)
        )
        cit_html = (
            f'<html><head><meta name="citation_author" content="Staff">\n'
            f'<meta name="citation_author" content="https://example.org/profile">\n'
            f'<meta name="citation_author" content="Ministry of Health">\n'
            f'{meta_tags}</head><body><main><p>Paper content.</p></main></body></html>'
        ).encode('utf-8')
        p_cit = extract_html_page(cit_html, 'https://journal.example.org/paper')
        self.assertEqual(p_cit.author_source, 'citation_meta')
        self.assertEqual(len(p_cit.authors), MAX_AUTHORS_PER_DOC)
        self.assertEqual(p_cit.authors[0], 'Researcher 1')

        # Meta author falls back to HTML byline when meta contains only org/generic
        byline_html = (
            '<html><head><meta name="author" content="Editorial Desk">'
            '<meta property="article:author" content="https://social.example/page">'
            '</head><body><main>'
            '<span rel="author">By Farhana Kabir</span>'
            '<p>Article body here.</p></main></body></html>'
        ).encode('utf-8')
        p_by = extract_html_page(byline_html, 'https://news.example.org/story')
        self.assertEqual(p_by.authors, ['Farhana Kabir'])
        self.assertEqual(p_by.author_source, 'html_byline')

    def test_doi_extraction_normalization_and_invalid_rejection(self) -> None:
        self.assertEqual(
            normalize_and_validate_doi('https://doi.org/10.1016/J.JCLEPRO.2025.140001.'),
            '10.1016/j.jclepro.2025.140001',
        )
        self.assertEqual(
            normalize_and_validate_doi('doi: 10.1038/s41558-024-01999-z'),
            '10.1038/s41558-024-01999-z',
        )
        self.assertIsNone(normalize_and_validate_doi('ISBN-978-0-123456-47-2'))
        self.assertIsNone(normalize_and_validate_doi('10.12/too-short-registrant'))
        self.assertIsNone(normalize_and_validate_doi('10.1234/' + ('x' * 130)))

        # citation_doi + non-DOI dc.identifier ignored cleanly
        doi_html = (
            '<html><head>'
            '<meta name="dc.identifier" content="urn:issn:1234-5678">'
            '<meta name="citation_doi" content="https://dx.doi.org/10.1186/S12889-025-21000-1">'
            '</head><body><main><p>No scanning random prose 10.9999/fake.</p></main></body></html>'
        ).encode('utf-8')
        p_doi = extract_html_page(doi_html, 'https://bmc.example.org/article')
        self.assertEqual(p_doi.doi, '10.1186/s12889-025-21000-1')
        self.assertEqual(p_doi.doi_source, 'citation_meta')

        # JSON-LD DOI fallback
        jsonld_doi_html = (
            '<html><head><script type="application/ld+json">'
            + json.dumps({
                '@type': 'ScholarlyArticle',
                'identifier': {'@type': 'PropertyValue', 'propertyID': 'DOI', 'value': '10.1001/jama.2025.100'},
            })
            + '</script></head><body><main><p>Journal abstract.</p></main></body></html>'
        ).encode('utf-8')
        p_jdoi = extract_html_page(jsonld_doi_html, 'https://jama.example.org/art')
        self.assertEqual(p_jdoi.doi, '10.1001/jama.2025.100')
        self.assertEqual(p_jdoi.doi_source, 'json_ld')

        # Random prose DOI-like string with no metadata must NOT be extracted
        prose_only = b'<html><body><main><p>Reference: 10.5555/not-article-doi</p></main></body></html>'
        p_prose = extract_html_page(prose_only, 'https://example.org/blog')
        self.assertIsNone(p_prose.doi)
        self.assertIsNone(p_prose.doi_source)

    def test_publication_date_provenance_strictness(self) -> None:
        # dateModified + HTTP Last-Modified must NEVER become publication_date
        mod_only = (
            '<html><head>'
            '<meta property="article:modified_time" content="2026-01-15T12:00:00Z">'
            '<script type="application/ld+json">{"dateModified": "2026-01-15"}</script>'
            '</head><body><main><p>Undated policy memo.</p></main></body></html>'
        ).encode('utf-8')
        p_mod = extract_html_page(
            mod_only,
            'https://example.org/memo',
            headers={'Last-Modified': 'Thu, 15 Jan 2026 12:00:00 GMT'},
        )
        self.assertIsNone(p_mod.publication_date)
        self.assertIsNone(p_mod.publication_date_source)
        self.assertEqual(p_mod.resource_last_modified, 'Thu, 15 Jan 2026 12:00:00 GMT')

        # Implausible years (<1900 or far future) rejected
        bad_year = (
            '<html><head>'
            '<meta property="article:published_time" content="1850-05-01">'
            '<meta name="citation_publication_date" content="2099-01-01">'
            '</head><body><main><p>Invalid date metadata.</p></main></body></html>'
        ).encode('utf-8')
        p_bad = extract_html_page(bad_year, 'https://example.org/bad-year')
        self.assertIsNone(p_bad.publication_date)

        # Conflicting duplicate meta tag values remain null
        conflict_date = (
            '<html><head>'
            '<meta property="article:published_time" content="2024-03-01">'
            '<meta property="article:published_time" content="2025-07-01">'
            '</head><body><main><p>Ambiguous date tags.</p></main></body></html>'
        ).encode('utf-8')
        p_conf = extract_html_page(conflict_date, 'https://example.org/conf-date')
        self.assertIsNone(p_conf.publication_date)

    def test_engine_and_sqlite_preserve_fetched_url_canonical_authors_doi_and_reject_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / 'phase23b.sqlite3'
            storage = SqliteTemporaryStorageAdapter(str(db_path))
            storage.initialize()
            try:
                domain_id = storage.upsert_domain(
                    CrawlDomain(
                        domain='example.org',
                        display_name='Example Research Portal',
                        base_url='https://example.org',
                        category_hint='Academic & Scientific',
                        primary_language='bilingual',
                        crawl_delay_ms=500,
                    )
                )

                fetched_calls: list[str] = []

                def fake_fetch(url: str, _timeout: int) -> HttpResponseData:
                    fetched_calls.append(url)
                    if url.endswith('/robots.txt'):
                        return HttpResponseData(url, 404, {}, b'')
                    if url.endswith('/binary'):
                        return HttpResponseData(
                            url,
                            200,
                            {'content-type': 'application/pdf'},
                            b'%PDF-1.7\n%binary payload\n',
                        )
                    html = (
                        '<html><head>'
                        '<link rel="canonical" href="https://example.org/studies/solar-grid-2025">'
                        '<meta name="citation_doi" content="https://doi.org/10.5555/SOLAR.2025.1">'
                        '<meta name="citation_author" content="Dr. Nafisa Chowdhury">'
                        '<meta property="article:published_time" content="2025-05-12T00:00:00Z">'
                        '<title>বাংলাদেশ Solar Grid Study 2025</title>'
                        '</head><body><main>'
                        '<p>বাংলাদেশে সৌরবিদ্যুৎ গ্রিড উন্নয়ন ও নীতি গবেষণা প্রতিবেদন ২০২৫।</p>'
                        '</main></body></html>'
                    ).encode('utf-8')
                    return HttpResponseData(
                        url,
                        200,
                        {'content-type': 'text/html; charset=utf-8'},
                        html,
                    )

                crawler = VeriqBasicCrawler(
                    storage=storage,
                    fetcher=fake_fetch,
                    enforce_rate_limit=False,
                    max_workers=1,
                )
                # Ensure cross-domain canonical is never auto-fetched either: only seed URLs + robots.txt are fetched
                stats = crawler.crawl_urls(
                    [
                        'https://example.org/studies/solar-grid-2025?print=1',
                        'https://example.org/binary',
                    ],
                    max_documents=5,
                    follow_same_domain_links=False,
                )
                self.assertEqual(stats.documents_inserted, 1)
                self.assertEqual(stats.errors_count, 1)
                self.assertNotIn('https://example.org/studies/solar-grid-2025', fetched_calls)

                # Verify persisted SQLite row retains canonical_url separately from fetched_url, plus authors, doi, metadata_json
                conn = sqlite3.connect(str(db_path))
                conn.row_factory = sqlite3.Row
                row = conn.execute(
                    'SELECT canonical_url, fetched_url, doi, authors_json, metadata_json, publication_date, publication_date_source FROM documents'
                ).fetchone()
                conn.close()
                assert row is not None
                self.assertEqual(row['canonical_url'], 'https://example.org/studies/solar-grid-2025')
                self.assertEqual(row['fetched_url'], 'https://example.org/studies/solar-grid-2025?print=1')
                self.assertEqual(row['doi'], '10.5555/solar.2025.1')
                self.assertEqual(json.loads(row['authors_json']), ['Dr. Nafisa Chowdhury'])
                meta_obj = json.loads(row['metadata_json'])
                self.assertEqual(meta_obj['canonical_url_status'], 'accepted')
                self.assertEqual(meta_obj['doi_source'], 'citation_meta')
                self.assertEqual(row['publication_date'], '2025-05-12')
                self.assertEqual(row['publication_date_source'], 'meta_tag')

                # Verify FTS5 bilingual retrieval still returns the enriched document cleanly
                bn_hits = storage.search_documents('সৌরবিদ্যুৎ ২০২৫', limit=5)
                self.assertEqual(len(bn_hits), 1)
                self.assertEqual(bn_hits[0].canonical_url, 'https://example.org/studies/solar-grid-2025')

                # Pre-existing legacy SQLite DB migration test (without 2.3B columns)
                legacy_path = Path(tmpdir) / 'legacy_pre23b.sqlite3'
                lconn = sqlite3.connect(str(legacy_path))
                lconn.execute(
                    """
                    CREATE TABLE crawl_domains (
                      id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL UNIQUE,
                      display_name TEXT NOT NULL, base_url TEXT NOT NULL, category_hint TEXT NOT NULL,
                      primary_language TEXT NOT NULL DEFAULT 'en', is_enabled INTEGER NOT NULL DEFAULT 1,
                      crawl_delay_ms INTEGER NOT NULL DEFAULT 2000, max_pages_per_run INTEGER NOT NULL DEFAULT 100,
                      robots_checked_at TEXT, robots_allowed INTEGER NOT NULL DEFAULT 1,
                      copyright_policy TEXT NOT NULL DEFAULT 'excerpt_and_index_only',
                      authority_score INTEGER NOT NULL DEFAULT 50, notes TEXT,
                      created_at TEXT NOT NULL DEFAULT (datetime('now')),
                      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                    );
                    """
                )
                lconn.execute(
                    """
                    CREATE TABLE documents (
                      id TEXT PRIMARY KEY, domain_id INTEGER NOT NULL, crawl_url_id INTEGER,
                      canonical_url TEXT NOT NULL UNIQUE, url_hash TEXT NOT NULL UNIQUE, doi TEXT,
                      title_original TEXT NOT NULL, title_normalized TEXT NOT NULL, publisher TEXT,
                      domain TEXT NOT NULL, category_hint TEXT NOT NULL, language TEXT NOT NULL,
                      publication_date TEXT, publication_date_raw TEXT, publication_date_source TEXT,
                      excerpt TEXT NOT NULL DEFAULT '', extracted_text TEXT NOT NULL,
                      normalized_text TEXT NOT NULL, content_depth TEXT NOT NULL DEFAULT 'full_text',
                      content_format TEXT NOT NULL DEFAULT 'html_article', word_count INTEGER NOT NULL DEFAULT 0,
                      content_sha256 TEXT NOT NULL UNIQUE, simhash64 INTEGER,
                      authority_tier INTEGER NOT NULL DEFAULT 50, is_indexable INTEGER NOT NULL DEFAULT 1,
                      fetched_at TEXT NOT NULL DEFAULT (datetime('now')),
                      created_at TEXT NOT NULL DEFAULT (datetime('now')),
                      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
                    );
                    """
                )
                lconn.commit()
                lconn.close()

                migrated_storage = SqliteTemporaryStorageAdapter(str(legacy_path))
                migrated_storage.initialize()
                m_dom_id = migrated_storage.upsert_domain(
                    CrawlDomain(
                        domain='example.org',
                        display_name='Example',
                        base_url='https://example.org',
                        category_hint='Other Web Source',
                    )
                )
                migrated_storage.save_document(
                    CrawledDocument(
                        domain_id=m_dom_id,
                        canonical_url='https://example.org/migrated',
                        url_hash=sha256_hex('https://example.org/migrated'),
                        fetched_url='https://example.org/migrated?src=legacy',
                        doi='10.1000/test-1',
                        title_original='Migrated Doc',
                        title_normalized='migrated doc',
                        authors=['Dr. Karim'],
                        metadata_provenance={'encoding': 'utf-8'},
                        domain='example.org',
                        category_hint='Other Web Source',
                        language='en',
                        extracted_text='Migrated body content.',
                        normalized_text='migrated body content',
                        content_sha256=sha256_hex('migrated body content'),
                        word_count=3,
                    )
                )
                migrated_storage.close()
                _ = domain_id
            finally:
                storage.close()


if __name__ == '__main__':
    unittest.main()
