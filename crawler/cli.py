from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Optional

from crawler.engine import VeriqBasicCrawler
from crawler.security import HttpResponseData
from crawler.storage.factory import create_storage_adapter
from crawler.worker import load_seed_domains, run_crawl_job, serve_worker


def run_offline_smoke_test(sqlite_path: str = ':memory:') -> dict[str, object]:
    """Run an offline end-to-end crawler + temporary storage check with zero credentials."""
    mock_pages: dict[str, HttpResponseData] = {
        'https://bn.wikipedia.org/robots.txt': HttpResponseData(
            final_url='https://bn.wikipedia.org/robots.txt',
            status=200,
            headers={'content-type': 'text/plain'},
            body=b'User-agent: *\nAllow: /\n',
        ),
        'https://bn.wikipedia.org/wiki/solar-roadmap-2030': HttpResponseData(
            final_url='https://bn.wikipedia.org/wiki/solar-roadmap-2030',
            status=200,
            headers={'content-type': 'text/html; charset=utf-8'},
            body=(
                '<html lang="bn"><head>'
                '<title>বাংলাদেশ সৌরবিদ্যুৎ লক্ষ্যমাত্রা ২০৩০ — উইকিপিডিয়া</title>'
                '<meta property="article:published_time" content="2025-02-10T08:00:00Z">'
                '<meta name="description" content="নবায়নযোগ্য জ্বালানি ও ছাদে সৌরবিদ্যুৎ সম্প্রসারণ।">'
                '</head><body><article>'
                'বাংলাদেশ সরকার ২০৩০ সালের মধ্যে নবায়নযোগ্য জ্বালানি থেকে ৪০০০ মেগাওয়াট '
                'বিদ্যুৎ উৎপাদনের পরিকল্পনা গ্রহণ করেছে। স্রেডা এই লক্ষ্যে কাজ করছে।'
                '</article></body></html>'
            ).encode('utf-8'),
        ),
        'https://who.int/robots.txt': HttpResponseData(
            final_url='https://who.int/robots.txt',
            status=200,
            headers={'content-type': 'text/plain'},
            body=b'User-agent: *\nAllow: /\n',
        ),
        'https://who.int/news/air-quality-2025': HttpResponseData(
            final_url='https://who.int/news/air-quality-2025',
            status=200,
            headers={'content-type': 'text/html; charset=utf-8'},
            body=(
                '<html lang="en"><head>'
                '<title>WHO Urban Air Quality Assessment 2025</title>'
                '<meta name="pubdate" content="2025-03-01">'
                '</head><body><main>'
                'Ambient fine particulate matter exposure remains an important public health '
                'determinant across rapidly urbanizing South Asian cities.'
                '</main></body></html>'
            ).encode('utf-8'),
        ),
    }

    def offline_fetcher(url: str, _timeout: int) -> HttpResponseData:
        if url in mock_pages:
            return mock_pages[url]
        return HttpResponseData(final_url=url, status=404, headers={}, body=b'')

    storage = create_storage_adapter(backend='sqlite', sqlite_path=sqlite_path)
    try:
        storage.initialize()
        crawler = VeriqBasicCrawler(storage=storage, fetcher=offline_fetcher, enforce_rate_limit=False)
        crawler.register_domains(load_seed_domains())
        stats = crawler.crawl_urls(
            [
                'https://bn.wikipedia.org/wiki/solar-roadmap-2030?utm_source=test',
                'https://who.int/news/air-quality-2025',
                'https://sreda.gov.bd/',
                'http://127.0.0.1:8080/internal-admin',
            ],
            run_label='offline-smoke-test',
            max_documents=20,
        )
        bn_hits = storage.search_documents('সৌরবিদ্যুৎ 2030', limit=5)
        en_hits = storage.search_documents('particulate air quality', limit=5)
        return {
            'backend': storage.backend_name,
            'pages_fetched': stats.pages_fetched,
            'documents_inserted': stats.documents_inserted,
            'disallowed_domains_skipped': stats.disallowed_domains_skipped,
            'ssrf_blocked': stats.ssrf_blocked,
            'bn_hits': len(bn_hits),
            'en_hits': len(en_hits),
            'table_counts': storage.get_stats(),
        }
    finally:
        storage.close()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description='VERIQ Phase 1/2 Web Crawler CLI')
    sub = parser.add_subparsers(dest='command', required=True)

    smoke_p = sub.add_parser('smoke-test', help='Run offline temporary-storage crawler smoke test')
    smoke_p.add_argument('--sqlite-path', default=':memory:', help='SQLite file path or :memory:')

    crawl_p = sub.add_parser('crawl', help='Crawl allowed seed URLs into temporary SQLite storage')
    crawl_p.add_argument('urls', nargs='+', help='Public seed URLs matching crawler/seed_domains.json')
    crawl_p.add_argument('--max-docs', type=int, default=25)
    crawl_p.add_argument('--depth', type=int, default=0)
    crawl_p.add_argument('--follow-links', action='store_true')

    search_p = sub.add_parser('search', help='Search documents stored in the temporary adapter')
    search_p.add_argument('query')
    search_p.add_argument('--lang', choices=('bn', 'en', 'mixed'))
    search_p.add_argument('--limit', type=int, default=10)

    sub.add_parser('stats', help='Show row counts from the active storage adapter')

    job_p = sub.add_parser('run-job', help='Execute a queued crawl_jobs row by UUID')
    job_p.add_argument('--job-id', required=True, help='UUID of the queued crawl job')
    job_p.add_argument('--sqlite-path', default=None, help='Optional SQLite path override')

    srv_p = sub.add_parser('serve-worker', help='Start HMAC-authenticated HTTP worker service')
    srv_p.add_argument('--host', default='127.0.0.1')
    srv_p.add_argument('--port', type=int, default=8787)

    args = parser.parse_args(argv)

    if args.command == 'smoke-test':
        # Deterministic offline test without real DNS calls for mock hosts
        import crawler.security as sec

        orig_getaddrinfo = sec.socket.getaddrinfo

        def _safe_smoke_dns(host, port, *rest, **kwargs):
            if host in ('sreda.gov.bd', 'who.int', 'bn.wikipedia.org'):
                return [(sec.socket.AF_INET, sec.socket.SOCK_STREAM, 6, '', ('93.184.216.34', port or 443))]
            return orig_getaddrinfo(host, port, *rest, **kwargs)

        sec.socket.getaddrinfo = _safe_smoke_dns
        try:
            summary = run_offline_smoke_test(sqlite_path=args.sqlite_path)
        finally:
            sec.socket.getaddrinfo = orig_getaddrinfo
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0

    if args.command == 'run-job':
        result = run_crawl_job(args.job_id, sqlite_path=args.sqlite_path)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result.get('ok') or result.get('status') == 'cancelled' else 1

    if args.command == 'serve-worker':
        serve_worker(host=args.host, port=args.port)
        return 0

    storage = create_storage_adapter()
    try:
        storage.initialize()
        if args.command == 'crawl':
            crawler = VeriqBasicCrawler(storage=storage)
            crawler.register_domains(load_seed_domains())
            stats = crawler.crawl_urls(
                args.urls,
                max_documents=args.max_docs,
                max_depth=args.depth,
                follow_same_domain_links=args.follow_links,
            )
            print(json.dumps({
                'backend': storage.backend_name,
                'pages_fetched': stats.pages_fetched,
                'documents_inserted': stats.documents_inserted,
                'documents_updated': stats.documents_updated,
                'duplicates_skipped': stats.duplicates_skipped,
                'robots_skipped': stats.robots_skipped,
                'disallowed_domains_skipped': stats.disallowed_domains_skipped,
                'ssrf_blocked': stats.ssrf_blocked,
                'skipped_urls_count': stats.skipped_urls_count,
                'errors_count': stats.errors_count,
                'skipped_urls': stats.skipped_urls,
            }, indent=2))
        elif args.command == 'search':
            hits = storage.search_documents(args.query, limit=args.limit, language=args.lang)
            print(json.dumps([
                {
                    'title': h.title_original,
                    'url': h.canonical_url,
                    'language': h.language,
                    'publication_date': h.publication_date,
                    'content_depth': h.content_depth,
                    'excerpt': h.excerpt[:180],
                }
                for h in hits
            ], ensure_ascii=False, indent=2))
        elif args.command == 'stats':
            print(json.dumps({'backend': storage.backend_name, 'counts': storage.get_stats()}, indent=2))
        return 0
    finally:
        storage.close()


if __name__ == '__main__':
    raise SystemExit(main())
