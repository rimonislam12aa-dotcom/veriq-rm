from __future__ import annotations

from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
import os
import random
import threading
import time
from typing import Callable, Iterable, Optional
from urllib.parse import urlparse
import uuid

from crawler.dedup import (
    canonicalize_url,
    compute_simhash64,
    hamming_distance_64,
    normalize_domain_host,
    sha256_hex,
)
from crawler.extractor import extract_html_page
from crawler.models import (
    MAX_PILOT_CONTENT_CHARS,
    MAX_PILOT_DOCUMENTS,
    CrawlDomain,
    CrawledDocument,
    CrawlRunStats,
    CrawlUrl,
)
from crawler.normalization import (
    count_words,
    detect_document_language,
    normalize_for_search,
)
from crawler.retry import (
    RetryPolicy,
    classify_failure,
    compute_backoff_delay_sec,
    parse_retry_after_sec,
    utc_now_iso,
)
from crawler.robots import RobotsPolicyChecker
from crawler.security import (
    HttpFetcherFn,
    has_noindex_directive,
    safe_http_fetch,
    validate_public_fetch_target,
    validate_public_http_url,
)
from crawler.storage.base import CrawlerStorageAdapter

SIMHASH_NEAR_DUP_THRESHOLD = 3
MAX_RECORDED_SKIPS = 200
MAX_BOUNDED_WORKERS = 4


def _record_skip(stats: CrawlRunStats, url: str, reason: str) -> None:
    stats.skipped_urls_count += 1
    if len(stats.skipped_urls) < MAX_RECORDED_SKIPS:
        stats.skipped_urls.append({'url': url, 'reason': reason})


class VeriqBasicCrawler:
    """
    Modular VERIQ crawler pipeline backed by a persistent URL frontier, bounded retry
    scheduling, atomic worker leases, and bounded concurrent execution:
      - curated domain allowlist
      - URL + DNS SSRF validation (initial + every redirect hop)
      - robots.txt + meta/X-Robots-Tag compliance
      - per-domain rate limiting (thread-safe across bounded workers)
      - Bangla/English normalization & 25,000-char pilot cap
      - URL hash, content SHA-256 & 64-bit SimHash deduplication
      - persistent frontier with lease recovery and bounded backoff retries
    """

    def __init__(
        self,
        storage: CrawlerStorageAdapter,
        fetcher: Optional[HttpFetcherFn] = None,
        simhash_threshold: int = SIMHASH_NEAR_DUP_THRESHOLD,
        enforce_rate_limit: bool = True,
        max_workers: int = 1,
        retry_policy: Optional[RetryPolicy] = None,
        lease_duration_sec: float = 60.0,
        worker_id: Optional[str] = None,
        jitter_rng: Optional[random.Random] = None,
        stop_event: Optional[threading.Event] = None,
    ) -> None:
        self.storage = storage
        self.fetcher: HttpFetcherFn = fetcher or (lambda url, timeout: safe_http_fetch(url, timeout_sec=timeout))
        self.robots = RobotsPolicyChecker(fetcher=self.fetcher)
        self.simhash_threshold = simhash_threshold
        self.enforce_rate_limit = enforce_rate_limit
        self.max_workers = max(1, min(MAX_BOUNDED_WORKERS, max_workers))
        self.retry_policy = retry_policy or RetryPolicy()
        self.lease_duration_sec = max(1.0, float(lease_duration_sec))
        self.worker_id = worker_id or f'worker-{os.getpid()}-{uuid.uuid4().hex[:8]}'
        self.jitter_rng = jitter_rng
        self.stop_event = stop_event or threading.Event()

    def register_domains(self, domains: Iterable[CrawlDomain]) -> dict[str, int]:
        domain_ids: dict[str, int] = {}
        for dom in domains:
            host = normalize_domain_host(dom.domain)
            domain_ids[host] = self.storage.upsert_domain(dom)
        return domain_ids

    def _seed_frontier(
        self,
        seed_urls: Iterable[str],
        stats: CrawlRunStats,
        job_id: Optional[str],
    ) -> set[str]:
        seen_seed_hashes: set[str] = set()
        to_enqueue: list[CrawlUrl] = []

        for raw_url in seed_urls:
            # 1. URL + DNS SSRF check before canonicalization/persistence
            allowed_net, ssrf_reason = validate_public_fetch_target(raw_url)
            if not allowed_net:
                stats.ssrf_blocked += 1
                stats.blocked_urls.append(raw_url)
                _record_skip(stats, raw_url, ssrf_reason or 'ssrf_blocked')
                parsed_bad = urlparse(raw_url)
                bad_host = normalize_domain_host(parsed_bad.hostname or '')
                bad_domain = self.storage.get_domain_by_host(bad_host) if bad_host else None
                if bad_domain and bad_domain.id is not None:
                    self.storage.record_url_state(
                        CrawlUrl(
                            domain_id=bad_domain.id,
                            canonical_url=raw_url,
                            url_hash=sha256_hex(raw_url),
                            discovered_from_url=None,
                            depth=0,
                            status='blocked_ssrf',
                            last_error_code=ssrf_reason,
                            error_category='permanent_ssrf',
                            job_id=job_id,
                        )
                    )
                continue

            canon_url = canonicalize_url(raw_url)
            url_hash = sha256_hex(canon_url)
            if url_hash in seen_seed_hashes:
                stats.duplicates_skipped += 1
                _record_skip(stats, canon_url, 'duplicate_url_in_run')
                continue
            seen_seed_hashes.add(url_hash)

            host = normalize_domain_host(urlparse(canon_url).hostname or '')
            domain_cfg = self.storage.get_domain_by_host(host)
            if domain_cfg is None or not domain_cfg.is_enabled or domain_cfg.id is None:
                stats.disallowed_domains_skipped += 1
                _record_skip(stats, canon_url, 'disallowed_domain')
                continue

            to_enqueue.append(
                CrawlUrl(
                    domain_id=domain_cfg.id,
                    canonical_url=canon_url,
                    url_hash=url_hash,
                    discovered_from_url=None,
                    depth=0,
                    status='pending',
                    job_id=job_id,
                )
            )

        if to_enqueue:
            res = self.storage.enqueue_frontier_urls(to_enqueue)
            if res['already_completed'] > 0:
                stats.duplicates_skipped += res['already_completed']
                _record_skip(stats, 'seed_batch', 'duplicate_url_fetched')
        return seen_seed_hashes

    def _schedule_retry_or_fail(
        self,
        item: CrawlUrl,
        *,
        exception: Optional[Exception] = None,
        http_status: Optional[int] = None,
        error_code: Optional[str] = None,
        headers: Optional[dict[str, str]] = None,
        content_type: Optional[str] = None,
    ) -> None:
        assert item.id is not None
        classification = classify_failure(
            exception=exception,
            http_status=http_status,
            error_code=error_code,
            headers=headers,
        )
        next_retry_iso: Optional[str] = None
        if classification.retryable and item.attempt_count < self.retry_policy.max_attempts:
            delay_sec = compute_backoff_delay_sec(
                item.attempt_count,
                self.retry_policy,
                retry_after_sec=parse_retry_after_sec(headers),
                rng=self.jitter_rng,
            )
            next_retry_iso = utc_now_iso(delay_sec)

        self.storage.fail_frontier_url(
            item.id,
            self.worker_id,
            retryable=classification.retryable,
            max_attempts=self.retry_policy.max_attempts,
            error_code=classification.error_code,
            error_category=classification.category,
            next_retry_at=next_retry_iso,
            http_status=http_status,
            content_type=content_type,
            terminal_status=classification.terminal_status,  # type: ignore[arg-type]
        )

    def _process_frontier_item(
        self,
        item: CrawlUrl,
        *,
        stats: CrawlRunStats,
        state_lock: threading.Lock,
        known_simhashes: list[tuple[str, int]],
        seen_frontier_hashes: set[str],
        processed_counter: list[int],
        last_success_holder: list[Optional[str]],
        max_depth: int,
        follow_same_domain_links: bool,
        timeout_sec: int,
        should_cancel: Optional[Callable[[], bool]],
        job_id: Optional[str],
    ) -> None:
        assert item.id is not None
        if self.stop_event.is_set() or (should_cancel is not None and should_cancel()):
            self.storage.release_frontier_lease(item.id, self.worker_id)
            return

        canon_url = item.canonical_url
        url_hash = item.url_hash

        if self.storage.is_url_fetched(url_hash):
            with state_lock:
                stats.duplicates_skipped += 1
                _record_skip(stats, canon_url, 'duplicate_url_fetched')
            self.storage.complete_frontier_url(
                item.id,
                self.worker_id,
                final_status='fetched',
                last_error_code='duplicate_url_fetched',
            )
            return

        # Re-validate SSRF & allowlist before fetching
        allowed_net, ssrf_reason = validate_public_fetch_target(canon_url)
        if not allowed_net:
            with state_lock:
                stats.ssrf_blocked += 1
                stats.blocked_urls.append(canon_url)
                _record_skip(stats, canon_url, ssrf_reason or 'ssrf_blocked')
            self.storage.fail_frontier_url(
                item.id,
                self.worker_id,
                retryable=False,
                max_attempts=self.retry_policy.max_attempts,
                error_code=ssrf_reason or 'ssrf_blocked',
                error_category='permanent_ssrf',
                terminal_status='blocked_ssrf',
            )
            return

        host = normalize_domain_host(urlparse(canon_url).hostname or '')
        domain_cfg = self.storage.get_domain_by_host(host)
        if domain_cfg is None or not domain_cfg.is_enabled or domain_cfg.id is None:
            with state_lock:
                stats.disallowed_domains_skipped += 1
                _record_skip(stats, canon_url, 'disallowed_domain')
            self.storage.fail_frontier_url(
                item.id,
                self.worker_id,
                retryable=False,
                max_attempts=self.retry_policy.max_attempts,
                error_code='disallowed_domain',
                error_category='permanent_policy',
                terminal_status='skipped_policy',
            )
            return

        # Robots.txt check
        robots_ok, robots_delay = self.robots.can_fetch(canon_url)
        if not robots_ok:
            with state_lock:
                stats.robots_skipped += 1
                _record_skip(stats, canon_url, 'robots_disallow')
            self.storage.fail_frontier_url(
                item.id,
                self.worker_id,
                retryable=False,
                max_attempts=self.retry_policy.max_attempts,
                error_code='robots_disallow',
                error_category='permanent_robots',
                terminal_status='skipped_robots',
            )
            return

        if self.enforce_rate_limit:
            self.robots.wait_for_rate_limit(host, domain_cfg.crawl_delay_ms, robots_delay)

        if self.stop_event.is_set() or (should_cancel is not None and should_cancel()):
            self.storage.release_frontier_lease(item.id, self.worker_id)
            return

        # Fetch public HTML safely
        try:
            resp = self.fetcher(canon_url, timeout_sec)
        except ValueError as sec_err:
            msg = str(sec_err)
            with state_lock:
                if msg.startswith('SSRF_BLOCKED'):
                    stats.ssrf_blocked += 1
                    stats.blocked_urls.append(canon_url)
                    _record_skip(stats, canon_url, msg[:120])
                else:
                    stats.errors_count += 1
            self._schedule_retry_or_fail(item, exception=sec_err, error_code=msg[:120])
            return
        except Exception as fetch_err:
            with state_lock:
                stats.errors_count += 1
            self._schedule_retry_or_fail(item, exception=fetch_err)
            return

        with state_lock:
            stats.pages_fetched += 1

        final_canon_url = canonicalize_url(resp.final_url or canon_url)
        final_url_hash = sha256_hex(final_canon_url)
        final_host = normalize_domain_host(urlparse(final_canon_url).hostname or '')
        final_domain_cfg = self.storage.get_domain_by_host(final_host)
        if final_domain_cfg is None or not final_domain_cfg.is_enabled or final_domain_cfg.id is None:
            with state_lock:
                stats.disallowed_domains_skipped += 1
                _record_skip(stats, final_canon_url, 'disallowed_redirect_domain')
            self.storage.fail_frontier_url(
                item.id,
                self.worker_id,
                retryable=False,
                max_attempts=self.retry_policy.max_attempts,
                error_code='disallowed_redirect_domain',
                error_category='permanent_policy',
                http_status=resp.status,
                terminal_status='skipped_policy',
            )
            return

        if final_url_hash != url_hash and self.storage.is_url_fetched(final_url_hash):
            with state_lock:
                stats.duplicates_skipped += 1
                _record_skip(stats, final_canon_url, 'duplicate_redirect_target')
            self.storage.complete_frontier_url(
                item.id,
                self.worker_id,
                final_status='fetched',
                http_status=resp.status,
                content_type=resp.headers.get('content-type'),
                last_error_code='duplicate_redirect_target',
            )
            return

        if resp.status < 200 or resp.status >= 300:
            with state_lock:
                stats.errors_count += 1
            self._schedule_retry_or_fail(
                item,
                http_status=resp.status,
                error_code=f'http_{resp.status}',
                headers=resp.headers,
                content_type=resp.headers.get('content-type'),
            )
            return

        extracted = extract_html_page(resp.body, final_canon_url, resp.headers)

        if not extracted.is_decodable:
            err_code = extracted.encoding_warning or 'undecodable_content'
            with state_lock:
                stats.errors_count += 1
                _record_skip(stats, final_canon_url, err_code)
            self.storage.fail_frontier_url(
                item.id,
                self.worker_id,
                retryable=False,
                max_attempts=self.retry_policy.max_attempts,
                error_code=err_code,
                error_category='permanent_invalid_content',
                http_status=resp.status,
                content_type=resp.headers.get('content-type'),
                terminal_status='failed',
            )
            return

        if has_noindex_directive(resp.headers, extracted.meta_robots):
            with state_lock:
                stats.robots_skipped += 1
                _record_skip(stats, final_canon_url, 'noindex_directive')
            self.storage.fail_frontier_url(
                item.id,
                self.worker_id,
                retryable=False,
                max_attempts=self.retry_policy.max_attempts,
                error_code='noindex_directive',
                error_category='permanent_robots',
                http_status=resp.status,
                content_type=resp.headers.get('content-type'),
                terminal_status='skipped_robots',
            )
            return

        # Bilingual normalization & exact/near deduplication
        title_norm = normalize_for_search(extracted.title) or extracted.title.lower()
        text_norm = (
            normalize_for_search(extracted.extracted_text)[:MAX_PILOT_CONTENT_CHARS]
            or title_norm
        )
        content_hash = sha256_hex(text_norm)
        simhash = compute_simhash64(text_norm)

        with state_lock:
            is_dup = self.storage.has_content_hash(content_hash) or any(
                hamming_distance_64(simhash, prev_sim) <= self.simhash_threshold
                for _, prev_sim in known_simhashes
            )
            if is_dup:
                stats.duplicates_skipped += 1
                _record_skip(stats, final_canon_url, 'duplicate_content')
                self.storage.complete_frontier_url(
                    item.id,
                    self.worker_id,
                    final_status='fetched',
                    http_status=resp.status,
                    content_type=resp.headers.get('content-type'),
                    last_error_code='duplicate_content',
                )
                return

            if not self.storage.renew_frontier_lease(
                item.id, self.worker_id, lease_sec=self.lease_duration_sec
            ):
                return

            url_row_id = item.id
            if final_url_hash != url_hash:
                if final_url_hash in seen_frontier_hashes and not self.storage.is_url_fetched(final_url_hash):
                    stats.duplicates_skipped += 1
                    _record_skip(stats, final_canon_url, 'duplicate_redirect_target')
                url_row_id = self.storage.record_url_state(
                    CrawlUrl(
                        domain_id=final_domain_cfg.id,
                        canonical_url=final_canon_url,
                        url_hash=final_url_hash,
                        discovered_from_url=item.discovered_from_url,
                        depth=item.depth,
                        status='fetched',
                        http_status=resp.status,
                        content_type=resp.headers.get('content-type'),
                        etag=resp.headers.get('etag'),
                        last_modified_header=resp.headers.get('last-modified'),
                        attempt_count=item.attempt_count,
                        retry_count=item.attempt_count,
                        job_id=job_id,
                    )
                )

            doc_canon_url = extracted.canonical_url or final_canon_url
            doc_url_hash = sha256_hex(doc_canon_url)
            provenance: dict[str, str] = {
                'canonical_url_status': extracted.canonical_url_status,
            }
            if extracted.canonical_url_source:
                provenance['canonical_url_source'] = extracted.canonical_url_source
            if extracted.author_source:
                provenance['author_source'] = extracted.author_source
            if extracted.doi_source:
                provenance['doi_source'] = extracted.doi_source
            if extracted.encoding_used:
                provenance['encoding'] = extracted.encoding_used
            if extracted.encoding_warning:
                provenance['encoding_warning'] = extracted.encoding_warning

            doc_lang = detect_document_language(f'{extracted.title} {extracted.extracted_text}')
            doc = CrawledDocument(
                domain_id=final_domain_cfg.id,
                crawl_url_id=url_row_id,
                canonical_url=doc_canon_url,
                url_hash=doc_url_hash,
                doi=extracted.doi,
                fetched_url=final_canon_url,
                title_original=extracted.title,
                title_normalized=title_norm,
                publisher=final_domain_cfg.display_name,
                authors=extracted.authors,
                metadata_provenance=provenance,
                domain=final_host,
                category_hint=final_domain_cfg.category_hint,
                language=doc_lang,
                publication_date=extracted.publication_date,
                publication_date_raw=extracted.publication_date_raw,
                publication_date_source=extracted.publication_date_source,
                excerpt=extracted.excerpt,
                extracted_text=extracted.extracted_text,
                normalized_text=text_norm,
                content_depth='full_text' if len(extracted.extracted_text) >= 180 else 'snippet',
                content_format='html_article',
                word_count=count_words(extracted.extracted_text),
                content_sha256=content_hash,
                simhash64=simhash,
                authority_tier=final_domain_cfg.authority_score,
                is_indexable=True,
            )

            doc_id, inserted_new = self.storage.save_document(doc)
            self.storage.complete_frontier_url(
                item.id,
                self.worker_id,
                final_status='fetched',
                http_status=resp.status,
                content_type=resp.headers.get('content-type'),
                etag=resp.headers.get('etag'),
                last_modified_header=resp.headers.get('last-modified'),
            )
            if inserted_new:
                stats.documents_inserted += 1
                known_simhashes.append((doc_id, simhash))
            else:
                stats.documents_updated += 1
            processed_counter[0] += 1
            last_success_holder[0] = utc_now_iso()

        if follow_same_domain_links and item.depth < max_depth:
            discovered_items: list[CrawlUrl] = []
            seen_child_hashes: set[str] = set()
            for link in extracted.discovered_links:
                ok_url, _ = validate_public_http_url(link)
                if not ok_url:
                    continue
                child_canon = canonicalize_url(link)
                link_host = normalize_domain_host(urlparse(child_canon).hostname or '')
                if link_host != final_host:
                    continue
                child_hash = sha256_hex(child_canon)
                if child_hash in seen_child_hashes:
                    continue
                seen_child_hashes.add(child_hash)
                discovered_items.append(
                    CrawlUrl(
                        domain_id=final_domain_cfg.id,
                        canonical_url=child_canon,
                        url_hash=child_hash,
                        discovered_from_url=final_canon_url,
                        depth=item.depth + 1,
                        status='pending',
                        job_id=job_id,
                    )
                )
            if discovered_items:
                with state_lock:
                    seen_frontier_hashes.update(seen_child_hashes)
                self.storage.enqueue_frontier_urls(discovered_items)

    def crawl_urls(
        self,
        seed_urls: Iterable[str],
        *,
        run_label: str = 'phase1-temp-pilot',
        max_documents: int = 100,
        max_depth: int = 1,
        follow_same_domain_links: bool = False,
        timeout_sec: int = 10,
        should_cancel: Optional[Callable[[], bool]] = None,
        max_runtime_sec: Optional[int] = None,
        max_workers: Optional[int] = None,
        job_id: Optional[str] = None,
        resume_frontier: bool = True,
    ) -> CrawlRunStats:
        bounded_limit = min(MAX_PILOT_DOCUMENTS, max(1, max_documents))
        effective_workers = max(
            1,
            min(
                MAX_BOUNDED_WORKERS,
                max_workers if max_workers is not None else self.max_workers,
            ),
        )
        run_id = self.storage.start_crawl_run(run_label, bounded_limit)
        stats = CrawlRunStats(run_id=run_id)
        known_simhashes = self.storage.get_recent_simhashes(limit=1000)

        run_status = 'completed'
        notes: Optional[str] = None
        processed_counter = [0]
        last_success_holder: list[Optional[str]] = [None]
        state_lock = threading.Lock()
        started_mono = time.monotonic()

        self.storage.upsert_worker_heartbeat(
            self.worker_id,
            pid=os.getpid(),
            status='running',
            active_tasks=0,
            max_concurrency=effective_workers,
        )

        try:
            self.storage.reclaim_expired_leases(max_attempts=self.retry_policy.max_attempts)
            seen_frontier_hashes = self._seed_frontier(seed_urls, stats, job_id)

            futures: dict[Future[None], tuple[CrawlUrl, float]] = {}
            stop_claiming = False

            with ThreadPoolExecutor(
                max_workers=effective_workers,
                thread_name_prefix='veriq-crawler',
            ) as executor:
                while True:
                    if self.stop_event.is_set() or (should_cancel is not None and should_cancel()):
                        stats.cancelled = True
                        run_status = 'aborted'
                        notes = 'cancelled_by_request'
                        stop_claiming = True
                    elif max_runtime_sec is not None and (time.monotonic() - started_mono) >= max_runtime_sec:
                        stats.timed_out = True
                        run_status = 'aborted'
                        notes = 'job_timeout'
                        stop_claiming = True

                    with state_lock:
                        processed_now = processed_counter[0]

                    if not stop_claiming and processed_now < bounded_limit:
                        slots = min(
                            effective_workers - len(futures),
                            bounded_limit - processed_now - len(futures),
                        )
                        if slots > 0:
                            claimed_batch = self.storage.claim_frontier_batch(
                                self.worker_id,
                                limit=slots,
                                lease_sec=self.lease_duration_sec,
                                max_attempts=self.retry_policy.max_attempts,
                                job_id=job_id,
                                include_global_pending=resume_frontier,
                            )
                            now_mono = time.monotonic()
                            for item in claimed_batch:
                                fut = executor.submit(
                                    self._process_frontier_item,
                                    item,
                                    stats=stats,
                                    state_lock=state_lock,
                                    known_simhashes=known_simhashes,
                                    seen_frontier_hashes=seen_frontier_hashes,
                                    processed_counter=processed_counter,
                                    last_success_holder=last_success_holder,
                                    max_depth=max_depth,
                                    follow_same_domain_links=follow_same_domain_links,
                                    timeout_sec=timeout_sec,
                                    should_cancel=should_cancel,
                                    job_id=job_id,
                                )
                                futures[fut] = (item, now_mono)

                    if not futures:
                        break

                    self.storage.upsert_worker_heartbeat(
                        self.worker_id,
                        pid=os.getpid(),
                        status='stopping' if stop_claiming else 'running',
                        active_tasks=len(futures),
                        max_concurrency=effective_workers,
                        last_successful_processing_at=last_success_holder[0],
                    )

                    done, _ = wait(futures.keys(), timeout=0.2, return_when=FIRST_COMPLETED)
                    for fut in done:
                        futures.pop(fut, None)
                        fut.result()

                    # Renew leases for long-running in-flight items when half the lease window elapses
                    now_mono = time.monotonic()
                    renew_threshold = max(0.5, self.lease_duration_sec * 0.4)
                    for active_fut, (active_item, last_renew_mono) in list(futures.items()):
                        if (now_mono - last_renew_mono) >= renew_threshold and active_item.id is not None:
                            self.storage.renew_frontier_lease(
                                active_item.id,
                                self.worker_id,
                                lease_sec=self.lease_duration_sec,
                            )
                            futures[active_fut] = (active_item, now_mono)

                    if stop_claiming and not futures:
                        break
        except Exception as err:
            run_status = 'failed'
            notes = type(err).__name__
            raise
        finally:
            self.storage.upsert_worker_heartbeat(
                self.worker_id,
                pid=os.getpid(),
                status='idle',
                active_tasks=0,
                max_concurrency=effective_workers,
                last_successful_processing_at=last_success_holder[0],
            )
            self.storage.finish_crawl_run(run_id, stats, status=run_status, notes=notes)

        return stats
