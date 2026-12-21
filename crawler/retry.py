from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import http.client
import random
import socket
import ssl
from typing import Mapping, Optional
import urllib.error

from crawler.security import classify_fetch_error

PERMANENT_ERROR_CODES = frozenset({
    'malformed_url',
    'disallowed_scheme',
    'embedded_credentials',
    'missing_host',
    'blocked_hostname',
    'blocked_ip_literal',
    'dns_resolved_private_ip',
    'invalid_resolved_ip',
    'disallowed_domain',
    'disallowed_redirect_domain',
    'robots_disallow',
    'noindex_directive',
    'TOO_MANY_REDIRECTS',
    'HTTP_REDIRECT_MISSING_LOCATION',
    'ssl_incomplete_cert_chain',
    'ssl_hostname_mismatch',
    'ssl_cert_expired',
    'ssl_cert_verify_failed',
    'ssl_error',
})

TRANSIENT_HTTP_STATUSES = frozenset({408, 429})


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso(offset_sec: float = 0.0, *, base: Optional[datetime] = None) -> str:
    dt = (base or utc_now()) + timedelta(seconds=offset_sec)
    return dt.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    max_attempts: int = 3
    base_delay_sec: float = 2.0
    max_delay_sec: float = 300.0
    min_delay_sec: float = 0.05
    jitter_ratio: float = 0.25

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise ValueError('max_attempts must be >= 1')
        if self.base_delay_sec <= 0:
            raise ValueError('base_delay_sec must be > 0')
        if self.max_delay_sec < self.base_delay_sec:
            raise ValueError('max_delay_sec must be >= base_delay_sec')
        if not (0.0 <= self.jitter_ratio <= 0.9):
            raise ValueError('jitter_ratio must be between 0.0 and 0.9')


@dataclass(frozen=True, slots=True)
class FailureClassification:
    retryable: bool
    category: str
    error_code: str
    terminal_status: str = 'failed'


def parse_retry_after_sec(headers: Optional[Mapping[str, str]]) -> Optional[float]:
    if not headers:
        return None
    raw = headers.get('retry-after') or headers.get('Retry-After')
    if not raw:
        return None
    cleaned = raw.strip()
    if cleaned.isdigit():
        return float(int(cleaned))
    return None


def classify_failure(
    *,
    exception: Optional[Exception] = None,
    http_status: Optional[int] = None,
    error_code: Optional[str] = None,
    headers: Optional[Mapping[str, str]] = None,
) -> FailureClassification:
    """
    Classify crawl failures strictly into transient (retry-eligible) vs permanent
    (non-retryable) categories without leaking raw secrets or stack traces.
    """
    if error_code:
        if error_code.startswith('SSRF_BLOCKED') or error_code == 'blocked_ssrf':
            return FailureClassification(
                retryable=False,
                category='permanent_ssrf',
                error_code=error_code[:120],
                terminal_status='blocked_ssrf',
            )
        if error_code in ('robots_disallow', 'noindex_directive'):
            return FailureClassification(
                retryable=False,
                category='permanent_robots',
                error_code=error_code,
                terminal_status='skipped_robots',
            )
        if error_code in ('disallowed_domain', 'disallowed_redirect_domain'):
            return FailureClassification(
                retryable=False,
                category='permanent_policy',
                error_code=error_code,
                terminal_status='skipped_policy',
            )
        if error_code in PERMANENT_ERROR_CODES:
            cat = 'permanent_ssl_error' if error_code.startswith('ssl_') else 'permanent_invalid_url'
            return FailureClassification(
                retryable=False,
                category=cat,
                error_code=error_code[:120],
                terminal_status='failed',
            )

    if http_status is not None:
        code_str = error_code or f'http_{http_status}'
        if http_status == 429:
            return FailureClassification(
                retryable=True,
                category='transient_rate_limit',
                error_code=code_str,
                terminal_status='failed',
            )
        if http_status == 408:
            return FailureClassification(
                retryable=True,
                category='transient_timeout',
                error_code=code_str,
                terminal_status='failed',
            )
        if 500 <= http_status < 600:
            return FailureClassification(
                retryable=True,
                category='transient_server_error',
                error_code=code_str,
                terminal_status='failed',
            )
        if 400 <= http_status < 500:
            return FailureClassification(
                retryable=False,
                category='permanent_http_client_error',
                error_code=code_str,
                terminal_status='failed',
            )
        return FailureClassification(
            retryable=False,
            category='permanent_http_unexpected_status',
            error_code=code_str,
            terminal_status='failed',
        )

    if exception is not None:
        diag = classify_fetch_error(exception)
        if diag.startswith('ssl_') or isinstance(exception, ssl.SSLError):
            return FailureClassification(
                retryable=False,
                category='permanent_ssl_error',
                error_code=diag,
                terminal_status='failed',
            )

        msg = str(exception)
        if msg.startswith('SSRF_BLOCKED'):
            return FailureClassification(
                retryable=False,
                category='permanent_ssrf',
                error_code=msg[:120],
                terminal_status='blocked_ssrf',
            )
        if isinstance(exception, ValueError):
            return FailureClassification(
                retryable=False,
                category='permanent_invalid_url',
                error_code=(msg or diag)[:120],
                terminal_status='failed',
            )

        reason = getattr(exception, 'reason', None)
        if isinstance(exception, (TimeoutError, socket.timeout)) or isinstance(
            reason, (TimeoutError, socket.timeout)
        ):
            return FailureClassification(
                retryable=True,
                category='transient_timeout',
                error_code='fetch_timeout',
                terminal_status='failed',
            )

        if isinstance(
            exception,
            (
                ConnectionError,
                urllib.error.URLError,
                http.client.HTTPException,
                OSError,
            ),
        ) or isinstance(reason, (ConnectionError, OSError)):
            return FailureClassification(
                retryable=True,
                category='transient_network',
                error_code=diag[:120],
                terminal_status='failed',
            )

        return FailureClassification(
            retryable=False,
            category='permanent_unexpected_error',
            error_code=diag[:120],
            terminal_status='failed',
        )

    return FailureClassification(
        retryable=False,
        category='permanent_unknown',
        error_code=(error_code or 'unknown_error')[:120],
        terminal_status='failed',
    )


def compute_backoff_delay_sec(
    attempt_number: int,
    policy: RetryPolicy,
    *,
    retry_after_sec: Optional[float] = None,
    rng: Optional[random.Random] = None,
) -> float:
    """
    Compute bounded exponential backoff with jitter:
      base * 2^(attempt - 1) +/- jitter_ratio, clamped to [min_delay_sec, max_delay_sec].
    Never returns 0 or negative values to prevent immediate retry loops.
    """
    exp = max(0, attempt_number - 1)
    raw = min(policy.max_delay_sec, policy.base_delay_sec * (2 ** exp))
    if retry_after_sec is not None and retry_after_sec > 0:
        raw = max(raw, min(policy.max_delay_sec, retry_after_sec))

    if policy.jitter_ratio > 0:
        rand_impl = rng or random
        low = raw * (1.0 - policy.jitter_ratio)
        high = raw * (1.0 + policy.jitter_ratio)
        jittered = rand_impl.uniform(low, high)
    else:
        jittered = raw

    floor_delay = min(policy.max_delay_sec, max(policy.min_delay_sec, 0.01))
    return round(min(policy.max_delay_sec, max(floor_delay, jittered)), 6)
