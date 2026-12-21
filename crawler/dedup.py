from __future__ import annotations

import hashlib
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

TRACKING_QUERY_PARAMS = frozenset({
    'utm_source',
    'utm_medium',
    'utm_campaign',
    'utm_term',
    'utm_content',
    'fbclid',
    'gclid',
    'mc_cid',
    'mc_eid',
    'ref',
})


def normalize_domain_host(hostname: str) -> str:
    """Normalize a hostname for allowlist matching without mutating canonical URLs."""
    return (hostname or '').strip().lower().removeprefix('www.')


def canonicalize_url(raw_url: str) -> str:
    """Normalize HTTP/HTTPS URLs consistently for deduplication without blindly removing www."""
    parsed = urlparse(raw_url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or '').lower()
    port = parsed.port
    netloc = host
    if port and not ((scheme == 'http' and port == 80) or (scheme == 'https' and port == 443)):
        netloc = f'{host}:{port}'

    path = parsed.path or '/'
    if path != '/' and path.endswith('/'):
        path = path.rstrip('/')

    filtered_qs = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=False)
        if k.lower() not in TRACKING_QUERY_PARAMS
    ]
    filtered_qs.sort()
    query = urlencode(filtered_qs)
    return urlunparse((scheme, netloc, path, '', query, ''))


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def compute_simhash64(normalized_text: str) -> int:
    """Compute a deterministic signed 64-bit SimHash compatible with SQLite INTEGER and PostgreSQL BIGINT."""
    tokens = normalized_text.split()
    if not tokens:
        return 0

    weights = [0] * 64
    for tok in tokens:
        digest = hashlib.blake2b(tok.encode('utf-8'), digest_size=8).digest()
        h = int.from_bytes(digest, 'big', signed=False)
        for bit in range(64):
            if (h >> bit) & 1:
                weights[bit] += 1
            else:
                weights[bit] -= 1

    sim = 0
    for bit, score in enumerate(weights):
        if score >= 0:
            sim |= 1 << bit

    if sim >= (1 << 63):
        sim -= 1 << 64
    return sim


def hamming_distance_64(a: int, b: int) -> int:
    mask = (1 << 64) - 1
    return ((a ^ b) & mask).bit_count()
