from __future__ import annotations

import ipaddress
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable, Mapping, Optional
from urllib.parse import urljoin, urlparse

USER_AGENT = 'VERIQ-Crawler/1.0 (+https://github.com/veriq)'

BLOCKED_HOSTNAMES = frozenset({
    'localhost',
    'localhost.localdomain',
    'ip6-localhost',
    'ip6-loopback',
    'metadata.google.internal',
    '0.0.0.0',
    '::',
    '::1',
})

BLOCKED_SUFFIXES = (
    '.localhost',
    '.local',
    '.internal',
    '.arpa',
    '.home.arpa',
)


@dataclass(slots=True)
class HttpResponseData:
    final_url: str
    status: int
    headers: dict[str, str]
    body: bytes


HttpFetcherFn = Callable[[str, int], HttpResponseData]


def _is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_disallowed_ip(ip.ipv4_mapped)
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_public_http_url(raw_url: str) -> tuple[bool, Optional[str]]:
    """Validate URL syntax, HTTP/HTTPS scheme, absence of credentials, and non-private hostname."""
    try:
        parsed = urlparse(raw_url.strip())
    except ValueError:
        return False, 'malformed_url'

    if parsed.scheme not in ('http', 'https'):
        return False, 'disallowed_scheme'
    if parsed.username or parsed.password:
        return False, 'embedded_credentials'

    host = (parsed.hostname or '').strip().lower().strip('[]')
    if not host:
        return False, 'missing_host'
    if host in BLOCKED_HOSTNAMES or any(host.endswith(suf) for suf in BLOCKED_SUFFIXES):
        return False, 'blocked_hostname'

    try:
        ip = ipaddress.ip_address(host)
        if _is_disallowed_ip(ip):
            return False, 'blocked_ip_literal'
    except ValueError:
        pass

    return True, None


def validate_dns_resolution(hostname: str, port: Optional[int] = None) -> tuple[bool, Optional[str]]:
    """Resolve hostname via DNS and verify every returned IP is strictly public."""
    clean_host = hostname.strip().lower().strip('[]')
    try:
        addr_info = socket.getaddrinfo(clean_host, port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return False, 'dns_resolution_failed'

    if not addr_info:
        return False, 'dns_empty'

    for _, _, _, _, sockaddr in addr_info:
        ip_str = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str.split('%', 1)[0])
        except ValueError:
            return False, 'invalid_resolved_ip'
        if _is_disallowed_ip(ip_obj):
            return False, 'dns_resolved_private_ip'

    return True, None


def validate_public_fetch_target(raw_url: str) -> tuple[bool, Optional[str]]:
    """Run both URL-level and DNS-level SSRF checks before initiating a network fetch."""
    ok, reason = validate_public_http_url(raw_url)
    if not ok:
        return False, reason
    parsed = urlparse(raw_url)
    assert parsed.hostname is not None
    default_port = 443 if parsed.scheme == 'https' else 80
    return validate_dns_resolution(parsed.hostname, parsed.port or default_port)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def safe_http_fetch(
    url: str,
    timeout_sec: int = 10,
    max_redirects: int = 4,
    max_bytes: int = 2_000_000,
) -> HttpResponseData:
    """
    Fetch a public HTTP/HTTPS URL while validating every redirect hop against
    both URL and DNS SSRF rules.
    """
    current_url = url
    opener = urllib.request.build_opener(_NoRedirectHandler())

    for _ in range(max_redirects + 1):
        allowed, reason = validate_public_fetch_target(current_url)
        if not allowed:
            raise ValueError(f'SSRF_BLOCKED:{reason}')

        req = urllib.request.Request(
            current_url,
            headers={
                'User-Agent': USER_AGENT,
                'Accept': 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5',
            },
            method='GET',
        )
        try:
            with opener.open(req, timeout=timeout_sec) as resp:
                headers = {k.lower(): v for k, v in resp.headers.items()}
                body = resp.read(max_bytes)
                return HttpResponseData(
                    final_url=current_url,
                    status=int(resp.status),
                    headers=headers,
                    body=body,
                )
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                location = exc.headers.get('Location') if exc.headers else None
                if not location:
                    raise ValueError('HTTP_REDIRECT_MISSING_LOCATION') from exc
                current_url = urljoin(current_url, location)
                continue
            headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            return HttpResponseData(
                final_url=current_url,
                status=int(exc.code),
                headers=headers,
                body=b'',
            )

    raise ValueError('TOO_MANY_REDIRECTS')


def has_noindex_directive(headers: Mapping[str, str], meta_robots: Optional[str]) -> bool:
    x_robots = (headers.get('x-robots-tag') or '').lower()
    meta_val = (meta_robots or '').lower()
    combined = f'{x_robots} {meta_val}'
    return 'noindex' in combined or 'none' in combined.split(',')


def classify_fetch_error(err: Exception) -> str:
    """Return a clean diagnostic error code for fetch exceptions without exposing secrets."""
    reason = getattr(err, 'reason', None)
    if isinstance(err, ssl.SSLCertVerificationError) or isinstance(reason, ssl.SSLCertVerificationError):
        ssl_err = err if isinstance(err, ssl.SSLCertVerificationError) else reason
        msg = str(ssl_err).lower()
        if 'unable to get local issuer certificate' in msg or 'unable to verify the first certificate' in msg:
            return 'ssl_incomplete_cert_chain'
        if 'hostname mismatch' in msg or 'ip address mismatch' in msg:
            return 'ssl_hostname_mismatch'
        if 'expired' in msg:
            return 'ssl_cert_expired'
        return 'ssl_cert_verify_failed'
    if isinstance(err, ssl.SSLError) or isinstance(reason, ssl.SSLError):
        return 'ssl_error'
    return type(err).__name__

