from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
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


def resolve_and_validate_public_ips(
    hostname: str,
    port: Optional[int] = None,
) -> tuple[list[str], Optional[str]]:
    """
    Resolve hostname via DNS and verify EVERY returned IP is strictly public.
    Mixed public/private responses fail closed immediately.
    """
    clean_host = hostname.strip().lower().strip('[]')
    if not clean_host:
        return [], 'missing_host'
    if clean_host in BLOCKED_HOSTNAMES or any(clean_host.endswith(suf) for suf in BLOCKED_SUFFIXES):
        return [], 'blocked_hostname'

    try:
        literal_ip = ipaddress.ip_address(clean_host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if _is_disallowed_ip(literal_ip):
            return [], 'blocked_ip_literal'
        return [str(literal_ip)], None

    try:
        addr_info = socket.getaddrinfo(clean_host, port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return [], 'dns_resolution_failed'

    if not addr_info:
        return [], 'dns_empty'

    validated_ips: list[str] = []
    seen: set[str] = set()
    for _, _, _, _, sockaddr in addr_info:
        ip_str = sockaddr[0].split('%', 1)[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return [], 'invalid_resolved_ip'
        if _is_disallowed_ip(ip_obj):
            return [], 'dns_resolved_private_ip'
        normalized_ip = str(ip_obj)
        if normalized_ip not in seen:
            seen.add(normalized_ip)
            validated_ips.append(normalized_ip)

    if not validated_ips:
        return [], 'dns_empty'
    return validated_ips, None


def validate_dns_resolution(hostname: str, port: Optional[int] = None) -> tuple[bool, Optional[str]]:
    """Resolve hostname via DNS and verify every returned IP is strictly public."""
    ips, reason = resolve_and_validate_public_ips(hostname, port)
    if not ips:
        return False, reason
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


def _assert_pinned_ip_public(pinned_ip: str) -> str:
    try:
        ip_obj = ipaddress.ip_address(pinned_ip)
    except ValueError as exc:
        raise ValueError('SSRF_BLOCKED:invalid_pinned_ip') from exc
    if _is_disallowed_ip(ip_obj):
        raise ValueError('SSRF_BLOCKED:pinned_ip_disallowed')
    return str(ip_obj)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that dials a pre-validated IP literal without re-resolving DNS."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        pinned_ip: str,
        timeout: float,
    ) -> None:
        self._pinned_ip = _assert_pinned_ip_public(pinned_ip)
        super().__init__(host=host, port=port, timeout=timeout)

    def connect(self) -> None:
        pinned_ip = _assert_pinned_ip_public(self._pinned_ip)
        sock = socket.create_connection((pinned_ip, self.port), self.timeout, self.source_address)
        sock.settimeout(self.timeout)
        self.sock = sock


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """
    HTTPSConnection that dials a pre-validated IP literal while preserving strict
    TLS SNI and X.509 certificate hostname verification against the original hostname.
    """

    def __init__(
        self,
        host: str,
        port: int,
        *,
        pinned_ip: str,
        timeout: float,
        context: Optional[ssl.SSLContext] = None,
    ) -> None:
        self._pinned_ip = _assert_pinned_ip_public(pinned_ip)
        ssl_context = context if context is not None else ssl.create_default_context()
        if ssl_context.verify_mode != ssl.CERT_REQUIRED or not ssl_context.check_hostname:
            raise ValueError('TLS_VERIFICATION_REQUIRED')
        self._ssl_context = ssl_context
        super().__init__(host=host, port=port, timeout=timeout, context=ssl_context)

    def connect(self) -> None:
        pinned_ip = _assert_pinned_ip_public(self._pinned_ip)
        raw_sock = socket.create_connection(
            (pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )
        raw_sock.settimeout(self.timeout)
        try:
            self.sock = self._ssl_context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            try:
                raw_sock.close()
            finally:
                self.sock = None
            raise


def _format_host_header(hostname: str, scheme: str, port: int) -> str:
    default_port = 443 if scheme == 'https' else 80
    formatted_host = f'[{hostname}]' if ':' in hostname else hostname
    return formatted_host if port == default_port else f'{formatted_host}:{port}'


def _build_request_target(parsed) -> str:
    path = parsed.path or '/'
    if not path.startswith('/'):
        path = f'/{path}'
    if parsed.query:
        return f'{path}?{parsed.query}'
    return path


def safe_http_fetch(
    url: str,
    timeout_sec: int = 10,
    max_redirects: int = 4,
    max_bytes: int = 2_000_000,
) -> HttpResponseData:
    """
    Fetch a public HTTP/HTTPS URL with connection-time IP pinning to prevent
    DNS rebinding (TOCTOU). Every redirect hop is independently validated,
    resolved, and IP-pinned while preserving original Host header, TLS SNI,
    and strict X.509 hostname verification.
    """
    current_url = url
    ssl_context = ssl.create_default_context()
    timeout_val = max(1.0, float(timeout_sec))

    for _ in range(max_redirects + 1):
        ok, reason = validate_public_http_url(current_url)
        if not ok:
            raise ValueError(f'SSRF_BLOCKED:{reason}')

        parsed = urlparse(current_url.strip())
        assert parsed.hostname is not None
        hostname = parsed.hostname.strip().lower().strip('[]')
        default_port = 443 if parsed.scheme == 'https' else 80
        port = parsed.port or default_port

        validated_ips, dns_reason = resolve_and_validate_public_ips(hostname, port)
        if not validated_ips:
            raise ValueError(f'SSRF_BLOCKED:{dns_reason}')
        pinned_ip = _assert_pinned_ip_public(validated_ips[0])

        req_target = _build_request_target(parsed)
        req_headers = {
            'Host': _format_host_header(hostname, parsed.scheme, port),
            'User-Agent': USER_AGENT,
            'Accept': 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5',
            'Connection': 'close',
        }

        if parsed.scheme == 'https':
            conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
                hostname,
                port,
                pinned_ip=pinned_ip,
                timeout=timeout_val,
                context=ssl_context,
            )
        else:
            conn = _PinnedHTTPConnection(
                hostname,
                port,
                pinned_ip=pinned_ip,
                timeout=timeout_val,
            )

        try:
            conn.request('GET', req_target, headers=req_headers)
            resp = conn.getresponse()
            status = int(resp.status)
            headers = {k.lower(): v for k, v in resp.getheaders()}
            if status in (301, 302, 303, 307, 308):
                location = headers.get('location')
                if not location:
                    raise ValueError('HTTP_REDIRECT_MISSING_LOCATION')
                current_url = urljoin(current_url, location)
                continue
            body = resp.read(max_bytes) if status < 400 else b''
            return HttpResponseData(
                final_url=current_url,
                status=status,
                headers=headers,
                body=body,
            )
        finally:
            conn.close()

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
