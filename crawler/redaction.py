from __future__ import annotations

import re
from typing import Any, Optional
from urllib.parse import unquote

SENSITIVE_KEY_NAMES = (
    r'api[_-]?key|apikey|client[_-]?secret|client[_-]?key|access[_-]?token|refresh[_-]?token|'
    r'id[_-]?token|auth[_-]?token|session[_-]?token|secret[_-]?key|private[_-]?key|key|token|'
    r'auth|authorization|secret|password|pass|passfile|pwd|jwt[_-]?secret|'
    r'admin[_-]?password[_-]?hash|sslpassword|sslkey|sslcert|credentials?|email|user|username|'
    r'endpoint|options|host|hostaddr|dbname|service|signature|sig'
)

URL_SENSITIVE_PARAM_KEYS = frozenset({
    'api_key',
    'apikey',
    'api-key',
    'client_secret',
    'client-secret',
    'client_key',
    'client-key',
    'access_token',
    'access-token',
    'refresh_token',
    'refresh-token',
    'id_token',
    'id-token',
    'auth_token',
    'auth-token',
    'session_token',
    'session-token',
    'secret_key',
    'secret-key',
    'private_key',
    'private-key',
    'key',
    'token',
    'auth',
    'authorization',
    'secret',
    'password',
    'pass',
    'passfile',
    'pwd',
    'jwt_secret',
    'jwt-secret',
    'admin_password_hash',
    'sslpassword',
    'sslkey',
    'sslcert',
    'credential',
    'credentials',
    'email',
    'user',
    'username',
    'endpoint',
    'options',
    'host',
    'hostaddr',
    'dbname',
    'service',
    'signature',
    'sig',
})

MAX_ENCODED_DECODE_PASSES = 2

# Pass 0: JS/V8 stack frames and Python tracebacks
JS_STACK_FRAME_LINE_RE = re.compile(
    r'^[ \t]*at[ \t]+(?:async[ \t]+)?(?:'
    r'(?:new[ \t]+)?(?:[A-Za-z0-9_$.<>\[\]]+(?:[ \t]+\[as[ \t]+[^\]]+\])?|\[as[ \t]+[^\]]+\])[ \t]+'
    r'\((?:(?:[^\r\n()]*\([^\r\n()]*\))*[^\r\n()]*:\d+(?::\d+)?|<anonymous>|native|index[ \t]+\d+)\)'
    r'|\((?:file://|node:|[A-Za-z]:\\|/)[^\r\n)]*:\d+(?::\d+)?\)'
    r'|(?:file://|node:|[A-Za-z]:\\|/|https?://)[^\r\n]*:\d+(?::\d+)?'
    r')[ \t]*$',
    re.MULTILINE,
)
JS_EMBEDDED_STACK_FRAME_RE = re.compile(
    r'[ \t]+at[ \t]+(?:async[ \t]+)?(?:'
    r'(?:new[ \t]+)?(?:[A-Za-z0-9_$.<>\[\]]+(?:[ \t]+\[as[ \t]+[^\]]+\])?|\[as[ \t]+[^\]]+\])[ \t]+'
    r'\((?:(?:[^\r\n()]*\([^\r\n()]*\))*[^\r\n()]*:\d+(?::\d+)?|<anonymous>|native|index[ \t]+\d+)\)'
    r'|\((?:file://|node:|[A-Za-z]:\\|/)[^\r\n)]*:\d+(?::\d+)?\)'
    r'|(?:file://|node:|[A-Za-z]:\\|/)[^\s)\r\n]*:\d+(?::\d+)?'
    r')'
)
PY_TRACEBACK_HEADER_RE = re.compile(
    r'^[ \t]*Traceback \(most recent call last\):[ \t]*$',
    re.MULTILINE,
)
PY_STACK_FRAME_LINE_RE = re.compile(
    r'^[ \t]*File[ \t]+"[^"\r\n]+",[ \t]+line[ \t]+\d+(?:,[ \t]+in[ \t]+[^\r\n]+)?[ \t]*$'
    r'(?:\r?\n[ \t]+[^\r\n]+)?',
    re.MULTILINE,
)

# Pass 1: PostgreSQL DSNs and credentialed / malformed / ambiguous URLs
PG_DSN_START_RE = re.compile(r'\b(?:postgresql|postgres)(?:\+[a-z0-9_.-]+)?://', re.IGNORECASE)
GENERIC_CRED_URL_RE = re.compile(
    r'\b[a-z][a-z0-9+.-]*://[^\s:@"\'<>\/]+:[^\s@"\'<>\/]*@[^\s"\'<>)]*',
    re.IGNORECASE,
)
GENERIC_EMPTY_USER_URL_RE = re.compile(
    r'\b[a-z][a-z0-9+.-]*://:[^\s@"\'<>\/]+@[^\s"\'<>)]*',
    re.IGNORECASE,
)
GENERIC_USER_ONLY_URL_RE = re.compile(
    r'\b[a-z][a-z0-9+.-]*://[^\s@"\'<>\/]+@[^\s"\'<>)]*',
    re.IGNORECASE,
)
URL_WITH_COLON_AUTH_RE = re.compile(
    r'\b([a-z][a-z0-9+.-]*://)([^\s"\'<>\/?#]+:[^\s"\'<>\/?#]*)([^\s"\'<>)]*)',
    re.IGNORECASE,
)
MALFORMED_SCHEME_CRED_URL_RE = re.compile(
    r'\b(?:https?|postgres(?:ql)?(?:\+[a-z0-9_.-]+)?|mysql|mariadb|redis|rediss|'
    r'mongodb(?:\+srv)?|amqps?|ftp|sftp|ws|wss):[^\s:@"\'<>\/]+:[^\s@"\'<>\/]*@[^\s"\'<>)]*',
    re.IGNORECASE,
)
SCHEME_RELATIVE_CRED_RE = re.compile(r'//[^@\s"\'<>\/]+@(?=[A-Za-z0-9.\[-]|$)')

ENCODED_URL_SINGLE_RE = re.compile(
    r'\b[a-z][a-z0-9+.-]*%3a%2f%2f[^\s"\'<>&#)]*',
    re.IGNORECASE,
)
ENCODED_URL_DOUBLE_RE = re.compile(
    r'\b[a-z][a-z0-9+.-]*(?:%3a%2f%2f|%253a%252f%252f)[^\s"\'<>&#)]*',
    re.IGNORECASE,
)
ENCODED_SENSITIVE_PARAM_SINGLE_RE = re.compile(
    r'(^|[?&;,#\s("\':{\[|]|%3f|%26|%23|%3b)((?:%5f|%2d|[a-z0-9_-])+)%3d'
    r'((?:(?!%26|%23|%3b|%20|%22|%27)[^\s"\'<>&#)])+)',
    re.IGNORECASE,
)
ENCODED_SENSITIVE_PARAM_DOUBLE_RE = re.compile(
    r'(^|[?&;,#\s("\':{\[|]|%3f|%26|%23|%3b|%253f|%2526|%2523|%253b)'
    r'((?:%5f|%2d|%255f|%252d|[a-z0-9_-])+)(?:%3d|%253d)'
    r'((?:(?!%26|%23|%3b|%20|%22|%27|%2526|%2523|%253b|%2520|%2522|%2527)[^\s"\'<>&#)])+)',
    re.IGNORECASE,
)

# Pass 2: Verifiers and password hashes
SCRAM_VERIFIER_RE = re.compile(r'SCRAM-SHA-256\$[^\s"\',)]*', re.IGNORECASE)
SCRYPT_HASH_RE = re.compile(r'scrypt\$[^\s"\',)]*', re.IGNORECASE)

# Pass 3: Auth headers, JWTs, API/platform tokens
BEARER_RE = re.compile(r'\bBearer\s+[A-Za-z0-9._~+/=-]+', re.IGNORECASE)
BASIC_AUTH_RE = re.compile(r'\bBasic\s+[A-Za-z0-9+/=._-]{6,}', re.IGNORECASE)
JWT_RE = re.compile(r'\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b')
KNOWN_TOKEN_RE = re.compile(
    r'\b(?:AIza[0-9A-Za-z_-]{20,}|sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}|'
    r'gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b'
)

# Pass 4: Conninfo/query params, YAML/header secrets, JSON secrets
SENSITIVE_PARAM_RE = re.compile(
    rf'(^|[?&;,#\s("\':\{{\[|])(?:{SENSITIVE_KEY_NAMES})[ \t]*=[ \t]*'
    r"(?:'(?:''|\\.|[^'\\]|\\$)*(?:'|$)|\"(?:\\.|[^\"\\]|\\$)*(?:\"|$)|(?:\\.|[^&#;\s\"')\]}])+)",
    re.IGNORECASE,
)
STRUCTURED_SECRET_KEYS = (
    r'password|passwd|pwd|secret|api[_-]?key|x-api-key|client[_-]?secret|'
    r'access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|jwt[_-]?secret|sslpassword'
)
YAML_HEADER_SECRET_RE = re.compile(
    rf'(^[ \t]*(?:-[ \t]+)?|[ \t]+\|[ \t]+|[;,{{][ \t]*)({STRUCTURED_SECRET_KEYS})[ \t]*:[ \t]*'
    r'(?!\[REDACTED\](?:$|\s|,|;|\}|\]))'
    r"(?:'(?:''|\\.|[^'\\]|\\$)*(?:'|$)|\"(?:\\.|[^\"\\]|\\$)*(?:\"|$)|[^\s,;}\]\r\n]+)",
    re.IGNORECASE | re.MULTILINE,
)
RAW_AUTH_HEADER_RE = re.compile(
    r'(^[ \t]*(?:-[ \t]+)?|[ \t]+\|[ \t]+|[;,{][ \t]*)(authorization)[ \t]*:[ \t]*'
    r'(?!\[REDACTED\](?:$|\s|,|;|\}|\]))'
    r'(?!(?:Bearer|Basic)[ \t]+\[REDACTED\])'
    r"(?:'(?:''|\\.|[^'\\]|\\$)*(?:'|$)|\"(?:\\.|[^\"\\]|\\$)*(?:\"|$)|(?:Token|Digest|ApiKey|Key)[ \t]+[^\s,;\r\n]+|[^\s,;}\]\r\n]+)",
    re.IGNORECASE | re.MULTILINE,
)
JSON_SECRET_KEY_OPENER_RE = re.compile(rf'"({SENSITIVE_KEY_NAMES})"\s*:\s*', re.IGNORECASE)

# Pass 5: Emails and local filesystem paths
EMAIL_RE = re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}')
FILESYSTEM_PATH_RE = re.compile(
    r'(?:file:///[A-Za-z]:/[^\s"\'`:,)]+|/app[/]applet/[^\s"\'`:,)]*|/home/[^\s"\'`:,)]+|'
    r'/Users/[^\s"\'`:,)]+|/root/[^\s"\'`:,)]+|[A-Za-z]:\\[^\s"\'`:,)]+)'
)

# Pass 6: Neon/cloud hosts, endpoints, bare network-error hosts
NEON_HOST_RE = re.compile(r'\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.neon\.tech(?::\d+)?\b', re.IGNORECASE)
NEON_ENDPOINT_RE = re.compile(r'\bep-[a-z0-9-]{4,}\b', re.IGNORECASE)
CLOUD_HOST_RE = re.compile(
    r'\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.'
    r'(?:onrender\.com|amazonaws\.com|database\.windows\.net|cloudsql\.goog|supabase\.co|railway\.app)(?::\d+)?\b',
    re.IGNORECASE,
)
NETWORK_ERROR_HOST_RE = re.compile(
    r'\b(ENOTFOUND|ECONNREFUSED|ETIMEDOUT|EAI_AGAIN|EHOSTUNREACH|ECONNRESET|'
    r'connecting to|for host|hostname|server)\s+([`\'"]?)'
    r'([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)'
    r'(?::(\d+))?\2',
    re.IGNORECASE,
)
PG_SAFE_SCHEMA_PREFIX_RE = re.compile(r'^(?:public|pg_catalog|information_schema)\.', re.IGNORECASE)
NUMERIC_VERSION_RE = re.compile(r'^\d+(?:\.\d+)+$')

# Pass 7: IPv6 and IPv4
IPV4_OCTET = r'(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)'
IPV4_ADDR = rf'{IPV4_OCTET}(?:\.{IPV4_OCTET}){{3}}'
IPV4_EXACT_RE = re.compile(rf'^{IPV4_ADDR}$')
DOTTED_HOST_RE = re.compile(
    r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$',
    re.IGNORECASE,
)
IPV6_BRACKETED_RE = re.compile(
    r'\[(?:[0-9a-fA-F]{0,4}:){2,7}(?:[0-9a-fA-F]{0,4}|(?:\d{1,3}\.){3}\d{1,3})'
    r'(?:%[A-Za-z0-9_.-]+)?\](?::\d+)?'
)
IPV6_BARE_RE = re.compile(
    r'(?<![A-Za-z0-9:\)\]])(?:'
    rf'(?:(?:[0-9a-fA-F]{{1,4}}:){{6}}|::(?:[fF]{{4}}(?::0{{1,4}})?:)?|(?:[0-9a-fA-F]{{1,4}}:){{1,5}}:(?:[0-9a-fA-F]{{1,4}}:){{0,4}}){IPV4_ADDR}(?::\d+)?'
    r'|(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}'
    r'|(?:[0-9a-fA-F]{1,4}:){1,6}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,5})?'
    r'|::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6}|/\d{1,3})'
    r')(?:%[A-Za-z0-9_.-]+)?(?![A-Za-z0-9:])(?!\.\d)'
)
IPV4_RE = re.compile(rf'\b{IPV4_ADDR}(?::\d+)?\b')

ASCII_CONTROL_RE = re.compile(r'[\r\n\t\x00-\x1f\x7f]')
SAFE_AUDIT_ACTOR_RE = re.compile(r'^[A-Za-z0-9._-]{1,64}$')
REDACTED_MARKER_RE = re.compile(r'\[(?:REDACTED(?:_[A-Z_]+)?|INTERNAL_PATH)\]')


def _safe_to_string(value: Any) -> str:
    if value is None:
        return ''
    if isinstance(value, str):
        return value
    try:
        return str(value)
    except Exception:
        return ''


def _strip_ascii_control_chars(value: str) -> str:
    return ASCII_CONTROL_RE.sub('', value).strip()


def _is_valid_port(port_str: str) -> bool:
    if not re.match(r'^[1-9]\d{0,4}$', port_str):
        return False
    return 1 <= int(port_str) <= 65535


def _is_unambiguous_host_port(authority: str) -> bool:
    if ':' not in authority:
        return True
    if authority.startswith('['):
        return True
    colon_idx = authority.find(':')
    if colon_idx != authority.rfind(':'):
        return False
    host = authority[:colon_idx]
    port = authority[colon_idx + 1:]
    host_is_unambiguous = (
        host.lower() == 'localhost'
        or bool(IPV4_EXACT_RE.match(host))
        or bool(DOTTED_HOST_RE.match(host))
    )
    if not host_is_unambiguous:
        return False
    return not port or _is_valid_port(port)


def _scan_quoted_segment(text: str, start_idx: int, quote_char: str) -> int:
    i = start_idx + 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '\\':
            i += 2
            continue
        if ch == quote_char:
            if quote_char == "'" and i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            return i + 1
        i += 1
    return n


def _redact_postgres_dsns(text: str) -> str:
    result: list[str] = []
    last_index = 0
    n = len(text)
    pos = 0

    while True:
        match = PG_DSN_START_RE.search(text, pos)
        if match is None:
            break
        start = match.start()
        after_scheme = match.end()
        wrapped_by_paren = start > 0 and text[start - 1] == '('

        i = after_scheme
        open_parens = 0
        saw_at = False
        saw_path_or_query = False

        while i < n:
            ch = text[i]
            if ch == '=' and i + 1 < n and text[i + 1] in ("'", '"'):
                saw_path_or_query = True
                i = _scan_quoted_segment(text, i + 1, text[i + 1])
                continue
            if ch in (' ', '\t', '\r', '\n', '"', "'", '<', '>'):
                break
            if ch == '(':
                open_parens += 1
                i += 1
                continue
            if ch == ')':
                if open_parens > 0:
                    open_parens -= 1
                    i += 1
                    continue
                has_at_ahead = False
                if not saw_path_or_query:
                    for j in range(i + 1, n):
                        look = text[j]
                        if look in (' ', '\t', '\r', '\n', '"', "'", '<', '>'):
                            break
                        if look == '@':
                            has_at_ahead = True
                            break
                if has_at_ahead or (not saw_at and not wrapped_by_paren):
                    i += 1
                    continue
                break
            if ch == '@':
                saw_at = True
            elif ch in ('/', '?', '#') and saw_at:
                saw_path_or_query = True
            i += 1

        result.append(text[last_index:start])
        result.append('[REDACTED_DSN]')
        last_index = i
        pos = i

    if last_index == 0:
        return text
    result.append(text[last_index:])
    return ''.join(result)


def _redact_json_secret_fields(text: str) -> str:
    result: list[str] = []
    last_index = 0
    n = len(text)
    pos = 0

    while True:
        match = JSON_SECRET_KEY_OPENER_RE.search(text, pos)
        if match is None:
            break
        start = match.start()
        key = match.group(1)
        val_start = match.end()
        end = val_start

        if val_start < n:
            first = text[val_start]
            if first in ('"', "'"):
                end = _scan_quoted_segment(text, val_start, first)
            elif first in ('{', '['):
                stack = ['}' if first == '{' else ']']
                i = val_start + 1
                while i < n and stack:
                    ch = text[i]
                    if ch in ('"', "'"):
                        i = _scan_quoted_segment(text, i, ch)
                        continue
                    if ch == '{':
                        stack.append('}')
                    elif ch == '[':
                        stack.append(']')
                    elif ch in ('}', ']') and stack[-1] == ch:
                        stack.pop()
                    i += 1
                end = i
            else:
                i = val_start
                while i < n and text[i] not in (',', '}', ']', ' ', '\t', '\r', '\n'):
                    i += 1
                end = i

        result.append(text[last_index:start])
        result.append(f'"{key}":"[REDACTED]"')
        last_index = end
        pos = end

    if last_index == 0:
        return text
    result.append(text[last_index:])
    return ''.join(result)


def _safe_decode_value(raw: str) -> Optional[str]:
    if '%' not in raw:
        return None
    try:
        decoded = unquote(raw)
        return decoded if decoded != raw else None
    except Exception:
        return None


def _decode_param_key_bounded(raw_key: str, max_passes: int) -> str:
    current = raw_key
    for _ in range(max_passes):
        nxt = _safe_decode_value(current)
        if nxt is None:
            break
        current = nxt
    return current.strip().lower()


def _safe_decode_param_key(raw_key: str) -> str:
    try:
        return unquote(raw_key).strip().lower()
    except Exception:
        return raw_key.strip().lower()


def _redact_percent_encoded_urls_and_params(text: str, max_passes: int) -> str:
    if max_passes <= 0 or '%' not in text:
        return text

    url_re = ENCODED_URL_DOUBLE_RE if max_passes >= 2 else ENCODED_URL_SINGLE_RE

    def _replace_url(m: re.Match[str]) -> str:
        encoded_url = m.group(0)
        decoded = _safe_decode_value(encoded_url)
        if decoded is None:
            return encoded_url
        redacted = _redact_sensitive_text_core(
            decoded,
            strip_stacks=False,
            max_encoded_passes=max_passes - 1,
        )
        return redacted if redacted != decoded else encoded_url

    out = url_re.sub(_replace_url, text)

    param_re = (
        ENCODED_SENSITIVE_PARAM_DOUBLE_RE
        if max_passes >= 2
        else ENCODED_SENSITIVE_PARAM_SINGLE_RE
    )

    def _replace_param(m: re.Match[str]) -> str:
        sep = m.group(1)
        raw_key = m.group(2)
        normalized_key = _decode_param_key_bounded(raw_key, max_passes)
        if normalized_key in URL_SENSITIVE_PARAM_KEYS:
            return f'{sep}[REDACTED_PARAM]'
        return m.group(0)

    return param_re.sub(_replace_param, out)


def _redact_host_and_ip_only(text: str) -> str:
    out = NEON_HOST_RE.sub('[REDACTED_HOST]', text)
    out = NEON_ENDPOINT_RE.sub('[REDACTED_ENDPOINT]', out)
    out = CLOUD_HOST_RE.sub('[REDACTED_HOST]', out)
    out = IPV6_BRACKETED_RE.sub('[REDACTED_IP]', out)
    out = IPV6_BARE_RE.sub('[REDACTED_IP]', out)
    out = IPV4_RE.sub('[REDACTED_IP]', out)
    return out


def strip_stack_traces(text: str) -> str:
    if not isinstance(text, str) or not text:
        return ''
    out = JS_STACK_FRAME_LINE_RE.sub('', text)
    out = JS_EMBEDDED_STACK_FRAME_RE.sub('', out)
    out = PY_TRACEBACK_HEADER_RE.sub('', out)
    out = PY_STACK_FRAME_LINE_RE.sub('', out)
    out = re.sub(r'[ \t]+\n', '\n', out)
    out = re.sub(r'\n{3,}', '\n\n', out)
    return out.rstrip('\n')


def _redact_sensitive_text_core(
    value: Any,
    *,
    strip_stacks: bool = True,
    max_length: Optional[int] = None,
    max_encoded_passes: int = MAX_ENCODED_DECODE_PASSES,
) -> str:
    out = _safe_to_string(value)
    if not out:
        return ''

    if strip_stacks:
        out = strip_stack_traces(out)

    # Pass 1: PostgreSQL DSNs and credentialed/ambiguous/malformed URLs
    out = _redact_postgres_dsns(out)
    out = GENERIC_CRED_URL_RE.sub('[REDACTED_URL_CREDS]', out)
    out = GENERIC_EMPTY_USER_URL_RE.sub('[REDACTED_URL_CREDS]', out)
    out = GENERIC_USER_ONLY_URL_RE.sub('[REDACTED_URL_CREDS]', out)

    def _replace_colon_auth(m: re.Match[str]) -> str:
        scheme, authority, rest = m.group(1), m.group(2), m.group(3)
        if '@' not in authority and authority.endswith(')'):
            trimmed_auth = authority.rstrip(')')
            trailing_parens = authority[len(trimmed_auth):]
            if _is_unambiguous_host_port(trimmed_auth):
                return f'{scheme}{trimmed_auth}{trailing_parens}{rest}'
        return m.group(0) if _is_unambiguous_host_port(authority) else '[REDACTED_URL_CREDS]'

    out = URL_WITH_COLON_AUTH_RE.sub(_replace_colon_auth, out)
    out = MALFORMED_SCHEME_CRED_URL_RE.sub('[REDACTED_URL_CREDS]', out)
    out = SCHEME_RELATIVE_CRED_RE.sub('//***@', out)

    # Pass 1b: Bounded percent-encoded URLs and sensitive query params
    bounded_passes = min(MAX_ENCODED_DECODE_PASSES, max(0, max_encoded_passes))
    if bounded_passes > 0 and '%' in out:
        out = _redact_percent_encoded_urls_and_params(out, bounded_passes)

    # Pass 2: Verifiers and password hashes
    out = SCRAM_VERIFIER_RE.sub('[REDACTED_SCRAM_VERIFIER]', out)
    out = SCRYPT_HASH_RE.sub('[REDACTED_HASH]', out)

    # Pass 3: Authorization headers, JWTs, and API tokens
    out = BEARER_RE.sub('Bearer [REDACTED]', out)
    out = BASIC_AUTH_RE.sub('Basic [REDACTED]', out)
    out = JWT_RE.sub('[REDACTED_JWT]', out)
    out = KNOWN_TOKEN_RE.sub('[REDACTED_KEY]', out)

    # Pass 4: Query/conninfo params, YAML/header secrets, JSON secrets
    out = SENSITIVE_PARAM_RE.sub(r'\1[REDACTED_PARAM]', out)
    out = YAML_HEADER_SECRET_RE.sub(r'\1\2: [REDACTED]', out)
    out = RAW_AUTH_HEADER_RE.sub(r'\1\2: [REDACTED]', out)
    out = _redact_json_secret_fields(out)

    # Pass 5: Emails and local filesystem paths
    out = EMAIL_RE.sub('[REDACTED_EMAIL]', out)
    out = FILESYSTEM_PATH_RE.sub('[INTERNAL_PATH]', out)

    # Pass 6: Cloud/Neon hosts, endpoint IDs, and bare network-error hosts
    out = NEON_HOST_RE.sub('[REDACTED_HOST]', out)
    out = NEON_ENDPOINT_RE.sub('[REDACTED_ENDPOINT]', out)
    out = CLOUD_HOST_RE.sub('[REDACTED_HOST]', out)

    def _replace_net_host(m: re.Match[str]) -> str:
        label, quote, host = m.group(1), m.group(2), m.group(3)
        port = m.group(4)
        if PG_SAFE_SCHEMA_PREFIX_RE.match(host) or NUMERIC_VERSION_RE.match(host):
            return m.group(0)
        port_suffix = f':{port}' if port else ''
        return f'{label} {quote}[REDACTED_HOST]{port_suffix}{quote}'

    out = NETWORK_ERROR_HOST_RE.sub(_replace_net_host, out)

    # Pass 7: IPv6 then IPv4
    out = IPV6_BRACKETED_RE.sub('[REDACTED_IP]', out)
    out = IPV6_BARE_RE.sub('[REDACTED_IP]', out)
    out = IPV4_RE.sub('[REDACTED_IP]', out)

    if max_length is not None and max_length > 0 and len(out) > max_length:
        return out[:max_length]
    return out


def redact_sensitive_text(
    value: Any,
    *,
    strip_stacks: bool = True,
    max_length: Optional[int] = None,
) -> str:
    try:
        return _redact_sensitive_text_core(
            value,
            strip_stacks=strip_stacks,
            max_length=max_length,
        )
    except Exception:
        return ''


def _redact_query_string_for_log(query: str) -> str:
    if not query:
        return ''
    segments: list[str] = []
    for segment in query.split('&'):
        if not segment:
            segments.append(segment)
            continue
        eq_idx = segment.find('=')
        if eq_idx == -1:
            segments.append(redact_sensitive_text(segment))
            continue
        raw_key = segment[:eq_idx]
        raw_value = segment[eq_idx + 1:]
        normalized_key = _safe_decode_param_key(raw_key)
        if normalized_key in URL_SENSITIVE_PARAM_KEYS:
            segments.append(f'{raw_key}=[REDACTED]')
            continue
        decoded_value = _safe_decode_value(raw_value)
        if decoded_value is not None:
            redacted_decoded = _redact_sensitive_text_core(
                decoded_value,
                strip_stacks=False,
                max_encoded_passes=MAX_ENCODED_DECODE_PASSES - 1,
            )
            if redacted_decoded != decoded_value:
                segments.append(f'{raw_key}={redacted_decoded}')
                continue
        redacted_raw = _redact_sensitive_text_core(
            raw_value,
            strip_stacks=False,
            max_encoded_passes=MAX_ENCODED_DECODE_PASSES,
        )
        segments.append(f'{raw_key}={redacted_raw}')
    return '&'.join(segments)


def redact_url_for_log(raw_url: Any) -> str:
    if not isinstance(raw_url, str):
        return ''
    try:
        trimmed = raw_url.strip()
        if not trimmed:
            return ''

        if re.match(r'^(?:postgresql|postgres)(?:\+[a-z0-9_.-]+)?://', trimmed, re.IGNORECASE):
            return '[REDACTED_DSN]'

        scheme_match = re.match(r'^([a-z][a-z0-9+.-]*://)', trimmed, re.IGNORECASE)
        is_protocol_relative = scheme_match is None and trimmed.startswith('//')
        is_relative_path = scheme_match is None and not is_protocol_relative and trimmed.startswith('/')

        if scheme_match is None and not is_protocol_relative and not is_relative_path:
            return redact_sensitive_text(trimmed)

        prefix = ''
        rest = trimmed

        if scheme_match is not None or is_protocol_relative:
            scheme = scheme_match.group(1) if scheme_match is not None else '//'
            after_scheme = trimmed[len(scheme):]
            extra_slashes = ''
            if after_scheme.startswith('/'):
                non_slash_match = re.search(r'[^/]', after_scheme)
                non_slash_idx = -1 if non_slash_match is None else non_slash_match.start()
                slash_prefix = after_scheme if non_slash_idx == -1 else after_scheme[:non_slash_idx]
                candidate_rest = '' if non_slash_idx == -1 else after_scheme[non_slash_idx:]
                cand_auth_match = re.search(r'[/?#]', candidate_rest)
                cand_auth = (
                    candidate_rest
                    if cand_auth_match is None
                    else candidate_rest[:cand_auth_match.start()]
                )
                if '@' in cand_auth:
                    extra_slashes = slash_prefix
                    after_scheme = candidate_rest

            auth_end_match = re.search(r'[/?#]', after_scheme)
            auth_end = len(after_scheme) if auth_end_match is None else auth_end_match.start()
            authority = after_scheme[:auth_end]
            rest = after_scheme[auth_end:]

            at_idx = authority.rfind('@')
            if at_idx != -1:
                authority = f'***@{authority[at_idx + 1:]}'
            elif not _is_unambiguous_host_port(authority):
                return '[REDACTED_URL_CREDS]'
            authority = _redact_host_and_ip_only(authority)
            prefix = f'{scheme}{extra_slashes}{authority}'

        fragment = ''
        hash_idx = rest.find('#')
        if hash_idx != -1:
            fragment = f'#{redact_sensitive_text(rest[hash_idx + 1:])}'
            rest = rest[:hash_idx]

        query = ''
        query_idx = rest.find('?')
        if query_idx != -1:
            query = f'?{_redact_query_string_for_log(rest[query_idx + 1:])}'
            rest = rest[:query_idx]

        safe_path = redact_sensitive_text(rest)
        return f'{prefix}{safe_path}{query}{fragment}'
    except Exception:
        return ''


def sanitize_audit_actor(raw_actor: Any) -> str:
    if not isinstance(raw_actor, str):
        return 'anonymous'
    try:
        cleaned = _strip_ascii_control_chars(raw_actor)
        if not cleaned:
            return 'anonymous'
        redacted = redact_sensitive_text(cleaned, max_length=64).strip()
        if not redacted:
            return 'anonymous'
        has_redacted_marker = bool(REDACTED_MARKER_RE.search(redacted))
        remainder = REDACTED_MARKER_RE.sub('', redacted).strip()
        if (
            (not has_redacted_marker and not SAFE_AUDIT_ACTOR_RE.match(redacted))
            or (
                has_redacted_marker
                and len(remainder) > 0
                and not SAFE_AUDIT_ACTOR_RE.match(remainder)
            )
        ):
            return 'anonymous'
        return redacted[:64]
    except Exception:
        return 'anonymous'


def sanitize_audit_target_id(
    raw_target: Any,
    target_type: Optional[str] = None,
) -> Optional[str]:
    if not isinstance(raw_target, str):
        return None
    try:
        cleaned = _strip_ascii_control_chars(raw_target)
        if not cleaned:
            return '/' if target_type == 'route' else None

        has_scheme = bool(re.match(r'^[a-z][a-z0-9+.-]*://', cleaned, re.IGNORECASE))
        looks_like_route_or_url = (
            target_type == 'route'
            or has_scheme
            or cleaned.startswith('/')
            or cleaned.startswith('?')
            or cleaned.startswith('#')
        )

        if not looks_like_route_or_url:
            redacted = redact_url_for_log(cleaned)
            return redacted[:256] if redacted else None

        q_or_f = re.search(r'[?#]', cleaned)
        base_only = cleaned if q_or_f is None else cleaned[:q_or_f.start()]
        if not base_only:
            return '/'

        redacted = redact_url_for_log(base_only)
        if not redacted:
            return '/' if target_type == 'route' else None

        if redacted.startswith('/') and not redacted.startswith('//'):
            redacted = re.sub(r'/{2,}', '/', redacted)
        elif redacted.startswith('///') and not re.match(r'^//[^/]*@', redacted):
            redacted = re.sub(r'^/+', '/', redacted)
            redacted = re.sub(r'/{2,}', '/', redacted)

        return redacted[:256]
    except Exception:
        return '/' if target_type == 'route' else None


def sanitize_audit_text_field(
    value: Any,
    *,
    max_length: int = 500,
    strip_control_chars: bool = False,
) -> Optional[str]:
    if value is None:
        return None
    try:
        raw = value if isinstance(value, str) else str(value)
    except Exception:
        return None
    if not raw:
        return None
    redacted = redact_sensitive_text(raw, max_length=max_length)
    if strip_control_chars:
        redacted = _strip_ascii_control_chars(redacted)
    return redacted[:max_length] if redacted else None
