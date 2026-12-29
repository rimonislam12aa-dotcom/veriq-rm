from __future__ import annotations

from dataclasses import dataclass
import os
import re
from typing import Any, Mapping, Optional
from urllib.parse import parse_qsl, unquote, urlparse

from crawler.redaction import redact_sensitive_text

DEFAULT_STORAGE_BACKEND = 'postgres'
DEFAULT_CRAWLER_DATA_DIR = 'data'
DEFAULT_SQLITE_FILENAME = 'veriq_crawler_temp.sqlite3'
DEFAULT_SQLITE_PATH = f'{DEFAULT_CRAWLER_DATA_DIR}/{DEFAULT_SQLITE_FILENAME}'

CRAWLER_DATABASE_URL_ENV = 'CRAWLER_DATABASE_URL'
CRAWLER_EXPECTED_DB_HOST_ENV = 'CRAWLER_EXPECTED_DB_HOST'
CRAWLER_EXPECTED_DB_USER_ENV = 'CRAWLER_EXPECTED_DB_USER'
CRAWLER_EXPECTED_PROJECT_ID_ENV = 'CRAWLER_EXPECTED_NEON_PROJECT_ID'
CRAWLER_EXPECTED_BRANCH_ID_ENV = 'CRAWLER_EXPECTED_NEON_BRANCH_ID'
CRAWLER_BLOCKED_DB_HOSTS_ENV = 'CRAWLER_BLOCKED_DB_HOSTS'

# Compatible fallback variable names matching the Neon TEST integration workflow
_FALLBACK_ALLOWED_HOST_ENV = 'VERIQ_EXPECTED_NEON_ALLOWED_HOST'
_FALLBACK_PROJECT_ID_ENV = 'VERIQ_EXPECTED_NEON_PROJECT_ID'
_FALLBACK_BRANCH_ID_ENV = 'VERIQ_EXPECTED_NEON_BRANCH_ID'
_FALLBACK_BLOCKED_HOSTS_ENV = 'VERIQ_EXPECTED_NEON_BLOCKED_HOSTS'

DEFAULT_CRAWLER_DB_ROLE = 'veriq_crawler_rw'
PRIVILEGED_DB_ROLES = frozenset({
    'neondb_owner',
    'postgres',
    'neon_superuser',
    'cloud_admin',
    'supabase_admin',
    'rdsadmin',
    'azure_pg_admin',
})

_PROD_HOST_TOKEN_RE = re.compile(r'(?:^|[.\-_])(prod|production)(?:$|[.\-_])', re.IGNORECASE)
_DNS_HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)'
    r'(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$'
)
_CONTROL_OR_SPACE_RE = re.compile(r'[\s\x00-\x1f\x7f]')
_FORBIDDEN_QUERY_PARAMS = frozenset({'host', 'hostaddr', 'service'})
_INSECURE_SSL_MODES = frozenset({'disable', 'allow', 'prefer', 'require', 'verify-ca', 'no-verify'})
_INSECURE_SSL_VALUES = frozenset({'false', '0', 'no', 'off', 'no-verify'})
_TRUTHY_COMPAT_VALUES = frozenset({'true', '1', 'yes'})
_LOOPBACK_HOSTS = frozenset({'127.0.0.1', 'localhost', '::1'})


class CrawlerDatabaseIsolationError(RuntimeError):
    """Raised when dedicated crawler PostgreSQL isolation checks fail closed."""

    def __init__(self, message: str) -> None:
        super().__init__(redact_sensitive_text(message)[:360])


@dataclass(frozen=True, slots=True)
class CrawlerDatabaseTarget:
    """Validated, credential-free crawler PostgreSQL target metadata."""

    hostname: str
    allowed_hostname: str
    database_name: str
    username: str
    expected_username: str
    expected_project_id: str
    expected_branch_id: str
    blocked_hosts: frozenset[str]


def _normalize_bare_hostname(raw: str, label: str) -> str:
    trimmed = raw.strip().lower()
    if not trimmed:
        raise CrawlerDatabaseIsolationError(f'BLOCKED: {label} is required and missing or empty.')
    if 'change_me' in trimmed:
        raise CrawlerDatabaseIsolationError(f'BLOCKED: {label} contains a placeholder value.')
    if _CONTROL_OR_SPACE_RE.search(trimmed):
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {label} must not contain whitespace or control chars.'
        )
    if any(ch in trimmed for ch in ('://', '/', '\\', '@', '?', '#', '*', ',')):
        raise CrawlerDatabaseIsolationError(f'BLOCKED: {label} must be a single bare hostname.')
    if trimmed.endswith('..'):
        raise CrawlerDatabaseIsolationError(f'BLOCKED: {label} is malformed.')
    normalized = trimmed[:-1] if trimmed.endswith('.') else trimmed
    if not _DNS_HOSTNAME_RE.match(normalized):
        raise CrawlerDatabaseIsolationError(f'BLOCKED: {label} is not a valid DNS hostname.')
    return normalized


def _get_env_with_fallback(
    env: Mapping[str, str],
    primary: str,
    fallback: str,
) -> tuple[str, str]:
    primary_val = (env.get(primary) or '').strip()
    if primary_val:
        return primary_val, primary
    fallback_val = (env.get(fallback) or '').strip()
    return fallback_val, primary if not fallback_val else fallback


def _parse_required_id(env: Mapping[str, str], primary: str, fallback: str) -> str:
    raw, label = _get_env_with_fallback(env, primary, fallback)
    if not raw:
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {primary} (or {fallback}) is required; hostname matching alone does not prove branch identity.'
        )
    if 'change_me' in raw.lower():
        raise CrawlerDatabaseIsolationError(f'BLOCKED: {label} contains a placeholder value.')
    if _CONTROL_OR_SPACE_RE.search(raw):
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {label} must not contain whitespace or control chars.'
        )
    return raw


def _parse_blocked_hosts(env: Mapping[str, str]) -> frozenset[str]:
    hosts: set[str] = set()
    for env_name in (CRAWLER_BLOCKED_DB_HOSTS_ENV, _FALLBACK_BLOCKED_HOSTS_ENV):
        raw = (env.get(env_name) or '').strip()
        if not raw:
            continue
        for part in raw.split(','):
            candidate = part.strip()
            if not candidate:
                raise CrawlerDatabaseIsolationError(
                    f'BLOCKED: {env_name} contains an empty host entry.'
                )
            hosts.add(_normalize_bare_hostname(candidate, env_name))
    return frozenset(hosts)


def _is_production_or_blocked_host(hostname: str, blocked_hosts: frozenset[str]) -> bool:
    return hostname in blocked_hosts or bool(_PROD_HOST_TOKEN_RE.search(hostname))


def resolve_postgres_dsn_from_env(env: Optional[Mapping[str, str]] = None) -> str:
    """
    Resolve the crawler PostgreSQL connection URI strictly from CRAWLER_DATABASE_URL.
    Never falls back to the main application's DATABASE_URL or ambient PG* variables.
    """
    source = os.environ if env is None else env
    return (source.get(CRAWLER_DATABASE_URL_ENV) or '').strip()


def validate_crawler_postgres_dsn(
    dsn: Optional[str],
    *,
    env: Optional[Mapping[str, str]] = None,
) -> CrawlerDatabaseTarget:
    """
    Validate pre-connect isolation constraints for CRAWLER_DATABASE_URL.
    Requires explicit host allowlist, explicit Neon project & branch IDs,
    strict TLS (sslmode=verify-full), and a non-privileged runtime role.
    Host-name validation alone does not prove Neon branch identity; callers
    must also execute verify_crawler_server_identity() after connecting.
    """
    source = os.environ if env is None else env

    raw_allowed_host, allowed_label = _get_env_with_fallback(
        source, CRAWLER_EXPECTED_DB_HOST_ENV, _FALLBACK_ALLOWED_HOST_ENV
    )
    allowed_hostname = _normalize_bare_hostname(raw_allowed_host, allowed_label)
    if allowed_hostname in _LOOPBACK_HOSTS:
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {allowed_label} must not be a loopback address.'
        )
    if not allowed_hostname.endswith('.neon.tech'):
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {allowed_label} must be a *.neon.tech endpoint.'
        )

    blocked_hosts = _parse_blocked_hosts(source)
    if _is_production_or_blocked_host(allowed_hostname, blocked_hosts):
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {allowed_label} is designated as Production or blocked.'
        )

    expected_project_id = _parse_required_id(
        source, CRAWLER_EXPECTED_PROJECT_ID_ENV, _FALLBACK_PROJECT_ID_ENV
    )
    expected_branch_id = _parse_required_id(
        source, CRAWLER_EXPECTED_BRANCH_ID_ENV, _FALLBACK_BRANCH_ID_ENV
    )

    expected_role = (
        (source.get(CRAWLER_EXPECTED_DB_USER_ENV) or DEFAULT_CRAWLER_DB_ROLE).strip()
        or DEFAULT_CRAWLER_DB_ROLE
    )
    if expected_role.lower() in PRIVILEGED_DB_ROLES:
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {CRAWLER_EXPECTED_DB_USER_ENV} must not be a privileged role ("{expected_role}").'
        )

    raw_dsn = (dsn or '').strip()
    if not raw_dsn or 'change_me' in raw_dsn.lower():
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} must be explicitly configured (no DATABASE_URL/PG* fallback).'
        )
    if _CONTROL_OR_SPACE_RE.search(raw_dsn):
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} contains whitespace or control chars.'
        )

    try:
        parsed = urlparse(raw_dsn)
    except Exception as exc:
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} could not be parsed.'
        ) from exc

    if parsed.scheme not in ('postgresql', 'postgres'):
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} must use postgresql:// or postgres:// scheme.'
        )

    hostname = _normalize_bare_hostname(
        (parsed.hostname or '').strip().lower(),
        f'{CRAWLER_DATABASE_URL_ENV}.hostname',
    )
    if hostname in _LOOPBACK_HOSTS:
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} cannot target loopback host.'
        )
    if not hostname.endswith('.neon.tech'):
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} hostname must be a *.neon.tech endpoint.'
        )
    if _is_production_or_blocked_host(hostname, blocked_hosts):
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} hostname is designated as Production or blocked.'
        )
    if hostname != allowed_hostname:
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} hostname does not match {allowed_label}.'
        )

    if not parsed.username:
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} must explicitly include a username.'
        )
    username = unquote(parsed.username).strip()
    if not username:
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} username is empty.'
        )
    if username.lower() in PRIVILEGED_DB_ROLES:
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} must not authenticate as privileged role "{username}".'
        )
    if username != expected_role:
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} must authenticate as "{expected_role}", got "{username}".'
        )

    ssl_modes: list[str] = []
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        lk = key.strip().lower()
        lv = value.strip().lower()
        if lk in _FORBIDDEN_QUERY_PARAMS:
            raise CrawlerDatabaseIsolationError(
                f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} must not contain "{lk}" query parameter.'
            )
        if lk == 'sslmode':
            ssl_modes.append(lv)
            if lv != 'verify-full':
                raise CrawlerDatabaseIsolationError(
                    f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} requires explicit sslmode=verify-full.'
                )
        if lk == 'ssl' and lv in _INSECURE_SSL_VALUES:
            raise CrawlerDatabaseIsolationError(
                f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} contains insecure ssl={lv!r} parameter.'
            )
        if lk == 'uselibpqcompat' and lv in _TRUTHY_COMPAT_VALUES:
            raise CrawlerDatabaseIsolationError(
                f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} must not enable uselibpqcompat.'
            )

    if not ssl_modes or any(m != 'verify-full' for m in ssl_modes):
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} must explicitly include sslmode=verify-full.'
        )

    db_name = unquote((parsed.path or '').lstrip('/')).strip()
    if not db_name or '/' in db_name or '\\' in db_name or _CONTROL_OR_SPACE_RE.search(db_name):
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: {CRAWLER_DATABASE_URL_ENV} contains a missing or invalid database name.'
        )

    ambient_sslmode = (source.get('PGSSLMODE') or '').strip().lower()
    if ambient_sslmode and ambient_sslmode in _INSECURE_SSL_MODES:
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: ambient PGSSLMODE={ambient_sslmode!r} is insecure; expected verify-full or unset.'
        )

    return CrawlerDatabaseTarget(
        hostname=hostname,
        allowed_hostname=allowed_hostname,
        database_name=db_name,
        username=username,
        expected_username=expected_role,
        expected_project_id=expected_project_id,
        expected_branch_id=expected_branch_id,
        blocked_hosts=blocked_hosts,
    )


def verify_crawler_server_identity(cur: Any, target: CrawlerDatabaseTarget) -> dict[str, Any]:
    """
    Verify server-reported database name, role, privilege flags, group membership,
    TLS status, Neon project ID, and Neon branch ID immediately after connecting.
    Fails closed when any server-side identity claim cannot be verified.
    """
    privileged_roles_list = sorted(PRIVILEGED_DB_ROLES)
    cur.execute(
        """
        SELECT
          current_database() AS db_name,
          current_user AS db_user,
          current_schema() AS schema_name,
          current_setting('server_version_num', true)::int AS server_version_num,
          current_setting('neon.project_id', true) AS neon_project_id,
          current_setting('neon.branch_id', true) AS neon_branch_id,
          s.ssl AS ssl_active,
          s.version AS ssl_version,
          r.rolcanlogin,
          r.rolsuper,
          r.rolcreatedb,
          r.rolcreaterole,
          r.rolreplication,
          r.rolbypassrls,
          r.rolinherit,
          EXISTS (
            SELECT 1
            FROM pg_roles pr
            WHERE pr.rolname = ANY(%s)
              AND pg_has_role(current_user, pr.oid, 'MEMBER')
          ) AS has_privileged_membership
        FROM pg_roles r
        LEFT JOIN pg_stat_ssl s ON s.pid = pg_backend_pid()
        WHERE r.rolname = current_user;
        """,
        (privileged_roles_list,),
    )
    row = cur.fetchone()
    if row is None:
        raise CrawlerDatabaseIsolationError(
            'BLOCKED: Unable to retrieve server identity and role attributes.'
        )

    db_name = str(row.get('db_name') or '').strip()
    db_user = str(row.get('db_user') or '').strip()
    schema_name = str(row.get('schema_name') or '').strip()
    version_num = int(row.get('server_version_num') or 0)
    project_id = str(row.get('neon_project_id') or '').strip()
    branch_id = str(row.get('neon_branch_id') or '').strip()
    ssl_active = bool(row.get('ssl_active'))

    if not db_user or db_user.lower() in PRIVILEGED_DB_ROLES:
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: Connected role "{db_user or "(empty)"}" is privileged or invalid.'
        )
    if db_user != target.expected_username:
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: Connected role "{db_user}" != expected "{target.expected_username}".'
        )
    if db_name != target.database_name:
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: Connected database "{db_name}" != expected "{target.database_name}".'
        )
    if schema_name != 'public':
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: Default schema "{schema_name or "(missing)"}" is not "public".'
        )
    if not ssl_active:
        raise CrawlerDatabaseIsolationError(
            'BLOCKED: Server reports TLS is NOT active (pg_stat_ssl.ssl=false).'
        )
    if not project_id:
        raise CrawlerDatabaseIsolationError(
            'BLOCKED: Server did not report neon.project_id (cannot verify branch isolation).'
        )
    if project_id != target.expected_project_id:
        raise CrawlerDatabaseIsolationError(
            'BLOCKED: Server neon.project_id does not match expected project ID.'
        )
    if not branch_id:
        raise CrawlerDatabaseIsolationError(
            'BLOCKED: Server did not report neon.branch_id (cannot verify branch isolation).'
        )
    if branch_id != target.expected_branch_id:
        raise CrawlerDatabaseIsolationError(
            'BLOCKED: Server neon.branch_id does not match expected branch ID.'
        )
    if version_num < 160000:
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: Unsupported PostgreSQL server_version_num={version_num} (expected >= 160000).'
        )
    if not bool(row.get('rolcanlogin')):
        raise CrawlerDatabaseIsolationError(f'BLOCKED: Role "{db_user}" does not have LOGIN.')
    if bool(row.get('has_privileged_membership')):
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: Role "{db_user}" is a member of a privileged administrative role.'
        )
    elevated = [
        name
        for name, flag in (
            ('SUPERUSER', bool(row.get('rolsuper'))),
            ('CREATEDB', bool(row.get('rolcreatedb'))),
            ('CREATEROLE', bool(row.get('rolcreaterole'))),
            ('REPLICATION', bool(row.get('rolreplication'))),
            ('BYPASSRLS', bool(row.get('rolbypassrls'))),
        )
        if flag
    ]
    if elevated:
        raise CrawlerDatabaseIsolationError(
            f'BLOCKED: Role "{db_user}" has elevated privilege(s): {",".join(elevated)}.'
        )

    return {
        'database_name': db_name,
        'current_user': db_user,
        'current_schema': schema_name,
        'server_version_num': version_num,
        'ssl_active': ssl_active,
        'ssl_version': str(row.get('ssl_version')) if row.get('ssl_version') else None,
        'project_verified': True,
        'branch_verified': True,
    }


@dataclass(frozen=True, slots=True)
class CrawlerConfig:
    """Crawler runtime storage configuration defaulting to isolated PostgreSQL."""

    storage_backend: str = DEFAULT_STORAGE_BACKEND
    sqlite_path: str = DEFAULT_SQLITE_PATH
    data_dir: str = DEFAULT_CRAWLER_DATA_DIR
    postgres_dsn: str = ''


def load_crawler_config() -> CrawlerConfig:
    """
    Resolve crawler settings defaulting strictly to PostgreSQL.
    Canonical variables:
      - VERIQ_STORAGE_BACKEND (defaults to 'postgres'; set 'sqlite' only for explicit local/offline runs)
      - CRAWLER_DATABASE_URL (dedicated crawler DSN; never falls back to DATABASE_URL or PG*)
      - CRAWLER_EXPECTED_DB_HOST / VERIQ_EXPECTED_NEON_ALLOWED_HOST
      - CRAWLER_EXPECTED_NEON_PROJECT_ID / VERIQ_EXPECTED_NEON_PROJECT_ID
      - CRAWLER_EXPECTED_NEON_BRANCH_ID / VERIQ_EXPECTED_NEON_BRANCH_ID
      - CRAWLER_BLOCKED_DB_HOSTS / VERIQ_EXPECTED_NEON_BLOCKED_HOSTS (optional)
      - CRAWLER_EXPECTED_DB_USER (defaults to veriq_crawler_rw)
      - CRAWLER_DATA_DIR / VERIQ_SQLITE_PATH (used only when VERIQ_STORAGE_BACKEND=sqlite)
    """
    backend = (
        os.environ.get('VERIQ_STORAGE_BACKEND')
        or DEFAULT_STORAGE_BACKEND
    ).strip().lower()

    data_dir = (
        os.environ.get('CRAWLER_DATA_DIR')
        or DEFAULT_CRAWLER_DATA_DIR
    ).strip() or DEFAULT_CRAWLER_DATA_DIR
    default_db_file = f'{data_dir.rstrip("/")}/{DEFAULT_SQLITE_FILENAME}'

    sqlite_path = (
        os.environ.get('VERIQ_SQLITE_PATH') or default_db_file
    ).strip() or default_db_file

    postgres_dsn = resolve_postgres_dsn_from_env()

    return CrawlerConfig(
        storage_backend=backend,
        sqlite_path=sqlite_path,
        data_dir=data_dir,
        postgres_dsn=postgres_dsn,
    )
