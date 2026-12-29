from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Mapping, Optional
from urllib.parse import parse_qsl, unquote, urlparse

from crawler.redaction import redact_sensitive_text

TEST_DSN_ENV = 'VERIQ_CRAWLER_TEST_DSN'
FIXTURE_DSN_ENV = 'VERIQ_CRAWLER_TEST_FIXTURE_DSN'
EXPECTED_PROJECT_ID_ENV = 'VERIQ_EXPECTED_NEON_PROJECT_ID'
EXPECTED_BRANCH_ID_ENV = 'VERIQ_EXPECTED_NEON_BRANCH_ID'
EXPECTED_ALLOWED_HOST_ENV = 'VERIQ_EXPECTED_NEON_ALLOWED_HOST'
EXPECTED_BLOCKED_HOSTS_ENV = 'VERIQ_EXPECTED_NEON_BLOCKED_HOSTS'

REQUIRED_RUNTIME_ROLE = 'veriq_crawler_rw'
PRIVILEGED_ADMIN_ROLES = frozenset({
    'neondb_owner',
    'postgres',
    'neon_superuser',
    'cloud_admin',
    'supabase_admin',
    'rdsadmin',
    'azure_pg_admin',
})
FORBIDDEN_FIXTURE_ROLES = frozenset({
    'veriq_crawler_rw',
    'veriq_api_history',
    'veriq_api_ro',
    'veriq_backup_ro',
}) | PRIVILEGED_ADMIN_ROLES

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


class NeonTestGuardError(RuntimeError):
    """Raised when a remote Neon TEST-branch safety guard fails closed."""

    def __init__(self, message: str) -> None:
        super().__init__(redact_sensitive_text(message)[:360])


@dataclass(frozen=True)
class ValidatedNeonTestTarget:
    dsn_label: str
    hostname: str
    allowed_hostname: str
    database_name: str
    username: str
    expected_username: Optional[str]
    expected_project_id: str
    expected_branch_id: str
    blocked_hosts: frozenset[str]


@dataclass(frozen=True)
class VerifiedNeonIdentity:
    database_name: str
    current_user: str
    current_schema: str
    server_version_num: int
    neon_project_id: str
    neon_branch_id: str
    ssl_active: bool
    ssl_version: Optional[str]
    role_can_login: bool
    role_is_superuser: bool
    role_createdb: bool
    role_createrole: bool
    role_replication: bool
    role_bypassrls: bool
    role_inherit: bool


def normalize_bare_hostname(raw: str, label: str) -> str:
    trimmed = raw.strip().lower()
    if not trimmed:
        raise NeonTestGuardError(f'BLOCKED: {label} is missing or empty.')
    if 'change_me' in trimmed:
        raise NeonTestGuardError(f'BLOCKED: {label} contains a placeholder value.')
    if _CONTROL_OR_SPACE_RE.search(trimmed):
        raise NeonTestGuardError(f'BLOCKED: {label} must not contain whitespace or control chars.')
    if any(ch in trimmed for ch in ('://', '/', '\\', '@', '?', '#', '*', ',')):
        raise NeonTestGuardError(f'BLOCKED: {label} must be a single bare hostname.')
    if trimmed.endswith('..'):
        raise NeonTestGuardError(f'BLOCKED: {label} is malformed.')
    normalized = trimmed[:-1] if trimmed.endswith('.') else trimmed
    if not _DNS_HOSTNAME_RE.match(normalized):
        raise NeonTestGuardError(f'BLOCKED: {label} is not a valid DNS hostname.')
    return normalized


def _parse_required_id(env: Mapping[str, str], env_name: str) -> str:
    raw = (env.get(env_name) or '').strip()
    if not raw:
        raise NeonTestGuardError(f'BLOCKED: {env_name} is required and missing or empty.')
    if 'change_me' in raw.lower():
        raise NeonTestGuardError(f'BLOCKED: {env_name} contains a placeholder value.')
    if _CONTROL_OR_SPACE_RE.search(raw):
        raise NeonTestGuardError(f'BLOCKED: {env_name} must not contain whitespace or control chars.')
    return raw


def _parse_optional_blocked_hosts(env: Mapping[str, str]) -> frozenset[str]:
    raw = (env.get(EXPECTED_BLOCKED_HOSTS_ENV) or '').strip()
    if not raw:
        return frozenset()
    hosts: set[str] = set()
    for part in raw.split(','):
        candidate = part.strip()
        if not candidate:
            raise NeonTestGuardError(
                f'BLOCKED: {EXPECTED_BLOCKED_HOSTS_ENV} contains an empty host entry.'
            )
        hosts.add(normalize_bare_hostname(candidate, EXPECTED_BLOCKED_HOSTS_ENV))
    return frozenset(hosts)


def _is_production_or_blocked_host(hostname: str, blocked_hosts: frozenset[str]) -> bool:
    return hostname in blocked_hosts or bool(_PROD_HOST_TOKEN_RE.search(hostname))


def validate_remote_neon_test_target(
    *,
    dsn: Optional[str],
    dsn_label: str = TEST_DSN_ENV,
    env: Mapping[str, str],
    expected_username: Optional[str] = REQUIRED_RUNTIME_ROLE,
    forbidden_usernames: frozenset[str] = frozenset(),
) -> ValidatedNeonTestTarget:
    """
    Validate all remote Neon TEST-branch pre-connect safety checks BEFORE opening
    any socket or database connection. Never falls back to DATABASE_URL or PG*.
    """
    allowed_hostname = normalize_bare_hostname(
        env.get(EXPECTED_ALLOWED_HOST_ENV) or '',
        EXPECTED_ALLOWED_HOST_ENV,
    )
    if allowed_hostname in _LOOPBACK_HOSTS:
        raise NeonTestGuardError(
            f'BLOCKED: {EXPECTED_ALLOWED_HOST_ENV} must be a remote Neon host (loopback forbidden).'
        )
    if not allowed_hostname.endswith('.neon.tech'):
        raise NeonTestGuardError(
            f'BLOCKED: {EXPECTED_ALLOWED_HOST_ENV} must be a *.neon.tech endpoint.'
        )

    blocked_hosts = _parse_optional_blocked_hosts(env)
    expected_project_id = _parse_required_id(env, EXPECTED_PROJECT_ID_ENV)
    expected_branch_id = _parse_required_id(env, EXPECTED_BRANCH_ID_ENV)

    if _is_production_or_blocked_host(allowed_hostname, blocked_hosts):
        raise NeonTestGuardError(
            f'BLOCKED: {EXPECTED_ALLOWED_HOST_ENV} is designated as Production or blocked.'
        )

    raw_dsn = (dsn or '').strip()
    if not raw_dsn or 'change_me' in raw_dsn.lower():
        raise NeonTestGuardError(
            f'BLOCKED: {dsn_label} must be explicitly configured (no DATABASE_URL/PG* fallback).'
        )
    if _CONTROL_OR_SPACE_RE.search(raw_dsn):
        raise NeonTestGuardError(f'BLOCKED: {dsn_label} contains whitespace or control chars.')

    try:
        parsed = urlparse(raw_dsn)
    except Exception as exc:
        raise NeonTestGuardError(f'BLOCKED: {dsn_label} could not be parsed.') from exc

    if parsed.scheme not in ('postgresql', 'postgres'):
        raise NeonTestGuardError(
            f'BLOCKED: {dsn_label} must use postgresql:// or postgres:// scheme.'
        )

    raw_host = (parsed.hostname or '').strip().lower()
    hostname = normalize_bare_hostname(raw_host, f'{dsn_label}.hostname')
    if hostname in _LOOPBACK_HOSTS:
        raise NeonTestGuardError(
            f'BLOCKED: {dsn_label} cannot target loopback host in remote Neon verification.'
        )
    if not hostname.endswith('.neon.tech'):
        raise NeonTestGuardError(
            f'BLOCKED: {dsn_label} hostname must be a *.neon.tech endpoint.'
        )
    if _is_production_or_blocked_host(hostname, blocked_hosts):
        raise NeonTestGuardError(
            f'BLOCKED: {dsn_label} hostname is designated as Production or blocked.'
        )
    if hostname != allowed_hostname:
        raise NeonTestGuardError(
            f'BLOCKED: {dsn_label} hostname does not match {EXPECTED_ALLOWED_HOST_ENV}.'
        )

    if not parsed.username:
        raise NeonTestGuardError(f'BLOCKED: {dsn_label} must explicitly include a username.')
    username = unquote(parsed.username).strip()
    if not username:
        raise NeonTestGuardError(f'BLOCKED: {dsn_label} username is empty.')
    username_lower = username.lower()
    if username_lower in PRIVILEGED_ADMIN_ROLES:
        raise NeonTestGuardError(
            f'BLOCKED: {dsn_label} must not authenticate as privileged role "{username}".'
        )
    if username_lower in {u.lower() for u in forbidden_usernames}:
        raise NeonTestGuardError(
            f'BLOCKED: {dsn_label} must not authenticate as forbidden role "{username}".'
        )
    if expected_username and username != expected_username:
        raise NeonTestGuardError(
            f'BLOCKED: {dsn_label} must authenticate as "{expected_username}", got "{username}".'
        )

    # Strict query parameter checks — reject host overrides and require explicit sslmode=verify-full
    ssl_modes: list[str] = []
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        lk = key.strip().lower()
        lv = value.strip().lower()
        if lk in _FORBIDDEN_QUERY_PARAMS:
            raise NeonTestGuardError(
                f'BLOCKED: {dsn_label} must not contain "{lk}" query parameter.'
            )
        if lk == 'sslmode':
            ssl_modes.append(lv)
            if lv != 'verify-full':
                raise NeonTestGuardError(
                    f'BLOCKED: {dsn_label} requires explicit sslmode=verify-full.'
                )
        if lk == 'ssl' and lv in _INSECURE_SSL_VALUES:
            raise NeonTestGuardError(
                f'BLOCKED: {dsn_label} contains insecure ssl={lv!r} parameter.'
            )
        if lk == 'uselibpqcompat' and lv in _TRUTHY_COMPAT_VALUES:
            raise NeonTestGuardError(
                f'BLOCKED: {dsn_label} must not enable uselibpqcompat.'
            )

    if not ssl_modes or any(m != 'verify-full' for m in ssl_modes):
        raise NeonTestGuardError(
            f'BLOCKED: {dsn_label} must explicitly include sslmode=verify-full.'
        )

    raw_db = (parsed.path or '').lstrip('/')
    db_name = unquote(raw_db).strip()
    if not db_name or '/' in db_name or '\\' in db_name or _CONTROL_OR_SPACE_RE.search(db_name):
        raise NeonTestGuardError(f'BLOCKED: {dsn_label} contains a missing or invalid database name.')

    # Reject unsafe ambient PGSSLMODE overrides
    ambient_sslmode = (env.get('PGSSLMODE') or '').strip().lower()
    if ambient_sslmode and ambient_sslmode in _INSECURE_SSL_MODES:
        raise NeonTestGuardError(
            f'BLOCKED: ambient PGSSLMODE={ambient_sslmode!r} is insecure; expected verify-full or unset.'
        )

    return ValidatedNeonTestTarget(
        dsn_label=dsn_label,
        hostname=hostname,
        allowed_hostname=allowed_hostname,
        database_name=db_name,
        username=username,
        expected_username=expected_username,
        expected_project_id=expected_project_id,
        expected_branch_id=expected_branch_id,
        blocked_hosts=blocked_hosts,
    )


def verify_server_identity(
    cur: Any,
    target: ValidatedNeonTestTarget,
    *,
    require_non_superuser: bool = True,
    forbidden_usernames: frozenset[str] = frozenset(),
) -> VerifiedNeonIdentity:
    """
    Verify server-reported database identity, TLS state, Neon project/branch IDs,
    and role attributes immediately after connecting and BEFORE any write.
    """
    privileged_roles_list = tuple(sorted(PRIVILEGED_ADMIN_ROLES))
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
        (list(privileged_roles_list),),
    )
    row = cur.fetchone()
    if row is None:
        raise NeonTestGuardError('BLOCKED: Unable to retrieve server identity and role attributes.')

    db_name = str(row.get('db_name') or '').strip()
    db_user = str(row.get('db_user') or '').strip()
    schema_name = str(row.get('schema_name') or '').strip()
    version_num = int(row.get('server_version_num') or 0)
    project_id = str(row.get('neon_project_id') or '').strip()
    branch_id = str(row.get('neon_branch_id') or '').strip()
    ssl_active = bool(row.get('ssl_active'))
    ssl_version = str(row.get('ssl_version')) if row.get('ssl_version') else None

    if not db_user:
        raise NeonTestGuardError('BLOCKED: Server reported an empty current_user.')
    if db_user.lower() in PRIVILEGED_ADMIN_ROLES:
        raise NeonTestGuardError(
            f'BLOCKED: Connected role "{db_user}" is a privileged administrative role.'
        )
    if db_user.lower() in {u.lower() for u in forbidden_usernames}:
        raise NeonTestGuardError(
            f'BLOCKED: Connected role "{db_user}" is forbidden for this connection.'
        )
    if db_name != target.database_name:
        raise NeonTestGuardError(
            f'BLOCKED: Connected database "{db_name}" != expected "{target.database_name}".'
        )
    if target.expected_username and db_user != target.expected_username:
        raise NeonTestGuardError(
            f'BLOCKED: Connected role "{db_user}" != expected "{target.expected_username}".'
        )
    if not target.expected_username and db_user != target.username:
        raise NeonTestGuardError(
            f'BLOCKED: Connected role "{db_user}" != DSN role "{target.username}".'
        )
    if schema_name != 'public':
        raise NeonTestGuardError(
            f'BLOCKED: Default schema "{schema_name or "(missing)"}" is not "public".'
        )
    if not ssl_active:
        raise NeonTestGuardError('BLOCKED: Server reports TLS is NOT active (pg_stat_ssl.ssl=false).')
    if not project_id:
        raise NeonTestGuardError(
            'BLOCKED: Server did not report neon.project_id (ambiguous branch identity).'
        )
    if project_id != target.expected_project_id:
        raise NeonTestGuardError(
            f'BLOCKED: Server neon.project_id does not match {EXPECTED_PROJECT_ID_ENV}.'
        )
    if not branch_id:
        raise NeonTestGuardError(
            'BLOCKED: Server did not report neon.branch_id (ambiguous branch identity).'
        )
    if branch_id != target.expected_branch_id:
        raise NeonTestGuardError(
            f'BLOCKED: Server neon.branch_id does not match {EXPECTED_BRANCH_ID_ENV}.'
        )
    if version_num < 160000:
        raise NeonTestGuardError(
            f'BLOCKED: Unsupported PostgreSQL server_version_num={version_num} (expected >= 160000).'
        )

    can_login = bool(row.get('rolcanlogin'))
    is_super = bool(row.get('rolsuper'))
    createdb = bool(row.get('rolcreatedb'))
    createrole = bool(row.get('rolcreaterole'))
    replication = bool(row.get('rolreplication'))
    bypassrls = bool(row.get('rolbypassrls'))
    inherit = bool(row.get('rolinherit'))
    has_priv_membership = bool(row.get('has_privileged_membership'))

    if not can_login:
        raise NeonTestGuardError(f'BLOCKED: Role "{db_user}" does not have LOGIN.')
    if has_priv_membership:
        raise NeonTestGuardError(
            f'BLOCKED: Role "{db_user}" is a member of a privileged administrative role.'
        )
    if require_non_superuser:
        elevated_flags = [
            name
            for name, active in (
                ('SUPERUSER', is_super),
                ('CREATEDB', createdb),
                ('CREATEROLE', createrole),
                ('REPLICATION', replication),
                ('BYPASSRLS', bypassrls),
            )
            if active
        ]
        if elevated_flags:
            raise NeonTestGuardError(
                f'BLOCKED: Role "{db_user}" has elevated privilege(s): {",".join(elevated_flags)}.'
            )

    return VerifiedNeonIdentity(
        database_name=db_name,
        current_user=db_user,
        current_schema=schema_name,
        server_version_num=version_num,
        neon_project_id=project_id,
        neon_branch_id=branch_id,
        ssl_active=ssl_active,
        ssl_version=ssl_version,
        role_can_login=can_login,
        role_is_superuser=is_super,
        role_createdb=createdb,
        role_createrole=createrole,
        role_replication=replication,
        role_bypassrls=bypassrls,
        role_inherit=inherit,
    )
