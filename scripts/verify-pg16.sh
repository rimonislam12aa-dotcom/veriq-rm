#!/usr/bin/env bash
# VERIQ PostgreSQL 18 Live Verification Runner (CI Mode & Local Mode)
# Never run against production databases. Enforces loopback-only PGHOST and disposable test DBs.
# Note: Filename and VERIQ_PG16_* environment variables are retained for backward compatibility.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERIFY_MODE="${VERIQ_VERIFY_MODE:-}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --mode)
      if [ "$#" -lt 2 ]; then
        echo "ERROR: --mode requires an argument (ci or local)." >&2
        exit 2
      fi
      VERIFY_MODE="$2"
      shift 2
      ;;
    --ci)
      VERIFY_MODE="ci"
      shift
      ;;
    --local)
      VERIFY_MODE="local"
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage: bash scripts/verify-pg16.sh [--mode ci|local | --ci | --local]

Modes:
  ci     GitHub Actions / CI verification mode (requires TLS CA files for live TLS handshake tests).
  local  Local disposable PostgreSQL 18 verification mode (requires explicit PGUSER and PGPASSWORD
         for a local loopback test instance; never connects to remote or production databases).
EOF
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ -z "$VERIFY_MODE" ]; then
  if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
    VERIFY_MODE="ci"
  else
    VERIFY_MODE="local"
  fi
fi

if [ "$VERIFY_MODE" != "ci" ] && [ "$VERIFY_MODE" != "local" ]; then
  echo "ABORT: Invalid verification mode '$VERIFY_MODE' (expected 'ci' or 'local')." >&2
  exit 2
fi

PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-}"
PGSSLMODE="${PGSSLMODE:-disable}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
export PGHOST PGPORT PGSSLMODE

if [ "$PGHOST" != "127.0.0.1" ] && [ "$PGHOST" != "localhost" ]; then
  echo "ABORT: verify-pg16.sh refuses non-loopback PGHOST ($PGHOST) to protect non-local databases." >&2
  exit 1
fi

for inherited_var in DATABASE_URL DATABASE_URL_READONLY; do
  inherited_val="${!inherited_var:-}"
  if [ -n "$inherited_val" ]; then
    if ! printf '%s' "$inherited_val" | grep -qiE '^postgres(ql)?://[^/@]+@(127\.0\.0\.1|localhost)(:[0-9]+)?/'; then
      echo "ABORT: Refusing execution because $inherited_var points to a non-local database." >&2
      exit 1
    fi
    unset "$inherited_var"
  fi
done

if [ -z "$PGUSER" ] || [ -z "${PGPASSWORD:-}" ]; then
  echo "ABORT: PGUSER and PGPASSWORD must be set in the environment for the isolated test instance." >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
chmod 700 "$WORK_DIR"

mask_secret() {
  local val="$1"
  if [ "${GITHUB_ACTIONS:-}" = "true" ] && [ -n "$val" ]; then
    printf '::add-mask::%s\n' "$val"
  fi
}

pg_super() {
  psql -X -v ON_ERROR_STOP=1 -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" "$@"
}

pg_as_role() {
  local role="$1"
  local pass="$2"
  local db="$3"
  shift 3
  PGPASSWORD="$pass" psql -X -v ON_ERROR_STOP=1 -h "$PGHOST" -p "$PGPORT" -U "$role" -d "$db" "$@"
}

expect_fail() {
  local label="$1"
  local pattern="$2"
  shift 2
  set +e
  "$@" >"$WORK_DIR/cmd.out" 2>"$WORK_DIR/cmd.err"
  local rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    echo "FAIL [expected failure succeeded]: $label" >&2
    exit 1
  fi
  if [ -n "$pattern" ]; then
    if ! grep -qiE "$pattern" "$WORK_DIR/cmd.err" "$WORK_DIR/cmd.out"; then
      echo "FAIL [unexpected error message for $label]:" >&2
      cat "$WORK_DIR/cmd.err" >&2
      exit 1
    fi
  fi
  echo "PASS [denied as expected]: $label"
}

cleanup() {
  local exit_code=$?
  set +e
  for db in veriq_verify_fresh veriq_verify_upgrade veriq_verify_negative veriq_verify_concurrent veriq_verify_restored veriq_verify_integration; do
    pg_super -d postgres -c "DROP DATABASE IF EXISTS ${db} WITH (FORCE);" >/dev/null 2>&1 || true
  done
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

echo "=== 0. Mode & Runtime Prerequisites (mode=${VERIFY_MODE}) ==="
if [ "$VERIFY_MODE" = "ci" ]; then
  if [ -z "${VERIQ_PG_SSL_CA_FILE:-}" ] || [ ! -f "${VERIQ_PG_SSL_CA_FILE:-}" ]; then
    echo "FAIL: CI mode requires VERIQ_PG_SSL_CA_FILE for real TLS handshake verification." >&2
    exit 1
  fi
  if [ -z "${VERIQ_PG_SSL_UNTRUSTED_CA_FILE:-}" ] || [ ! -f "${VERIQ_PG_SSL_UNTRUSTED_CA_FILE:-}" ]; then
    echo "FAIL: CI mode requires VERIQ_PG_SSL_UNTRUSTED_CA_FILE for negative TLS CA verification." >&2
    exit 1
  fi
fi

if ! "$PYTHON_BIN" -c "import psycopg, psycopg_pool" >/dev/null 2>&1; then
  echo "FAIL: Python packages 'psycopg' and 'psycopg_pool' are required (run: pip install psycopg[binary] psycopg-pool)." >&2
  exit 1
fi
if ! npx --no-install tsx --version >/dev/null 2>&1; then
  echo "FAIL: Node.js 'tsx' runner is required (run: npm ci)." >&2
  exit 1
fi

echo "=== 1. PostgreSQL 18 Client, Server & psql \\getenv Checks ==="
for bin in psql pg_dump pg_restore; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "FAIL: Required PostgreSQL 18 client binary '$bin' not found." >&2
    exit 1
  fi
  if ! "$bin" --version | grep -qE '\b18\.'; then
    echo "FAIL: $bin must be PostgreSQL 18 (found: $("$bin" --version))" >&2
    exit 1
  fi
done

SERVER_VER_NUM="$(pg_super -d postgres -tAc "SELECT current_setting('server_version_num')::int;")"
if [ "$SERVER_VER_NUM" -lt 180000 ] || [ "$SERVER_VER_NUM" -ge 190000 ]; then
  echo "FAIL: PostgreSQL server_version_num ($SERVER_VER_NUM) is not PostgreSQL 18" >&2
  exit 1
fi
PASS_ENC="$(pg_super -d postgres -tAc "SHOW password_encryption;")"
[ "$PASS_ENC" = "scram-sha-256" ]

GETENV_OUT="$(printf "\\getenv g VERIQ_GETENV_PROBE\nSELECT :'g';\n" | VERIQ_GETENV_PROBE="pg18_ok" pg_super -d postgres -tA | tr -d '[:space:]')"
[ "$GETENV_OUT" = "pg18_ok" ]

if [ -n "${VERIQ_PG_SSL_CA_FILE:-}" ] && [ -f "${VERIQ_PG_SSL_CA_FILE:-}" ]; then
  SSL_USED_PSQL="$(PGSSLMODE=verify-full PGSSLROOTCERT="$VERIQ_PG_SSL_CA_FILE" psql -X -v ON_ERROR_STOP=1 -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d postgres -tAc "SELECT ssl::text FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid();")"
  if [ "$SSL_USED_PSQL" != "true" ]; then
    echo "FAIL: Expected pg_stat_ssl.ssl = true for verified TLS psql connection (got: $SSL_USED_PSQL)" >&2
    exit 1
  fi
  echo "PASS: PG18 client/server (${SERVER_VER_NUM}), password_encryption=${PASS_ENC}, psql TLS verify-full verified"
else
  echo "PASS: PG18 client/server (${SERVER_VER_NUM}), password_encryption=${PASS_ENC}, psql \\getenv verified"
fi

echo "=== 2. Disposable Credentials & SCRAM-SHA-256 Verifiers ==="
gen_pass() {
  node -e "console.log('VeriqPg!' + require('crypto').randomBytes(18).toString('base64url'))"
}

CRAWLER_PASS="$(gen_pass)"
API_RO_PASS="$(gen_pass)"
API_ADMIN_PASS="$(gen_pass)"
API_GATEWAY_PASS="$(gen_pass)"
mask_secret "$CRAWLER_PASS"
mask_secret "$API_RO_PASS"
mask_secret "$API_ADMIN_PASS"
mask_secret "$API_GATEWAY_PASS"

VERIQ_CRAWLER_PG_VERIFIER="$(VERIQ_PG_PASSWORD_INPUT="$CRAWLER_PASS" npx --no-install tsx scripts/hash-pg-scram.ts)"
VERIQ_API_RO_PG_VERIFIER="$(VERIQ_PG_PASSWORD_INPUT="$API_RO_PASS" npx --no-install tsx scripts/hash-pg-scram.ts)"
VERIQ_API_ADMIN_PG_VERIFIER="$(VERIQ_PG_PASSWORD_INPUT="$API_ADMIN_PASS" npx --no-install tsx scripts/hash-pg-scram.ts)"
VERIQ_API_GATEWAY_PG_VERIFIER="$(VERIQ_PG_PASSWORD_INPUT="$API_GATEWAY_PASS" npx --no-install tsx scripts/hash-pg-scram.ts)"
mask_secret "$VERIQ_CRAWLER_PG_VERIFIER"
mask_secret "$VERIQ_API_RO_PG_VERIFIER"
mask_secret "$VERIQ_API_ADMIN_PG_VERIFIER"
mask_secret "$VERIQ_API_GATEWAY_PG_VERIFIER"

SCRAM_RE='^SCRAM-SHA-256\$4096:[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$'
for v in "$VERIQ_CRAWLER_PG_VERIFIER" "$VERIQ_API_RO_PG_VERIFIER" "$VERIQ_API_ADMIN_PG_VERIFIER" "$VERIQ_API_GATEWAY_PG_VERIFIER"; do
  if ! printf '%s' "$v" | grep -qE "$SCRAM_RE"; then
    echo "FAIL: Generated SCRAM-SHA-256 verifier failed format validation" >&2
    exit 1
  fi
done
export VERIQ_CRAWLER_PG_VERIFIER VERIQ_API_RO_PG_VERIFIER VERIQ_API_ADMIN_PG_VERIFIER VERIQ_API_GATEWAY_PG_VERIFIER
echo "PASS: Disposable credentials & SCRAM-SHA-256 verifiers generated safely"

echo "=== 3. Migration Discovery, Fresh Execution, Schema & Idempotency ==="
mapfile -t MIGRATION_FILES < <(find db/migrations -maxdepth 1 -type f -name '*.sql' | LC_ALL=C sort)
if [ "${#MIGRATION_FILES[@]}" -lt 13 ]; then
  echo "FAIL: Expected at least 13 SQL migration files in db/migrations (found: ${#MIGRATION_FILES[@]})" >&2
  exit 1
fi
EXPECTED_MIGRATIONS=(
  "db/migrations/001_init_hybrid_schema.sql"
  "db/migrations/002_phase2_jobs_audit.sql"
  "db/migrations/003_phase1b_hardening_and_fts.sql"
  "db/migrations/004_phase23a_persistent_frontier.sql"
  "db/migrations/005_phase23b_metadata_enrichment.sql"
  "db/migrations/006_anonymous_investigation_history.sql"
  "db/migrations/007_background_jobs.sql"
  "db/migrations/008_durable_event_outbox.sql"
  "db/migrations/009_conversational_chat_threads.sql"
  "db/migrations/010_api_idempotency_keys.sql"
  "db/migrations/011_external_api_tenants_credentials.sql"
  "db/migrations/012_tenant_scoped_evidence_idempotency_jobs.sql"
  "db/migrations/013_distributed_api_runtime_storage.sql"
  "db/migrations/015_end_user_identity_and_api_key_ownership.sql"
  "db/migrations/016_user_auth_tokens_and_history_ownership.sql"
  "db/migrations/017_fix_user_auth_validation_constraints.sql"
  "db/migrations/018_restore_organization_quota_columns.sql"
  "db/migrations/019_api_gateway_security_hardening.sql"
)
for expected_mig in "${EXPECTED_MIGRATIONS[@]}"; do
  if [ ! -f "$expected_mig" ]; then
    echo "FAIL: Missing expected migration file: $expected_mig" >&2
    exit 1
  fi
done

apply_migrations_with_ci_gateway_bootstrap() {
  local target_db="$1"
  local quiet_mode="${2:-false}"
  local mig base_mig gw_exists gw_report

  for mig in "${MIGRATION_FILES[@]}"; do
    base_mig="$(basename "$mig")"
    if [ "$base_mig" = "019_api_gateway_security_hardening.sql" ]; then
      echo "Bootstrapping isolated CI test role veriq_api_gateway via db/roles/006_api_consumer_role_grants.sql before ${base_mig}..."
      pg_super -d "$target_db" -f db/roles/006_api_consumer_role_grants.sql >/dev/null
      gw_exists="$(pg_super -d "$target_db" -tAc "SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname = 'veriq_api_gateway';")"
      if [ "$gw_exists" != "1" ]; then
        echo "FAIL: Isolated CI bootstrap failed — veriq_api_gateway does not exist before Migration 019." >&2
        exit 1
      fi
      gw_report="$WORK_DIR/${target_db}_mig_019.out"
      pg_super -d "$target_db" -q -AtF '|' -f "$mig" >"$gw_report" 2>&1
      if [ "$quiet_mode" != "true" ]; then
        cat "$gw_report"
      fi
      if grep -qE '\|FAIL$' "$gw_report"; then
        echo "FAIL: Migration 019 reported failing security check(s) on ${target_db}." >&2
        cat "$gw_report" >&2
        exit 1
      fi
      if ! grep -qE '^overall\|overall_compliance\|PASS \(20/20 mandatory\)\|20/20\|PASS$' "$gw_report"; then
        echo "FAIL: Migration 019 did not report overall_compliance PASS (20/20) on ${target_db}." >&2
        cat "$gw_report" >&2
        exit 1
      fi
      continue
    fi
    if [ "$quiet_mode" != "true" ]; then
      echo "Applying migration: $mig"
      pg_super -d "$target_db" -f "$mig"
    else
      pg_super -d "$target_db" -f "$mig" >/dev/null
    fi
  done
}

pg_super -d postgres -c "DROP DATABASE IF EXISTS veriq_verify_fresh WITH (FORCE);"
pg_super -d postgres -c "CREATE DATABASE veriq_verify_fresh ENCODING 'UTF8' TEMPLATE template0;"

apply_migrations_with_ci_gateway_bootstrap veriq_verify_fresh false

# Migration 014 remains reserved/deferred per docs/MIGRATION_014_IDEMPOTENCY_ENVIRONMENT_SPEC.md
EXPECTED_MIG_VERSIONS="001,002,003,004,005,006,007,008,009,010,011,012,013,015,016,017,018,019"
MIG_VERSIONS="$(pg_super -d veriq_verify_fresh -tAc "SELECT string_agg(version, ',' ORDER BY version) FROM public.schema_migrations;")"
if [ "$MIG_VERSIONS" != "$EXPECTED_MIG_VERSIONS" ]; then
  echo "FAIL: Expected schema_migrations versions '${EXPECTED_MIG_VERSIONS}', got '${MIG_VERSIONS}'" >&2
  exit 1
fi

# Verify extensions, tables, columns, indexes, and constraints exist
EXT_COUNT="$(pg_super -d veriq_verify_fresh -tAc "SELECT count(*) FROM pg_extension WHERE extname IN ('pgcrypto', 'pg_trgm');")"
[ "$EXT_COUNT" = "2" ]

TBL_COUNT="$(pg_super -d veriq_verify_fresh -tAc "
  SELECT count(*)
  FROM pg_tables
  WHERE schemaname = 'public'
    AND tablename IN (
      'crawl_domains', 'crawl_urls', 'documents', 'crawl_runs',
      'crawl_jobs', 'revoked_tokens', 'audit_logs', 'crawler_workers', 'schema_migrations'
    );
")"
[ "$TBL_COUNT" = "9" ]

HISTORY_TBL_COUNT="$(pg_super -d veriq_verify_fresh -tAc "
  SELECT count(*)
  FROM pg_tables
  WHERE schemaname = 'public'
    AND tablename IN ('client_sessions', 'investigation_history', 'background_jobs', 'domain_events');
")"
[ "$HISTORY_TBL_COUNT" = "4" ]

CHAT_TBL_COUNT="$(pg_super -d veriq_verify_fresh -tAc "
  SELECT count(*)
  FROM pg_tables
  WHERE schemaname = 'public'
    AND tablename IN ('chat_threads', 'chat_messages');
")"
if [ "$CHAT_TBL_COUNT" != "2" ]; then
  echo "FAIL: Expected 2 conversational chat tables (chat_threads, chat_messages), got '${CHAT_TBL_COUNT}'" >&2
  exit 1
fi

IDEMP_TBL_COUNT="$(pg_super -d veriq_verify_fresh -tAc "
  SELECT count(*)
  FROM pg_tables
  WHERE schemaname = 'public'
    AND tablename = 'api_idempotency_keys';
")"
if [ "$IDEMP_TBL_COUNT" != "1" ]; then
  echo "FAIL: Expected api_idempotency_keys table from migration 010, got '${IDEMP_TBL_COUNT}'" >&2
  exit 1
fi

DOC_COLS_COUNT="$(pg_super -d veriq_verify_fresh -tAc "
  SELECT count(*)
  FROM information_schema.columns
  WHERE table_schema = 'public' AND table_name = 'documents'
    AND column_name IN ('search_vector_en', 'search_vector_simple', 'fetched_url', 'authors_json', 'metadata_json', 'doi', 'publication_date', 'publication_date_source');
")"
[ "$DOC_COLS_COUNT" = "8" ]

URL_COLS_COUNT="$(pg_super -d veriq_verify_fresh -tAc "
  SELECT count(*)
  FROM information_schema.columns
  WHERE table_schema = 'public' AND table_name = 'crawl_urls'
    AND column_name IN ('attempt_count', 'last_attempt_at', 'next_retry_at', 'error_category', 'lease_owner', 'lease_expires_at', 'last_heartbeat_at', 'job_id', 'priority');
")"
[ "$URL_COLS_COUNT" = "9" ]

IDX_COUNT="$(pg_super -d veriq_verify_fresh -tAc "
  SELECT count(*)
  FROM pg_indexes
  WHERE schemaname = 'public'
    AND indexname IN (
      'idx_documents_search_en', 'idx_documents_search_simple', 'idx_documents_title_norm_trgm',
      'idx_crawl_jobs_single_active', 'idx_crawl_jobs_unique_active_urls_hash',
      'idx_crawl_urls_frontier_eligible', 'idx_crawl_urls_processing_lease',
      'idx_crawl_urls_job_id', 'idx_crawler_workers_heartbeat'
    );
")"
[ "$IDX_COUNT" = "9" ]

CON_COUNT="$(pg_super -d veriq_verify_fresh -tAc "
  SELECT count(*)
  FROM pg_constraint c
  JOIN pg_namespace n ON n.oid = c.connamespace
  WHERE n.nspname = 'public'
    AND c.conname IN (
      'chk_documents_pubdate_requires_source', 'chk_crawl_urls_status',
      'chk_documents_fetched_url_http', 'chk_documents_authors_json_array',
      'chk_documents_metadata_json_object'
    );
")"
[ "$CON_COUNT" = "5" ]

# Verify trigger SECURITY INVOKER + fixed search_path and zero SECURITY DEFINER functions in public
TRIGGER_INFO="$(pg_super -d veriq_verify_fresh -tAc "
  SELECT prosecdef || '|' || coalesce(array_to_string(proconfig, ','), '')
  FROM pg_proc
  WHERE oid = 'public.veriq_set_updated_at()'::regprocedure;
")"
[ "$TRIGGER_INFO" = "false|search_path=pg_catalog, public" ]

SEC_DEF_COUNT="$(pg_super -d veriq_verify_fresh -tAc "
  SELECT count(*)
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = 'public' AND p.prosecdef = true;
")"
[ "$SEC_DEF_COUNT" = "0" ]

WORKER_TRIG_COUNT="$(pg_super -d veriq_verify_fresh -tAc "
  SELECT count(*)
  FROM pg_trigger t
  JOIN pg_class c ON c.oid = t.tgrelid
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public'
    AND c.relname = 'crawler_workers'
    AND t.tgname = 'trg_crawler_workers_updated_at'
    AND NOT t.tgisinternal;
")"
[ "$WORKER_TRIG_COUNT" = "1" ]

# Rerun all discovered migrations idempotently
for mig in "${MIGRATION_FILES[@]}"; do
  base_mig="$(basename "$mig")"
  if [ "$base_mig" = "019_api_gateway_security_hardening.sql" ]; then
    pg_super -d veriq_verify_fresh -q -AtF '|' -f "$mig" >"$WORK_DIR/rerun_${base_mig}.out" 2>&1
    grep -q "skipping DDL mutations" "$WORK_DIR/rerun_${base_mig}.out"
    if grep -qE '\|FAIL$' "$WORK_DIR/rerun_${base_mig}.out"; then
      echo "FAIL: Migration 019 rerun reported failing security check(s)." >&2
      cat "$WORK_DIR/rerun_${base_mig}.out" >&2
      exit 1
    fi
    grep -qE '^overall\|overall_compliance\|PASS \(20/20 mandatory\)\|20/20\|PASS$' "$WORK_DIR/rerun_${base_mig}.out"
  else
    pg_super -d veriq_verify_fresh -f "$mig" >"$WORK_DIR/rerun_${base_mig}.out" 2>&1
    if printf '%s' "$base_mig" | grep -qE '^(00[34569]|01[0123])_'; then
      grep -q "skipping duplicate execution" "$WORK_DIR/rerun_${base_mig}.out"
    fi
  fi
done
MIG_COUNT_AFTER="$(pg_super -d veriq_verify_fresh -tAc "SELECT count(*) FROM public.schema_migrations;")"
[ "$MIG_COUNT_AFTER" = "${#MIGRATION_FILES[@]}" ]
echo "PASS: Discovered migrations (${#MIGRATION_FILES[@]}), schema objects, trigger hardening, Migration 019 (20/20 PASS), and rerun idempotency verified"

echo "=== 4. Role Provisioning (provision_all_roles.sql), Rerun & SCRAM Auth Round-Trip ==="
pg_super -d veriq_verify_fresh -f db/roles/provision_all_roles.sql
# Verify re-running 002 alone preserves Phase 2 grants, then re-run provision_all_roles.sql
pg_super -d veriq_verify_fresh -f db/roles/002_provision_roles.sql
pg_super -d veriq_verify_fresh -f db/roles/provision_all_roles.sql

ROLE_FLAGS="$(pg_super -d veriq_verify_fresh -tAc "
  SELECT count(*)
  FROM pg_roles
  WHERE rolname IN ('veriq_crawler_rw', 'veriq_api_ro', 'veriq_api_admin')
    AND rolcanlogin = true
    AND rolsuper = false
    AND rolcreatedb = false
    AND rolcreaterole = false
    AND rolreplication = false;
")"
[ "$ROLE_FLAGS" = "3" ]

UNEXPECTED_MEMBERSHIPS="$(pg_super -d veriq_verify_fresh -tAc "
  SELECT count(*)
  FROM pg_auth_members m
  JOIN pg_roles r ON r.oid = m.member
  WHERE r.rolname IN ('veriq_crawler_rw', 'veriq_api_ro', 'veriq_api_admin');
")"
[ "$UNEXPECTED_MEMBERSHIPS" = "0" ]

RO_DEFAULT_FLAG="$(pg_super -d veriq_verify_fresh -tAc "
  SELECT count(*)
  FROM pg_roles
  WHERE rolname = 'veriq_api_ro'
    AND 'default_transaction_read_only=on' = ANY(rolconfig);
")"
[ "$RO_DEFAULT_FLAG" = "1" ]

SCRAM_STORED="$(pg_super -d veriq_verify_fresh -tAc "
  SELECT count(*)
  FROM pg_authid
  WHERE rolname IN ('veriq_crawler_rw', 'veriq_api_ro', 'veriq_api_admin')
    AND rolpassword LIKE 'SCRAM-SHA-256\$%';
")"
[ "$SCRAM_STORED" = "3" ]

# Live SCRAM authentication round-trip for every runtime role
[ "$(pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -tAc "SELECT current_user;")" = "veriq_crawler_rw" ]
[ "$(pg_as_role veriq_api_ro "$API_RO_PASS" veriq_verify_fresh -tAc "SELECT current_user;")" = "veriq_api_ro" ]
[ "$(pg_as_role veriq_api_admin "$API_ADMIN_PASS" veriq_verify_fresh -tAc "SELECT current_user;")" = "veriq_api_admin" ]
echo "PASS: Role provisioning, memberships, 002 rerun preservation, idempotency & SCRAM login round-trips verified"

echo "=== 5. Positive & Negative ACL, PUBLIC, and Audit Log Tests ==="
PUBLIC_LEAK="$(pg_super -d veriq_verify_fresh -tAc "
  SELECT
    (has_schema_privilege('public', 'public', 'CREATE'))::int +
    (has_table_privilege('public', 'public.schema_migrations', 'SELECT'))::int +
    (SELECT count(*) FROM information_schema.role_table_grants WHERE grantee = 'PUBLIC' AND table_schema = 'public');
")"
[ "$PUBLIC_LEAK" = "0" ]

# Crawler positive operations
pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "
  INSERT INTO public.crawl_domains (domain, display_name, base_url, category_hint, primary_language)
  VALUES ('who.int', 'World Health Organization', 'https://www.who.int', 'International Organization', 'en')
  ON CONFLICT (domain) DO NOTHING;
  INSERT INTO public.audit_logs (event_type, actor, role, status, detail)
  VALUES ('worker_heartbeat', 'veriq_crawler_rw', 'worker', 'success', 'append-only test');
" >/dev/null

# Crawler negative operations
expect_fail "veriq_crawler_rw audit_logs INSERT RETURNING id" "permission denied" \
  pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c \
  "INSERT INTO public.audit_logs (event_type, actor, status) VALUES ('bad', 'veriq_crawler_rw', 'blocked') RETURNING id;"
expect_fail "veriq_crawler_rw audit_logs SELECT" "permission denied" \
  pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "SELECT count(*) FROM public.audit_logs;"
expect_fail "veriq_crawler_rw audit_logs UPDATE" "permission denied" \
  pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "UPDATE public.audit_logs SET detail = 'tamper';"
expect_fail "veriq_crawler_rw audit_logs DELETE" "permission denied" \
  pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "DELETE FROM public.audit_logs;"
expect_fail "veriq_crawler_rw crawl_jobs INSERT" "permission denied" \
  pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c \
  "INSERT INTO public.crawl_jobs (seed_urls_json, urls_hash, requested_by) VALUES ('[\"https://who.int\"]'::jsonb, repeat('a', 64), 'crawler');"
expect_fail "veriq_crawler_rw revoked_tokens SELECT" "permission denied" \
  pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "SELECT count(*) FROM public.revoked_tokens;"
expect_fail "veriq_crawler_rw schema_migrations SELECT" "permission denied" \
  pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "SELECT count(*) FROM public.schema_migrations;"
expect_fail "veriq_crawler_rw documents DELETE" "permission denied" \
  pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "DELETE FROM public.documents;"
expect_fail "veriq_crawler_rw DDL CREATE TABLE" "permission denied" \
  pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "CREATE TABLE public.unauth_crawler(x int);"

# Read-only API positive & negative operations
pg_as_role veriq_api_ro "$API_RO_PASS" veriq_verify_fresh -c "SELECT count(*) FROM public.documents; SELECT count(*) FROM public.crawl_domains;" >/dev/null
for tbl in crawl_urls crawl_runs crawl_jobs crawler_workers revoked_tokens audit_logs schema_migrations; do
  expect_fail "veriq_api_ro SELECT $tbl" "permission denied" \
    pg_as_role veriq_api_ro "$API_RO_PASS" veriq_verify_fresh -c "SELECT count(*) FROM public.${tbl};"
done
expect_fail "veriq_api_ro DELETE documents" "read-only|permission denied" \
  pg_as_role veriq_api_ro "$API_RO_PASS" veriq_verify_fresh -c "DELETE FROM public.documents;"
expect_fail "veriq_api_ro INSERT crawl_domains" "read-only|permission denied" \
  pg_as_role veriq_api_ro "$API_RO_PASS" veriq_verify_fresh -c \
  "INSERT INTO public.crawl_domains (domain, display_name, base_url, category_hint) VALUES ('evil.example', 'Evil', 'https://evil.example', 'Other Web Source');"
expect_fail "veriq_api_ro DDL CREATE TABLE" "read-only|permission denied" \
  pg_as_role veriq_api_ro "$API_RO_PASS" veriq_verify_fresh -c "CREATE TABLE public.unauth_ro(x int);"

# Admin API positive & negative operations
pg_as_role veriq_api_admin "$API_ADMIN_PASS" veriq_verify_fresh -c "
  SELECT count(*) FROM public.documents;
  SELECT count(*) FROM public.crawl_runs;
  SELECT count(*) FROM public.crawler_workers;
  INSERT INTO public.revoked_tokens (jti, expires_at) VALUES ('jti-test-1', NOW() + interval '1 hour');
  DELETE FROM public.revoked_tokens WHERE jti = 'jti-test-1';
  INSERT INTO public.audit_logs (event_type, actor, role, status) VALUES ('admin_check', 'veriq_admin', 'admin', 'success');
  SELECT count(*) FROM public.audit_logs;
" >/dev/null
expect_fail "veriq_api_admin crawl_urls SELECT" "permission denied" \
  pg_as_role veriq_api_admin "$API_ADMIN_PASS" veriq_verify_fresh -c "SELECT count(*) FROM public.crawl_urls;"
expect_fail "veriq_api_admin schema_migrations SELECT" "permission denied" \
  pg_as_role veriq_api_admin "$API_ADMIN_PASS" veriq_verify_fresh -c "SELECT count(*) FROM public.schema_migrations;"
expect_fail "veriq_api_admin documents DELETE" "permission denied" \
  pg_as_role veriq_api_admin "$API_ADMIN_PASS" veriq_verify_fresh -c "DELETE FROM public.documents;"
expect_fail "veriq_api_admin audit_logs DELETE" "permission denied" \
  pg_as_role veriq_api_admin "$API_ADMIN_PASS" veriq_verify_fresh -c "DELETE FROM public.audit_logs;"
expect_fail "veriq_api_admin DDL CREATE TABLE" "permission denied" \
  pg_as_role veriq_api_admin "$API_ADMIN_PASS" veriq_verify_fresh -c "CREATE TABLE public.unauth_admin(x int);"
echo "PASS: Positive/negative ACLs, PUBLIC lockdown, and audit_logs immutability verified"

echo "=== 6. Realistic Corpus, FTS (EN + BN), GIN Index Plan, Constraints & Partial Unique Indexes ==="
pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh <<'SQL'
DO $$
DECLARE
  v_dom_id BIGINT;
  v_url_id BIGINT;
  v_hash TEXT;
  v_body TEXT;
  i INT;
BEGIN
  SELECT id INTO v_dom_id FROM public.crawl_domains WHERE domain = 'who.int';

  FOR i IN 1..3 LOOP
    v_hash := encode(digest('rank-' || i, 'sha256'), 'hex');
    INSERT INTO public.crawl_urls (domain_id, canonical_url, url_hash, status)
    VALUES (v_dom_id, 'https://www.who.int/rank-' || i, v_hash, 'fetched')
    RETURNING id INTO v_url_id;

    INSERT INTO public.documents (
      domain_id, crawl_url_id, canonical_url, url_hash,
      title_original, title_normalized, domain, category_hint, language,
      excerpt, extracted_text, normalized_text, content_sha256
    ) VALUES (
      v_dom_id, v_url_id, 'https://www.who.int/rank-' || i, v_hash,
      CASE WHEN i = 1 THEN 'Resilience Solar Grid Policy' ELSE 'Annual Public Report ' || i END,
      CASE WHEN i = 1 THEN 'resilience solar grid policy' ELSE 'annual public report ' || i END,
      'who.int', 'International Organization', 'en',
      CASE WHEN i = 2 THEN 'Summary covering resilience solar infrastructure.' ELSE 'General executive overview.' END,
      CASE WHEN i = 3 THEN 'Detailed section discussing resilience solar storage later in the text. ' ELSE 'Detailed public health baseline. ' END
        || repeat('Background administrative data and archival appendix content. ', 8),
      CASE WHEN i = 3 THEN 'detailed section discussing resilience solar storage later in the text. ' ELSE 'detailed public health baseline. ' END
        || repeat('background administrative data and archival appendix content. ', 8),
      encode(digest('content-rank-' || i, 'sha256'), 'hex')
    );
  END LOOP;

  v_hash := encode(digest('bn-solar-1', 'sha256'), 'hex');
  INSERT INTO public.crawl_urls (domain_id, canonical_url, url_hash, status)
  VALUES (v_dom_id, 'https://www.who.int/bn-solar-1', v_hash, 'fetched')
  RETURNING id INTO v_url_id;

  INSERT INTO public.documents (
    domain_id, crawl_url_id, canonical_url, url_hash,
    title_original, title_normalized, domain, category_hint, language,
    excerpt, extracted_text, normalized_text, content_sha256
  ) VALUES (
    v_dom_id, v_url_id, 'https://www.who.int/bn-solar-1', v_hash,
    'বাংলাদেশ নবায়নযোগ্য জ্বালানি প্রতিবেদন', 'বাংলাদেশ নবায়নযোগ্য জ্বালানি প্রতিবেদন',
    'who.int', 'International Organization', 'bn',
    'সৌরশক্তি বাংলাদেশ গ্রিড সম্প্রসারণ সারসংক্ষেপ।',
    'বাংলাদেশে সৌরশক্তি উৎপাদন ও নীতি বিশ্লেষণ। ' || repeat('নিরাপদ তথ্য ও নথি সংরক্ষণ। ', 12),
    'বাংলাদেশে সৌরশক্তি উৎপাদন ও নীতি বিশ্লেষণ। ' || repeat('নিরাপদ তথ্য ও নথি সংরক্ষণ। ', 12),
    encode(digest('content-bn-solar-1', 'sha256'), 'hex')
  );

  FOR i IN 1..300 LOOP
    v_hash := encode(digest('corpus-' || i, 'sha256'), 'hex');
    v_body := 'Institutional bulletin number ' || i || ' covering regional sanitation, immunization logistics, and fiscal audits. '
      || repeat('Baseline empirical observations across district facilities and laboratory networks. ', 20);
    INSERT INTO public.crawl_urls (domain_id, canonical_url, url_hash, status)
    VALUES (v_dom_id, 'https://www.who.int/bulletin/' || i, v_hash, 'fetched')
    RETURNING id INTO v_url_id;

    INSERT INTO public.documents (
      domain_id, crawl_url_id, canonical_url, url_hash,
      title_original, title_normalized, domain, category_hint, language,
      excerpt, extracted_text, normalized_text, content_sha256
    ) VALUES (
      v_dom_id, v_url_id, 'https://www.who.int/bulletin/' || i, v_hash,
      'Regional Health Bulletin ' || i, 'regional health bulletin ' || i,
      'who.int', 'International Organization', 'en',
      'Bulletin abstract ' || i,
      v_body,
      lower(v_body),
      encode(digest('content-corpus-' || i, 'sha256'), 'hex')
    );
  END LOOP;
END
$$;
SQL

pg_super -d veriq_verify_fresh -c "ANALYZE public.documents;" >/dev/null

RANK_ORDER="$(pg_as_role veriq_api_ro "$API_RO_PASS" veriq_verify_fresh -tAc "
  SELECT string_agg(canonical_url, ',' ORDER BY ts_rank_cd(search_vector_en, websearch_to_tsquery('english', 'resilience solar')) DESC)
  FROM public.documents
  WHERE search_vector_en @@ websearch_to_tsquery('english', 'resilience solar');
")"
[ "$RANK_ORDER" = "https://www.who.int/rank-1,https://www.who.int/rank-2,https://www.who.int/rank-3" ]

BN_MATCH="$(pg_as_role veriq_api_ro "$API_RO_PASS" veriq_verify_fresh -tAc "
  SELECT canonical_url
  FROM public.documents
  WHERE search_vector_simple @@ plainto_tsquery('simple'::regconfig, 'সৌরশক্তি বাংলাদেশ');
")"
[ "$BN_MATCH" = "https://www.who.int/bn-solar-1" ]

PLAN_EN="$(pg_as_role veriq_api_ro "$API_RO_PASS" veriq_verify_fresh -tAc "
  EXPLAIN (FORMAT TEXT)
  SELECT id FROM public.documents
  WHERE search_vector_en @@ websearch_to_tsquery('english', 'resilience solar');
")"
if echo "$PLAN_EN" | grep -qE 'Bitmap Index Scan on idx_documents_search_en|Index Scan using idx_documents_search_en'; then
  echo "PASS: Default planner used idx_documents_search_en"
else
  PLAN_EN_FORCED="$(pg_as_role veriq_api_ro "$API_RO_PASS" veriq_verify_fresh -tA <<'SQL'
BEGIN;
SET LOCAL enable_seqscan = off;
EXPLAIN (FORMAT TEXT)
SELECT id FROM public.documents
WHERE search_vector_en @@ websearch_to_tsquery('english', 'resilience solar');
COMMIT;
SQL
)"
  echo "$PLAN_EN_FORCED" | grep -qE 'Bitmap Index Scan on idx_documents_search_en|Index Scan using idx_documents_search_en'
  echo "PASS: idx_documents_search_en verified usable"
fi

PLAN_BN="$(pg_as_role veriq_api_ro "$API_RO_PASS" veriq_verify_fresh -tAc "
  EXPLAIN (FORMAT TEXT)
  SELECT id FROM public.documents
  WHERE search_vector_simple @@ plainto_tsquery('simple', 'সৌরশক্তি বাংলাদেশ');
")"
if echo "$PLAN_BN" | grep -qE 'Bitmap Index Scan on idx_documents_search_simple|Index Scan using idx_documents_search_simple'; then
  echo "PASS: Default planner used idx_documents_search_simple"
else
  PLAN_BN_FORCED="$(pg_as_role veriq_api_ro "$API_RO_PASS" veriq_verify_fresh -tA <<'SQL'
BEGIN;
SET LOCAL enable_seqscan = off;
EXPLAIN (FORMAT TEXT)
SELECT id FROM public.documents
WHERE search_vector_simple @@ plainto_tsquery('simple', 'সৌরশক্তি বাংলাদেশ');
COMMIT;
SQL
)"
  echo "$PLAN_BN_FORCED" | grep -qE 'Bitmap Index Scan on idx_documents_search_simple|Index Scan using idx_documents_search_simple'
  echo "PASS: idx_documents_search_simple verified usable"
fi

# Verify veriq_set_updated_at trigger advances updated_at across separate transactions
pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "SELECT pg_sleep(0.05);" >/dev/null
pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c \
  "UPDATE public.crawl_domains SET notes = 'trigger check' WHERE domain = 'who.int';" >/dev/null
UPDATED_OK="$(pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -tAc \
  "SELECT (updated_at > created_at)::text FROM public.crawl_domains WHERE domain = 'who.int';")"
[ "$UPDATED_OK" = "true" ]

# Verify FK & CHECK constraint enforcement (including Phase 2.3B enrichment constraints)
expect_fail "publication_date without publication_date_source CHECK" "chk_documents_pubdate_requires_source" \
  pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "
    INSERT INTO public.documents (
      domain_id, canonical_url, url_hash, title_original, title_normalized, domain, category_hint, language,
      publication_date, extracted_text, normalized_text, content_sha256
    ) VALUES (
      (SELECT id FROM public.crawl_domains WHERE domain = 'who.int'),
      'https://www.who.int/bad-date', encode(digest('bad-date', 'sha256'), 'hex'),
      'Bad Date', 'bad date', 'who.int', 'International Organization', 'en',
      '2026-01-01', 'body', 'body', encode(digest('bad-date-c', 'sha256'), 'hex')
    );
  "
expect_fail "fetched_url non-http CHECK" "chk_documents_fetched_url_http" \
  pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "
    INSERT INTO public.documents (
      domain_id, canonical_url, url_hash, fetched_url, title_original, title_normalized, domain, category_hint, language,
      extracted_text, normalized_text, content_sha256
    ) VALUES (
      (SELECT id FROM public.crawl_domains WHERE domain = 'who.int'),
      'https://www.who.int/bad-fetched', encode(digest('bad-fetched', 'sha256'), 'hex'),
      'javascript:alert(1)', 'Bad Fetched', 'bad fetched', 'who.int', 'International Organization', 'en',
      'body', 'body', encode(digest('bad-fetched-c', 'sha256'), 'hex')
    );
  "
expect_fail "authors_json non-array CHECK" "chk_documents_authors_json_array" \
  pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "
    INSERT INTO public.documents (
      domain_id, canonical_url, url_hash, authors_json, title_original, title_normalized, domain, category_hint, language,
      extracted_text, normalized_text, content_sha256
    ) VALUES (
      (SELECT id FROM public.crawl_domains WHERE domain = 'who.int'),
      'https://www.who.int/bad-authors', encode(digest('bad-authors', 'sha256'), 'hex'),
      '{\"name\":\"not-array\"}'::jsonb, 'Bad Authors', 'bad authors', 'who.int', 'International Organization', 'en',
      'body', 'body', encode(digest('bad-authors-c', 'sha256'), 'hex')
    );
  "
expect_fail "metadata_json non-object CHECK" "chk_documents_metadata_json_object" \
  pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "
    INSERT INTO public.documents (
      domain_id, canonical_url, url_hash, metadata_json, title_original, title_normalized, domain, category_hint, language,
      extracted_text, normalized_text, content_sha256
    ) VALUES (
      (SELECT id FROM public.crawl_domains WHERE domain = 'who.int'),
      'https://www.who.int/bad-meta', encode(digest('bad-meta', 'sha256'), 'hex'),
      '[\"not-object\"]'::jsonb, 'Bad Meta', 'bad meta', 'who.int', 'International Organization', 'en',
      'body', 'body', encode(digest('bad-meta-c', 'sha256'), 'hex')
    );
  "
expect_fail "invalid domain_id foreign key" "violates foreign key constraint" \
  pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "
    INSERT INTO public.crawl_urls (domain_id, canonical_url, url_hash, status)
    VALUES (999999, 'https://www.who.int/bad-fk', encode(digest('bad-fk', 'sha256'), 'hex'), 'pending');
  "

# Verify partial unique indexes on crawl_jobs
H1="$(node -e "console.log(require('crypto').createHash('sha256').update('[\"https://www.who.int/a\"]').digest('hex'))")"
H2="$(node -e "console.log(require('crypto').createHash('sha256').update('[\"https://www.who.int/b\"]').digest('hex'))")"
J1="$(pg_as_role veriq_api_admin "$API_ADMIN_PASS" veriq_verify_fresh -q -tAc "
  INSERT INTO public.crawl_jobs (seed_urls_json, urls_hash, requested_by)
  VALUES ('[\"https://www.who.int/a\"]'::jsonb, '${H1}', 'veriq_admin') RETURNING id;
")"
J2="$(pg_as_role veriq_api_admin "$API_ADMIN_PASS" veriq_verify_fresh -q -tAc "
  INSERT INTO public.crawl_jobs (seed_urls_json, urls_hash, requested_by)
  VALUES ('[\"https://www.who.int/b\"]'::jsonb, '${H2}', 'veriq_admin') RETURNING id;
")"
expect_fail "duplicate queued urls_hash blocked" "idx_crawl_jobs_unique_active_urls_hash|duplicate key" \
  pg_as_role veriq_api_admin "$API_ADMIN_PASS" veriq_verify_fresh -c "
    INSERT INTO public.crawl_jobs (seed_urls_json, urls_hash, requested_by)
    VALUES ('[\"https://www.who.int/a\"]'::jsonb, '${H1}', 'veriq_admin');
  "
pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "UPDATE public.crawl_jobs SET status = 'running' WHERE id = '${J1}';" >/dev/null
expect_fail "second concurrent running job blocked" "idx_crawl_jobs_single_active|duplicate key" \
  pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "UPDATE public.crawl_jobs SET status = 'running' WHERE id = '${J2}';"
expect_fail "concurrent cancel_requested job blocked" "idx_crawl_jobs_single_active|duplicate key" \
  pg_as_role veriq_api_admin "$API_ADMIN_PASS" veriq_verify_fresh -c "UPDATE public.crawl_jobs SET status = 'cancel_requested' WHERE id = '${J2}';"
pg_as_role veriq_crawler_rw "$CRAWLER_PASS" veriq_verify_fresh -c "UPDATE public.crawl_jobs SET status = 'completed' WHERE id = '${J1}';" >/dev/null
pg_as_role veriq_api_admin "$API_ADMIN_PASS" veriq_verify_fresh -c "
  INSERT INTO public.crawl_jobs (seed_urls_json, urls_hash, requested_by)
  VALUES ('[\"https://www.who.int/a\"]'::jsonb, '${H1}', 'veriq_admin');
" >/dev/null
echo "PASS: FTS A/B/C ranking, Bengali FTS, GIN index usability, trigger, FKs/CHECKs, and partial unique indexes verified"

echo "=== 7. Legacy Populated Upgrade & Data Preservation Test ==="
pg_super -d postgres -c "DROP DATABASE IF EXISTS veriq_verify_upgrade WITH (FORCE);"
pg_super -d postgres -c "CREATE DATABASE veriq_verify_upgrade ENCODING 'UTF8' TEMPLATE template0;"
pg_super -d veriq_verify_upgrade -f db/migrations/001_init_hybrid_schema.sql >/dev/null
pg_super -d veriq_verify_upgrade -f db/migrations/002_phase2_jobs_audit.sql >/dev/null

pg_super -d veriq_verify_upgrade <<'SQL'
DROP TABLE IF EXISTS public.schema_migrations;
CREATE OR REPLACE FUNCTION public.veriq_set_updated_at()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN NEW.updated_at = NOW(); RETURN NEW; END;
$$;
ALTER TABLE public.documents DROP COLUMN search_vector_en, DROP COLUMN search_vector_simple;
ALTER TABLE public.documents
  ADD COLUMN search_vector_en TSVECTOR GENERATED ALWAYS AS (
    to_tsvector('english'::regconfig, coalesce(title_original, '') || ' ' || coalesce(extracted_text, ''))
  ) STORED,
  ADD COLUMN search_vector_simple TSVECTOR GENERATED ALWAYS AS (
    to_tsvector('simple'::regconfig, coalesce(title_normalized, '') || ' ' || coalesce(normalized_text, ''))
  ) STORED;
INSERT INTO public.crawl_domains (domain, display_name, base_url, category_hint, primary_language)
VALUES ('worldbank.org', 'World Bank', 'https://www.worldbank.org', 'International Organization', 'en');
INSERT INTO public.documents (
  domain_id, canonical_url, url_hash, title_original, title_normalized, domain, category_hint, language,
  excerpt, extracted_text, normalized_text, content_sha256
) VALUES (
  (SELECT id FROM public.crawl_domains WHERE domain = 'worldbank.org'),
  'https://www.worldbank.org/legacy-1', encode(digest('legacy-1', 'sha256'), 'hex'),
  'Legacy Economic Review', 'legacy economic review', 'worldbank.org', 'International Organization', 'en',
  'UniqueExcerptTokenOnly খনিজশক্তি',
  'Standard macroeconomic statistics body text.', 'standard macroeconomic statistics body text.',
  encode(digest('legacy-1-c', 'sha256'), 'hex')
);
SQL

PRE_COUNT="$(pg_super -d veriq_verify_upgrade -tAc "SELECT count(*) FROM public.documents WHERE search_vector_en @@ plainto_tsquery('english', 'UniqueExcerptTokenOnly');")"
[ "$PRE_COUNT" = "0" ]

pg_super -d veriq_verify_upgrade -f db/migrations/003_phase1b_hardening_and_fts.sql >/dev/null
pg_super -d veriq_verify_upgrade -f db/roles/provision_all_roles.sql >/dev/null
pg_super -d veriq_verify_upgrade -f db/migrations/004_phase23a_persistent_frontier.sql >/dev/null
pg_super -d veriq_verify_upgrade -f db/migrations/005_phase23b_metadata_enrichment.sql >/dev/null
pg_super -d veriq_verify_upgrade -f db/migrations/006_anonymous_investigation_history.sql >/dev/null

POST_ROWS="$(pg_super -d veriq_verify_upgrade -tAc "SELECT count(*) FROM public.documents;")"
POST_EN="$(pg_super -d veriq_verify_upgrade -tAc "SELECT count(*) FROM public.documents WHERE search_vector_en @@ plainto_tsquery('english', 'UniqueExcerptTokenOnly');")"
POST_BN="$(pg_super -d veriq_verify_upgrade -tAc "SELECT count(*) FROM public.documents WHERE search_vector_simple @@ plainto_tsquery('simple', 'খনিজশক্তি');")"
UPG_TRIG="$(pg_super -d veriq_verify_upgrade -tAc "SELECT prosecdef || '|' || coalesce(array_to_string(proconfig, ','), '') FROM pg_proc WHERE oid = 'public.veriq_set_updated_at()'::regprocedure;")"
[ "$POST_ROWS" = "1" ] && [ "$POST_EN" = "1" ] && [ "$POST_BN" = "1" ] && [ "$UPG_TRIG" = "false|search_path=pg_catalog, public" ]
echo "PASS: Legacy populated upgrade preserved data, rebuilt FTS A/B/C weights, applied 004/005/006 with existing roles, and hardened trigger"

echo "=== 8. Out-of-Order Rejection, Conflict Rollback & Concurrent Advisory Lock ==="
pg_super -d postgres -c "DROP DATABASE IF EXISTS veriq_verify_negative WITH (FORCE);"
pg_super -d postgres -c "CREATE DATABASE veriq_verify_negative ENCODING 'UTF8' TEMPLATE template0;"

expect_fail "out-of-order 003 on empty DB" "Prerequisites missing" \
  pg_super -d veriq_verify_negative -f db/migrations/003_phase1b_hardening_and_fts.sql
NEG_TABLES="$(pg_super -d veriq_verify_negative -tAc "SELECT count(*) FROM pg_tables WHERE schemaname = 'public';")"
[ "$NEG_TABLES" = "0" ]

pg_super -d veriq_verify_negative -f db/migrations/001_init_hybrid_schema.sql >/dev/null
pg_super -d veriq_verify_negative -f db/migrations/002_phase2_jobs_audit.sql >/dev/null
pg_super -d veriq_verify_negative -c "
  INSERT INTO public.crawl_jobs (status, seed_urls_json, urls_hash, requested_by)
  VALUES
    ('running', '[\"https://www.who.int/c1\"]'::jsonb, encode(digest('c1', 'sha256'), 'hex'), 'admin'),
    ('running', '[\"https://www.who.int/c2\"]'::jsonb, encode(digest('c2', 'sha256'), 'hex'), 'admin');
" >/dev/null
expect_fail "003 rollback on existing active job conflict" "active crawl_jobs exist" \
  pg_super -d veriq_verify_negative -f db/migrations/003_phase1b_hardening_and_fts.sql
CONFLICT_IDX="$(pg_super -d veriq_verify_negative -tAc "SELECT count(*) FROM pg_indexes WHERE schemaname = 'public' AND indexname = 'idx_crawl_jobs_single_active';")"
CONFLICT_MIG="$(pg_super -d veriq_verify_negative -tAc "SELECT count(*) FROM public.schema_migrations WHERE version = '003';")"
[ "$CONFLICT_IDX" = "0" ] && [ "$CONFLICT_MIG" = "0" ]

pg_super -d postgres -c "DROP DATABASE IF EXISTS veriq_verify_concurrent WITH (FORCE);"
pg_super -d postgres -c "CREATE DATABASE veriq_verify_concurrent ENCODING 'UTF8' TEMPLATE template0;"
pg_super -d veriq_verify_concurrent -f db/migrations/001_init_hybrid_schema.sql >/dev/null
pg_super -d veriq_verify_concurrent -f db/migrations/002_phase2_jobs_audit.sql >/dev/null

pg_super -d veriq_verify_concurrent -f db/migrations/003_phase1b_hardening_and_fts.sql >"$WORK_DIR/c1.log" 2>&1 &
PID1=$!
pg_super -d veriq_verify_concurrent -f db/migrations/003_phase1b_hardening_and_fts.sql >"$WORK_DIR/c2.log" 2>&1 &
PID2=$!
wait "$PID1"
wait "$PID2"
CONC_MIG="$(pg_super -d veriq_verify_concurrent -tAc "SELECT count(*) FROM public.schema_migrations WHERE version = '003';")"
[ "$CONC_MIG" = "1" ]
echo "PASS: Out-of-order rejection, atomic rollback, and concurrent advisory-lock serialization verified"

echo "=== 9. Custom-Format Backup (pg_dump -Fc), pg_restore --list & Disposable Restore ==="
SRC_DOCS="$(pg_super -d veriq_verify_fresh -tAc "SELECT count(*) FROM public.documents;")"
DUMP_FILE="$WORK_DIR/veriq_fresh.dump"
pg_dump -Fc -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d veriq_verify_fresh -f "$DUMP_FILE"
pg_restore --list "$DUMP_FILE" >"$WORK_DIR/dump_toc.txt"
for required in "TABLE public documents" "TABLE public crawl_jobs" "TABLE public crawler_workers" "TABLE public audit_logs" "TABLE public schema_migrations" "TABLE public client_sessions" "TABLE public investigation_history" "TABLE public background_jobs" "TABLE public domain_events" "TABLE public chat_threads" "TABLE public chat_messages" "TABLE public api_idempotency_keys" "TABLE public organizations" "TABLE public organization_members" "TABLE public api_consumers" "TABLE public api_credentials" "TABLE public tenant_evidence_records" "idx_documents_search_en" "veriq_set_updated_at"; do
  if ! grep -q "$required" "$WORK_DIR/dump_toc.txt"; then
    echo "FAIL: Backup TOC missing $required" >&2
    exit 1
  fi
done

pg_super -d postgres -c "DROP DATABASE IF EXISTS veriq_verify_restored WITH (FORCE);"
pg_super -d postgres -c "CREATE DATABASE veriq_verify_restored ENCODING 'UTF8' TEMPLATE template0;"
pg_restore --exit-on-error -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d veriq_verify_restored "$DUMP_FILE"
RESTORED_DOCS="$(pg_super -d veriq_verify_restored -tAc "SELECT count(*) FROM public.documents;")"
RESTORED_MIGS="$(pg_super -d veriq_verify_restored -tAc "SELECT count(*) FROM public.schema_migrations;")"
[ "$RESTORED_DOCS" = "$SRC_DOCS" ] && [ "$RESTORED_MIGS" = "${#MIGRATION_FILES[@]}" ]
echo "PASS: Backup, archive TOC validation, and full disposable restore (${RESTORED_DOCS} docs) verified"

echo "=== 10. Real Python & Node.js PostgreSQL 18 Integration Tests (with TLS Handshake) ==="
pg_super -d postgres -c "DROP DATABASE IF EXISTS veriq_verify_integration WITH (FORCE);"
pg_super -d postgres -c "CREATE DATABASE veriq_verify_integration ENCODING 'UTF8' TEMPLATE template0;"
apply_migrations_with_ci_gateway_bootstrap veriq_verify_integration true
pg_super -d veriq_verify_integration -f db/roles/provision_all_roles.sql >/dev/null

build_loopback_dsn() {
  local role="$1"
  local pass="$2"
  local db="$3"
  PG_ROLE="$role" PG_PASS="$pass" PG_DB="$db" PG_HOST="$PGHOST" PG_PORT="$PGPORT" node -e '
    const u = new URL("postgresql://127.0.0.1");
    u.username = process.env.PG_ROLE || "";
    u.password = process.env.PG_PASS || "";
    u.hostname = process.env.PG_HOST || "127.0.0.1";
    u.port = process.env.PG_PORT || "5432";
    u.pathname = "/" + (process.env.PG_DB || "");
    process.stdout.write(u.toString());
  '
}

VERIQ_PG16_CRAWLER_DSN="$(build_loopback_dsn "veriq_crawler_rw" "$CRAWLER_PASS" "veriq_verify_integration")"
VERIQ_PG16_RO_DSN="$(build_loopback_dsn "veriq_api_ro" "$API_RO_PASS" "veriq_verify_integration")"
VERIQ_PG16_ADMIN_DSN="$(build_loopback_dsn "veriq_api_admin" "$API_ADMIN_PASS" "veriq_verify_integration")"
VERIQ_PG16_CLEANUP_DSN="$(build_loopback_dsn "$PGUSER" "$PGPASSWORD" "veriq_verify_integration")"

mask_secret "$VERIQ_PG16_CRAWLER_DSN"
mask_secret "$VERIQ_PG16_RO_DSN"
mask_secret "$VERIQ_PG16_ADMIN_DSN"
mask_secret "$VERIQ_PG16_CLEANUP_DSN"

export VERIQ_PG16_LIVE_TESTS=1
export VERIQ_PG16_CRAWLER_DSN
export VERIQ_PG16_RO_DSN
export VERIQ_PG16_ADMIN_DSN
export VERIQ_PG16_CLEANUP_DSN

if [ "$VERIFY_MODE" = "ci" ]; then
  export VERIQ_PG16_TLS_MODE="required"
  export VERIQ_PG16_TLS_CA_FILE="$VERIQ_PG_SSL_CA_FILE"
  export VERIQ_PG16_TLS_UNTRUSTED_CA_FILE="$VERIQ_PG_SSL_UNTRUSTED_CA_FILE"
elif [ -n "${VERIQ_PG_SSL_CA_FILE:-}" ] && [ -f "${VERIQ_PG_SSL_CA_FILE:-}" ]; then
  export VERIQ_PG16_TLS_MODE="required"
  export VERIQ_PG16_TLS_CA_FILE="$VERIQ_PG_SSL_CA_FILE"
  export VERIQ_PG16_TLS_UNTRUSTED_CA_FILE="${VERIQ_PG_SSL_UNTRUSTED_CA_FILE:-}"
else
  export VERIQ_PG16_TLS_MODE="optional"
  echo "INFO [local]: Real PostgreSQL TLS handshake check skipped (set VERIQ_PG_SSL_CA_FILE to enable live TLS verification)."
fi

echo "--- Running Python live PostgreSQL 18 integration suite ---"
"$PYTHON_BIN" -m unittest tests/postgres_live_integration_test.py -v 2>&1 | tee "$WORK_DIR/py_live.out"
if grep -qE 'skipped=' "$WORK_DIR/py_live.out"; then
  echo "FAIL: Live Python PostgreSQL 18 tests unexpectedly skipped!" >&2
  exit 1
fi
echo "PASS: Real Python PostgreSQL 18 integration tests passed"

echo "--- Running Node.js live PostgreSQL 18 & TLS handshake suite ---"
npx --no-install tsx --test tests/postgresLiveIntegration.test.ts 2>&1 | tee "$WORK_DIR/node_live.out"
if grep -qE '# skipped [1-9]' "$WORK_DIR/node_live.out"; then
  echo "FAIL: Live Node.js PostgreSQL 18 tests unexpectedly skipped!" >&2
  exit 1
fi
if [ "$VERIQ_PG16_TLS_MODE" = "required" ]; then
  echo "PASS: Real Node.js PostgreSQL 18 & TLS handshake tests passed"
else
  echo "PASS: Real Node.js PostgreSQL 18 integration tests passed (local non-TLS mode)"
fi

echo "ALL_PG16_VERIFICATION_CHECKS_PASSED"
