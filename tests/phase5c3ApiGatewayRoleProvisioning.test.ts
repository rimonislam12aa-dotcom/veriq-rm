import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import {
  API_GATEWAY_ALLOW_ROTATION_ENV,
  API_GATEWAY_PROD_APPROVAL_ENV,
  API_GATEWAY_PROD_APPROVAL_VALUE,
  API_GATEWAY_ROLE_NAME,
  API_GATEWAY_ROLE_PROVISION_CONFIRM_ENV,
  API_GATEWAY_ROLE_PROVISION_CONFIRM_VALUE,
  API_GATEWAY_TARGET_ENV,
  API_GATEWAY_VERIFIER_ENV,
  GATEWAY_DENIED_UNRELATED_TABLES,
  buildSafeApiGatewayPsqlInvocation,
  parseApiGatewayCliArgs,
  redactApiGatewayProvisionLog,
  runGuardedApiGatewayRoleProvision,
  validateApiGatewayRoleProvisionConfig,
} from '../scripts/provision-api-gateway-role.js';
import {
  createApiKeyAuthService,
  generateApiKey,
} from '../server/services/api/apiAuth.js';
import { classifyError } from '../server/services/api/apiError.js';
import {
  type ApiCredentialStore,
  ApiGatewayRoleError,
  FORBIDDEN_API_GATEWAY_DB_ROLES,
  PostgresApiCredentialStore,
  resolveApiGatewayDsn,
} from '../server/services/api/apiTenantStore.js';
import { requestContextMiddleware } from '../server/services/api/requestContext.js';
import {
  EXPECTED_NEON_BRANCH_ID_ENV,
  EXPECTED_NEON_PROJECT_ID_ENV,
  NeonBranchGuardError,
} from '../server/services/neonBranchGuard.js';

const ROOT = process.cwd();
const TEST_PROJECT = 'bold-snow-20941383';
const TEST_BRANCH = 'br-hidden-thunder-boet26x6';
const TEST_HOST = 'ep-hidden-thunder-test.us-east-1.aws.neon.tech';
const PROD_DIRECT_HOST = 'ep-primary-prod.us-east-1.aws.neon.tech';
const PROD_POOLER_HOST = 'ep-primary-prod-pooler.us-east-1.aws.neon.tech';
const SAMPLE_VERIFIER = [
  'SCRAM-SHA-256',
  '4096:c2FsdHNhbHRzYWx0',
  'c3RvcmVka2V5c3RvcmVka2V5:c2VydmVya2V5c2VydmVya2V5',
].join('$');
const ADMIN_PW = 'OwnerSecret_TestOnly_99!';
const GW_PW = 'GatewaySecret_TestOnly_88!';
const CP_PW = 'ControlPlaneSecret_TestOnly_77!';
const HIST_PW = 'HistorySecret_TestOnly_66!';

function buildTestBranchEnv(
  overrides: Record<string, string | undefined> = {}
): NodeJS.ProcessEnv {
  return {
    [API_GATEWAY_ROLE_PROVISION_CONFIRM_ENV]: API_GATEWAY_ROLE_PROVISION_CONFIRM_VALUE,
    [API_GATEWAY_TARGET_ENV]: 'migration-test',
    [API_GATEWAY_VERIFIER_ENV]: SAMPLE_VERIFIER,
    VERIQ_MIGRATION_ALLOWED_HOST: TEST_HOST,
    VERIQ_MIGRATION_BLOCKED_HOSTS: `${PROD_DIRECT_HOST},${PROD_POOLER_HOST}`,
    [EXPECTED_NEON_PROJECT_ID_ENV]: TEST_PROJECT,
    [EXPECTED_NEON_BRANCH_ID_ENV]: TEST_BRANCH,
    ADMIN_DIRECT_DATABASE_URL: `postgresql://neondb_owner:${encodeURIComponent(ADMIN_PW)}@${TEST_HOST}:5432/neondb?sslmode=verify-full`,
    VERIQ_API_GATEWAY_DATABASE_URL: `postgresql://veriq_api_gateway:${encodeURIComponent(GW_PW)}@${TEST_HOST}:5432/neondb?sslmode=verify-full`,
    VERIQ_API_CONTROL_PLANE_DATABASE_URL: `postgresql://veriq_api_control_plane:${encodeURIComponent(CP_PW)}@${TEST_HOST}:5432/neondb?sslmode=verify-full`,
    DATABASE_URL_HISTORY: `postgresql://veriq_api_history:${encodeURIComponent(HIST_PW)}@${TEST_HOST}:5432/neondb?sslmode=verify-full`,
    ...overrides,
  };
}

function createMockAdminAdapter(options?: {
  roleExists?: boolean;
  has012Tables?: boolean;
  projectId?: string;
  branchId?: string;
  currentUser?: string;
  compliant?: boolean;
  leakTable?: string;
  membershipCount?: number;
  ownedObjectsCount?: number;
  roInherit?: boolean;
}) {
  const executedSql: string[] = [];
  const roleExists = options?.roleExists ?? false;
  const has012Tables = options?.has012Tables ?? true;
  const compliant = options?.compliant ?? true;
  let createdAfterPsql = roleExists;

  const adapter = {
    executedSql,
    markRoleCreated: () => {
      createdAfterPsql = true;
    },
    query: async (sql: string) => {
      executedSql.push(sql);
      if (/current_setting\('neon\.project_id'/i.test(sql)) {
        return {
          rows: [
            {
              db_name: 'neondb',
              db_user: options?.currentUser ?? 'neondb_owner',
              server_addr: '127.0.0.1',
              server_port: 5432,
              neon_project_id: options?.projectId ?? TEST_PROJECT,
              neon_branch_id: options?.branchId ?? TEST_BRANCH,
              role_exists: createdAfterPsql,
              has_012_tables: has012Tables,
            },
          ],
        };
      }
      if (/FROM pg_catalog\.pg_roles r/i.test(sql)) {
        if (!createdAfterPsql) return { rows: [] };
        return {
          rows: [
            {
              rolcanlogin: true,
              rolinherit: options?.roInherit ?? false,
              rolsuper: false,
              rolcreatedb: false,
              rolcreaterole: false,
              rolreplication: false,
              rolbypassrls: false,
              membership_count: options?.membershipCount ?? 0,
              owned_objects_count: options?.ownedObjectsCount ?? 0,
              can_connect_db: true,
              can_create_db: false,
              can_create_public: false,
              orgs_ok: compliant,
              consumers_ok: true,
              creds_ok: true,
              idempotency_ok: true,
              jobs_ok: true,
              evidence_ok: true,
              rate_limit_ok: true,
              concurrency_ok: true,
              usage_events_ok: true,
            },
          ],
        };
      }
      if (/AS has_any_priv/i.test(sql)) {
        const isLeaked =
          Boolean(options?.leakTable) && sql.includes(`'${options?.leakTable}'`);
        return {
          rows: [{ tbl_exists: true, has_any_priv: isLeaked }],
        };
      }
      return { rows: [] };
    },
    close: async () => undefined,
  };
  return adapter;
}

describe('Phase 5C.3: Permanent veriq_api_gateway Role Provisioning', () => {
  it('verifies migrations 011–018 define zero sequences for API gateway tables (UUIDv7 only)', () => {
    const migDir = path.join(ROOT, 'db/migrations');
    const files = fs
      .readdirSync(migDir)
      .filter((f) => /^(01[1235678])_.*\.sql$/.test(f));
    assert.ok(files.length >= 6);
    for (const file of files) {
      const sql = fs.readFileSync(path.join(migDir, file), 'utf8');
      assert.doesNotMatch(
        sql,
        /\b(?:CREATE\s+SEQUENCE|BIGSERIAL|SMALLSERIAL|SERIAL)\b/i,
        `Unexpected sequence in ${file}`
      );
    }
  });

  it('provisions a missing veriq_api_gateway role with 006 + 007 and passes strict post-provision audit', async () => {
    const psqlCalls: string[] = [];
    const adapter = createMockAdminAdapter({ roleExists: false, has012Tables: true });

    const res = await runGuardedApiGatewayRoleProvision({
      env: buildTestBranchEnv(),
      rootDir: ROOT,
      createAdapter: () => adapter,
      executePsql: ({ sqlFilePath }) => {
        psqlCalls.push(path.basename(sqlFilePath));
        adapter.markRoleCreated();
      },
    });

    assert.equal(res.mode, 'provisioned');
    assert.equal(res.targetEnvironment, 'migration-test');
    assert.deepEqual(psqlCalls, [
      '006_api_consumer_role_grants.sql',
      '007_api_distributed_runtime_grants.sql',
    ]);
    assert.equal(res.report?.roleName, API_GATEWAY_ROLE_NAME);
    assert.equal(res.report?.compliant, true);
    assert.equal(res.report?.canLogin, true);
    assert.equal(res.report?.noInherit, true);
    assert.equal(res.report?.noPrivilegedFlags, true);
    assert.equal(res.report?.membershipCount, 0);
    assert.equal(res.report?.ownedObjectsCount, 0);
    assert.equal(res.report?.distributedRuntimeGrantsApplied, true);
    assert.equal(res.report?.verifiedTables.length, 9);
    assert.equal(res.report?.deniedUnrelatedTables.length, GATEWAY_DENIED_UNRELATED_TABLES.length);
  });

  it('refuses to silently overwrite an existing role credential unless explicitly opted in', async () => {
    const psqlCalls: string[] = [];
    const existingAdapter = createMockAdminAdapter({ roleExists: true, has012Tables: true });

    await assert.rejects(
      () =>
        runGuardedApiGatewayRoleProvision({
          env: buildTestBranchEnv(),
          rootDir: ROOT,
          createAdapter: () => existingAdapter,
          executePsql: ({ sqlFilePath }) => {
            psqlCalls.push(path.basename(sqlFilePath));
          },
        }),
      (err: unknown) =>
        err instanceof NeonBranchGuardError && err.code === 'ROLE_ALREADY_EXISTS'
    );
    assert.equal(psqlCalls.length, 0);

    // Explicit opt-in allows intentional rotation
    const rotated = await runGuardedApiGatewayRoleProvision({
      env: buildTestBranchEnv({ [API_GATEWAY_ALLOW_ROTATION_ENV]: 'true' }),
      rootDir: ROOT,
      allowRotatePassword: true,
      createAdapter: () => existingAdapter,
      executePsql: ({ sqlFilePath }) => {
        psqlCalls.push(path.basename(sqlFilePath));
      },
    });
    assert.equal(rotated.mode, 'provisioned');
    assert.deepEqual(psqlCalls, [
      '006_api_consumer_role_grants.sql',
      '007_api_distributed_runtime_grants.sql',
    ]);
  });

  it('supports strictly read-only --verify-only mode without requiring verifier or confirmation', async () => {
    const missingEnv = buildTestBranchEnv({
      [API_GATEWAY_ROLE_PROVISION_CONFIRM_ENV]: undefined,
      [API_GATEWAY_VERIFIER_ENV]: undefined,
    });
    const missingAdapter = createMockAdminAdapter({ roleExists: false });

    const missingResult = await runGuardedApiGatewayRoleProvision({
      env: missingEnv,
      rootDir: ROOT,
      verifyOnly: true,
      createAdapter: () => missingAdapter,
    });
    assert.equal(missingResult.mode, 'verified');
    assert.equal(missingResult.report?.exists, false);
    assert.equal(missingResult.report?.compliant, false);
    assert.ok(missingAdapter.executedSql.some((s) => /BEGIN READ ONLY/i.test(s)));
    assert.ok(missingAdapter.executedSql.some((s) => /ROLLBACK/i.test(s)));

    // Detects privilege drift on unrelated tables and rolinherit=true
    const driftAdapter = createMockAdminAdapter({
      roleExists: true,
      roInherit: true,
      membershipCount: 1,
      leakTable: 'public.users',
    });
    const driftResult = await runGuardedApiGatewayRoleProvision({
      env: missingEnv,
      rootDir: ROOT,
      verifyOnly: true,
      createAdapter: () => driftAdapter,
    });
    assert.equal(driftResult.report?.compliant, false);
    assert.ok(driftResult.report?.violations.some((v) => /NOINHERIT/i.test(v)));
    assert.ok(driftResult.report?.violations.some((v) => /pg_auth_members/i.test(v)));
    assert.ok(driftResult.report?.violations.some((v) => /public\.users/i.test(v)));
  });

  it('enforces distinct usernames and passwords across admin, gateway, control-plane, and history DSNs', () => {
    // Reusing control-plane role for gateway DSN fails
    assert.throws(
      () =>
        validateApiGatewayRoleProvisionConfig(
          buildTestBranchEnv({
            VERIQ_API_GATEWAY_DATABASE_URL: `postgresql://veriq_api_control_plane:${encodeURIComponent(GW_PW)}@${TEST_HOST}:5432/neondb?sslmode=verify-full`,
          }),
          ROOT
        ),
      /must authenticate as veriq_api_gateway/i
    );

    // Reusing password between history and gateway fails
    assert.throws(
      () =>
        validateApiGatewayRoleProvisionConfig(
          buildTestBranchEnv({
            DATABASE_URL_HISTORY: `postgresql://veriq_api_history:${encodeURIComponent(GW_PW)}@${TEST_HOST}:5432/neondb?sslmode=verify-full`,
          }),
          ROOT
        ),
      /distinct passwords/i
    );

    // Reusing admin role for control-plane fails
    assert.throws(
      () =>
        validateApiGatewayRoleProvisionConfig(
          buildTestBranchEnv({
            VERIQ_API_CONTROL_PLANE_DATABASE_URL: `postgresql://neondb_owner:${encodeURIComponent(CP_PW)}@${TEST_HOST}:5432/neondb?sslmode=verify-full`,
          }),
          ROOT
        ),
      /separate role/i
    );

    // Forbidden sibling role as VERIQ_API_GATEWAY_REQUIRED_DB_ROLE fails
    assert.throws(
      () =>
        validateApiGatewayRoleProvisionConfig(
          buildTestBranchEnv({
            VERIQ_API_GATEWAY_REQUIRED_DB_ROLE: 'veriq_api_history',
          }),
          ROOT
        ),
      /cannot be a forbidden/i
    );
  });

  it('protects Production branch with dual confirmation, blocked hosts, direct-only check, and identity match', async () => {
    // Targeting blocked prod host in migration-test mode fails
    assert.throws(
      () =>
        validateApiGatewayRoleProvisionConfig(
          buildTestBranchEnv({
            ADMIN_DIRECT_DATABASE_URL: `postgresql://neondb_owner:${encodeURIComponent(ADMIN_PW)}@${PROD_DIRECT_HOST}:5432/neondb?sslmode=verify-full`,
            VERIQ_MIGRATION_ALLOWED_HOST: PROD_DIRECT_HOST,
          }),
          ROOT
        ),
      /blocked Production host/i
    );

    // Targeting pooler endpoint fails
    assert.throws(
      () =>
        validateApiGatewayRoleProvisionConfig(
          buildTestBranchEnv({
            ADMIN_DIRECT_DATABASE_URL: `postgresql://neondb_owner:${encodeURIComponent(ADMIN_PW)}@ep-hidden-thunder-test-pooler.us-east-1.aws.neon.tech:5432/neondb?sslmode=verify-full`,
            VERIQ_MIGRATION_ALLOWED_HOST: 'ep-hidden-thunder-test-pooler.us-east-1.aws.neon.tech',
          }),
          ROOT
        ),
      /direct non-pooler/i
    );

    // Production target requires explicit production approval env
    const prodBase = {
      [API_GATEWAY_TARGET_ENV]: 'production',
      [API_GATEWAY_ROLE_PROVISION_CONFIRM_ENV]: API_GATEWAY_ROLE_PROVISION_CONFIRM_VALUE,
      [API_GATEWAY_VERIFIER_ENV]: SAMPLE_VERIFIER,
      VERIQ_PRODUCTION_ALLOWED_HOST: PROD_DIRECT_HOST,
      VERIQ_PRODUCTION_EXPECTED_NEON_PROJECT_ID: 'prod-proj-id',
      VERIQ_PRODUCTION_EXPECTED_NEON_BRANCH_ID: 'br-prod-id',
      ADMIN_DIRECT_DATABASE_URL: `postgresql://neondb_owner:${encodeURIComponent(ADMIN_PW)}@${PROD_DIRECT_HOST}:5432/neondb?sslmode=verify-full`,
    };
    assert.throws(
      () => validateApiGatewayRoleProvisionConfig(prodBase, ROOT),
      (err: unknown) =>
        err instanceof NeonBranchGuardError && err.code === 'MISSING_PROD_APPROVAL'
    );

    const validatedProd = validateApiGatewayRoleProvisionConfig(
      {
        ...prodBase,
        [API_GATEWAY_PROD_APPROVAL_ENV]: API_GATEWAY_PROD_APPROVAL_VALUE,
      },
      ROOT
    );
    assert.equal(validatedProd.targetEnvironment, 'production');

    // Mismatched server-reported branch_id aborts before psql runs
    let psqlRan = false;
    await assert.rejects(
      () =>
        runGuardedApiGatewayRoleProvision({
          env: buildTestBranchEnv(),
          rootDir: ROOT,
          createAdapter: () => createMockAdminAdapter({ branchId: 'br-wrong-branch' }),
          executePsql: () => {
            psqlRan = true;
          },
        }),
      (err: unknown) =>
        err instanceof NeonBranchGuardError && err.code === 'BRANCH_MISMATCH'
    );
    assert.equal(psqlRan, false);
  });

  it('strips admin password from psql args and redacts sensitive secrets/verifiers/hosts from logs', () => {
    const plan = buildSafeApiGatewayPsqlInvocation({
      adminDsn: `postgresql://neondb_owner:${encodeURIComponent(ADMIN_PW)}@${TEST_HOST}:5432/neondb?sslmode=verify-full`,
      sqlFilePath: path.join(ROOT, 'db/roles/006_api_consumer_role_grants.sql'),
      verifier: SAMPLE_VERIFIER,
    });
    assert.equal(plan.args.join(' ').includes(ADMIN_PW), false);
    assert.equal(plan.args.join(' ').includes(SAMPLE_VERIFIER), false);
    assert.equal(plan.envOverrides.PGPASSWORD, ADMIN_PW);
    assert.equal(plan.envOverrides.PGSSLMODE, 'verify-full');
    assert.equal(plan.envOverrides[API_GATEWAY_VERIFIER_ENV], SAMPLE_VERIFIER);

    const scrubbed = redactApiGatewayProvisionLog(
      `Failed on ${TEST_HOST} with ${SAMPLE_VERIFIER} and postgresql://neondb_owner:${ADMIN_PW}@${TEST_HOST}/neondb`
    );
    assert.equal(scrubbed.includes(TEST_HOST), false);
    assert.equal(scrubbed.includes(SAMPLE_VERIFIER), false);
    assert.equal(scrubbed.includes(ADMIN_PW), false);

    assert.throws(
      () => parseApiGatewayCliArgs(['--verify-only', '--allow-rotate-password']),
      /cannot be combined/i
    );
  });

  it('fails closed when gateway DSN is missing or resolves to a forbidden/mismatched role (HTTP 503)', async () => {
    assert.equal(FORBIDDEN_API_GATEWAY_DB_ROLES.has('veriq_api_control_plane'), true);
    assert.equal(FORBIDDEN_API_GATEWAY_DB_ROLES.has('veriq_api_history'), true);
    assert.equal(FORBIDDEN_API_GATEWAY_DB_ROLES.has('neondb_owner'), true);

    assert.equal(resolveApiGatewayDsn({ NODE_ENV: 'production' }), null);
    const unconfiguredStore = new PostgresApiCredentialStore({
      getEnv: () => ({
        NODE_ENV: 'production',
        VERIQ_STORAGE_BACKEND: 'postgres',
        VERIQ_API_GATEWAY_DATABASE_URL: undefined,
      }),
    });
    assert.equal(unconfiguredStore.isGatewayConfigured(), false);
    assert.equal(unconfiguredStore.isConfigured(), false);

    const roleErr = new ApiGatewayRoleError('Gateway DB role mismatch.');
    const classified = classifyError(roleErr);
    assert.equal(classified.statusCode, 503);
    assert.equal(classified.code, 'API_GATEWAY_ROLE_MISMATCH');

    const pepper = 'veriq_phase5c3_test_pepper_32_characters_minimum_ok';
    const env = { VERIQ_API_KEY_PEPPER: pepper, VERIQ_API_KEY_PEPPER_VERSION: '1' };
    const issued = generateApiKey({ environment: 'test', env });

    const brokenStore = {
      backend: 'postgres',
      isConfigured: () => true,
      findAuthRecordByPublicKeyId: async () => {
        throw new ApiGatewayRoleError('unexpected runtime role');
      },
      touchCredentialLastUsedAt: async () => undefined,
      close: async () => undefined,
    } as unknown as ApiCredentialStore;

    const app = express();
    app.use(requestContextMiddleware());
    const authService = createApiKeyAuthService({
      getEnv: () => env,
      credentialStore: brokenStore,
    });
    app.use('/api/v1', authService.createOptionalAuthMiddleware());
    app.get('/api/v1/protected', (_req, res) => {
      res.json({ ok: true });
    });

    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    assert(addr && typeof addr === 'object');
    try {
      const resp = await fetch(`http://127.0.0.1:${addr.port}/api/v1/protected`, {
        headers: { 'X-API-Key': issued.plaintextKey },
      });
      assert.equal(resp.status, 503);
      const body = (await resp.json()) as { ok: boolean; code: string };
      assert.equal(body.ok, false);
      assert.equal(body.code, 'API_GATEWAY_ROLE_MISMATCH');
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
    }
  });
});
