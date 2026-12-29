import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  formatSafeHistoryDbTargetSummary,
  inspectHistoryDbTarget,
} from '../server/services/historyDbDiagnostics.js';
import { logSafeHistoryPersistenceFailure } from '../server/services/historyPersistence.js';
import {
  InProcessBackgroundJobQueue,
  PostgresBackgroundJobStore,
} from '../server/services/jobQueue.js';
import {
  AUTH_DIAG_CONFIRM_ENV,
  AUTH_DIAG_CONFIRM_VALUE,
  AUTH_DIAG_QUERY,
  parseAuthDiagCliArgs,
  runHistoryAuthDiagnostic,
} from '../scripts/diagnose-history-auth.js';

const SECRET_PW = 'UltraSecretHistoryPw_9988!';
const PRIMARY_PW = 'PrimaryAdminSecret_7766!';
const PG_ENV_PW = 'AmbientPgPassword_5544!';

describe('History/Worker DB Auth Diagnostics (Offline)', () => {
  it('resolves DATABASE_URL_HISTORY without leaking passwords or falling back to DATABASE_URL in prod', () => {
    const prodEnv: NodeJS.ProcessEnv = {
      NODE_ENV: 'production',
      DATABASE_URL_HISTORY: `postgresql://veriq_api_history:${encodeURIComponent(SECRET_PW)}@ep-migtest.us-east-2.aws.neon.tech:5432/neondb?sslmode=verify-full&channel_binding=require`,
      DATABASE_URL: `postgresql://neondb_owner:${encodeURIComponent(PRIMARY_PW)}@ep-other.us-east-2.aws.neon.tech:5432/neondb?sslmode=verify-full`,
    };

    const diag = inspectHistoryDbTarget(prodEnv);
    assert.equal(diag.selectedEnvVar, 'DATABASE_URL_HISTORY');
    assert.equal(diag.hostname, 'ep-migtest.us-east-2.aws.neon.tech');
    assert.equal(diag.port, '5432');
    assert.equal(diag.database, 'neondb');
    assert.equal(diag.username, 'veriq_api_history');
    assert.equal(diag.sslMode, 'verify-full(url:verify-full)');
    assert.equal(diag.passwordPresent, true);
    assert.equal(diag.passwordSource, 'dsn');
    assert.equal(diag.doubleEncodedHint, false);
    assert.equal(diag.unencodedPercentHint, false);
    assert.equal(diag.whitespaceHint, false);
    assert.equal(diag.isPoolerEndpoint, false);
    assert.equal(diag.hasChannelBindingParam, true);
    assert.equal(diag.hasEndpointOption, false);
    assert.equal(diag.parseError, null);
    assert.equal(diag.sameHostAsDatabaseUrl, false);
    assert.equal(diag.sameDatabaseAsDatabaseUrl, true);
    assert.equal(diag.sameUserAsDatabaseUrl, false);

    const summary = formatSafeHistoryDbTargetSummary(diag, false);
    const json = JSON.stringify(diag);
    for (const secret of [SECRET_PW, PRIMARY_PW, encodeURIComponent(SECRET_PW), 'postgresql://']) {
      assert.equal(summary.includes(secret), false);
      assert.equal(json.includes(secret), false);
    }
    assert.match(summary, /env=DATABASE_URL_HISTORY/);
    assert.match(summary, /sameHostAsDATABASE_URL=false/);
    assert.match(summary, /authOk=false/);
  });

  it('refuses DATABASE_URL fallback in production when DATABASE_URL_HISTORY is absent', () => {
    const prodEnv: NodeJS.ProcessEnv = {
      NODE_ENV: 'production',
      ALLOW_SHARED_HISTORY_DATABASE_URL: 'true',
      DATABASE_URL: `postgresql://neondb_owner:${PRIMARY_PW}@ep-prod.neon.tech/neondb?sslmode=verify-full`,
    };
    const diag = inspectHistoryDbTarget(prodEnv);
    assert.equal(diag.selectedEnvVar, 'NONE');
    assert.equal(diag.hostname, null);
    assert.equal(diag.passwordPresent, false);
    assert.equal(diag.passwordSource, 'none');
  });

  it('detects empty DSN password falling back to ambient PGPASSWORD and flags encoding/whitespace hints', () => {
    const envWithPgFallback: NodeJS.ProcessEnv = {
      NODE_ENV: 'production',
      DATABASE_URL_HISTORY: 'postgresql://veriq_api_history:@ep-migtest-pooler.neon.tech/neondb?sslmode=verify-full&options=endpoint%3Dep-migtest',
      PGPASSWORD: PG_ENV_PW,
    };
    const diagFallback = inspectHistoryDbTarget(envWithPgFallback);
    assert.equal(diagFallback.passwordPresent, false);
    assert.equal(diagFallback.passwordSource, 'pgpassword_env');
    assert.equal(diagFallback.isPoolerEndpoint, true);
    assert.equal(diagFallback.hasEndpointOption, true);
    assert.equal(formatSafeHistoryDbTargetSummary(diagFallback).includes(PG_ENV_PW), false);

    const envDoubleEncoded: NodeJS.ProcessEnv = {
      NODE_ENV: 'production',
      DATABASE_URL_HISTORY: 'postgresql://veriq_api_history:abc%252Bdef@ep-migtest.neon.tech/neondb?sslmode=verify-full',
    };
    const diagDouble = inspectHistoryDbTarget(envDoubleEncoded);
    assert.equal(diagDouble.doubleEncodedHint, true);
    assert.equal(diagDouble.unencodedPercentHint, false);

    const envWhitespace: NodeJS.ProcessEnv = {
      NODE_ENV: 'production',
      DATABASE_URL_HISTORY: 'postgresql://veriq_api_history:secretPass123%20@ep-migtest.neon.tech/neondb?sslmode=verify-full',
    };
    const diagWs = inspectHistoryDbTarget(envWhitespace);
    assert.equal(diagWs.whitespaceHint, true);
  });

  it('runs dry-run without opening connections and gates --connect behind explicit confirmation', async () => {
    assert.deepEqual(parseAuthDiagCliArgs([]), { connect: false });
    assert.deepEqual(parseAuthDiagCliArgs(['--dry-run']), { connect: false });
    assert.deepEqual(parseAuthDiagCliArgs(['--connect']), { connect: true });
    assert.throws(() => parseAuthDiagCliArgs(['--invalid']));

    let connectCalls = 0;
    const baseEnv: NodeJS.ProcessEnv = {
      NODE_ENV: 'production',
      DATABASE_URL_HISTORY: `postgresql://veriq_api_history:${SECRET_PW}@ep-migtest.neon.tech/neondb?sslmode=verify-full`,
    };

    const dryRes = await runHistoryAuthDiagnostic({
      env: baseEnv,
      connect: false,
      createAdapter: () => {
        connectCalls += 1;
        throw new Error('Should never be called in dry_run');
      },
    });
    assert.equal(dryRes.mode, 'dry_run');
    assert.equal(dryRes.authOk, null);
    assert.equal(connectCalls, 0);

    const unconfirmed = await runHistoryAuthDiagnostic({
      env: baseEnv,
      connect: true,
      createAdapter: () => {
        connectCalls += 1;
        throw new Error('Should never be called without confirmation');
      },
    });
    assert.equal(unconfirmed.authOk, false);
    assert.equal(unconfirmed.errorCode, 'CONFIRMATION_REQUIRED');
    assert.equal(connectCalls, 0);
  });

  it('executes strictly SELECT current_user, current_database(); via readOnlyQuery and handles 28P01 safely', async () => {
    const confirmedEnv: NodeJS.ProcessEnv = {
      NODE_ENV: 'production',
      [AUTH_DIAG_CONFIRM_ENV]: AUTH_DIAG_CONFIRM_VALUE,
      DATABASE_URL_HISTORY: `postgresql://veriq_api_history:${encodeURIComponent(SECRET_PW)}@ep-migtest.neon.tech/neondb?sslmode=verify-full`,
    };

    const seenQueries: string[] = [];
    let closed = false;
    const okRes = await runHistoryAuthDiagnostic({
      env: confirmedEnv,
      connect: true,
      createAdapter: () => ({
        readOnlyQuery: async <T,>(sql: string) => {
          seenQueries.push(sql);
          return {
            rows: [{ current_user: 'veriq_api_history', current_database: 'neondb' } as T],
          };
        },
        close: async () => {
          closed = true;
        },
      }),
    });
    assert.deepEqual(seenQueries, [AUTH_DIAG_QUERY]);
    assert.equal(closed, true);
    assert.equal(okRes.authOk, true);
    assert.equal(okRes.currentUser, 'veriq_api_history');
    assert.equal(okRes.currentDatabase, 'neondb');
    assert.match(okRes.summary, /authOk=true/);
    assert.equal(okRes.summary.includes(SECRET_PW), false);

    let failClosed = false;
    const failRes = await runHistoryAuthDiagnostic({
      env: confirmedEnv,
      connect: true,
      createAdapter: () => ({
        readOnlyQuery: async () => {
          throw Object.assign(
            new Error(`password authentication failed for user "veriq_api_history" (${SECRET_PW})`),
            { code: '28P01' }
          );
        },
        close: async () => {
          failClosed = true;
        },
      }),
    });
    assert.equal(failClosed, true);
    assert.equal(failRes.authOk, false);
    assert.equal(failRes.errorCode, 'PG_28P01_AUTH_FAILED');
    assert.equal(failRes.errorCategory, 'auth_failed');
    assert.equal(failRes.summary.includes(SECRET_PW), false);
    assert.equal(JSON.stringify(failRes).includes(SECRET_PW), false);
  });

  it('emits safe target summary on 28P01 from both history persistence logger and background worker', async () => {
    const diagEnv: NodeJS.ProcessEnv = {
      NODE_ENV: 'production',
      DATABASE_URL_HISTORY: `postgresql://veriq_api_history:${encodeURIComponent(SECRET_PW)}@ep-migtest.neon.tech:5432/neondb?sslmode=verify-full`,
    };
    const origWarn = console.warn;
    const logs: string[] = [];
    console.warn = (...args: unknown[]) => {
      logs.push(args.map(String).join(' '));
    };

    try {
      const authErr = Object.assign(
        new Error(
          `password authentication failed for user "veriq_api_history" postgresql://veriq_api_history:${encodeURIComponent(SECRET_PW)}@ep-migtest.neon.tech/neondb`
        ),
        { code: '28P01' }
      );
      logSafeHistoryPersistenceFailure('history_save', authErr, 'postgres', diagEnv);
      assert.ok(logs.some((l) => l.includes('code=PG_28P01_AUTH_FAILED')));
      assert.ok(logs.some((l) => l.includes('[veriq-history-diag]') && l.includes('host=ep-migtest.neon.tech')));

      logs.length = 0;
      const store = new PostgresBackgroundJobStore({ getEnv: () => diagEnv });
      store.recoverAbandonedJobs = async () => {
        throw authErr;
      };
      const queue = new InProcessBackgroundJobQueue(store, { pollIntervalMs: 60_000 });
      queue.start();
      await new Promise((r) => setTimeout(r, 25));
      await queue.stop();

      assert.ok(logs.some((l) => l.includes('[veriq-job-worker]') && l.includes('(28P01)')));
      assert.ok(logs.some((l) => l.includes('[veriq-history-diag]') && l.includes('env=DATABASE_URL_HISTORY')));
      assert.equal(logs.join('\n').includes(SECRET_PW), false);
      assert.equal(logs.join('\n').includes('postgresql://'), false);
    } finally {
      console.warn = origWarn;
    }
  });

  it('detects and rejects query-parameter role/target overrides that make pg connect as neondb_owner', async () => {
    const { assertHistoryRuntimeDsnRole } = await import('../server/historyStore.js');
    const overrideCases = [
      `postgresql://veriq_api_history:${encodeURIComponent(SECRET_PW)}@ep-wispy-glitter-bonxzmb6.c-11.us-east-2.aws.neon.tech/neondb?sslmode=verify-full&user=neondb_owner`,
      `postgresql://veriq_api_history:${encodeURIComponent(SECRET_PW)}@ep-wispy-glitter-bonxzmb6.c-11.us-east-2.aws.neon.tech/neondb?sslmode=verify-full&options=-c%20role%3Dneondb_owner`,
      `postgresql://veriq_api_history:${encodeURIComponent(SECRET_PW)}@ep-wispy-glitter-bonxzmb6.c-11.us-east-2.aws.neon.tech/neondb?sslmode=verify-full&host=ep-other.neon.tech`,
      `postgresql://veriq_api_history:${encodeURIComponent(SECRET_PW)}@ep-wispy-glitter-bonxzmb6.c-11.us-east-2.aws.neon.tech/neondb?sslmode=verify-full&password=override`,
    ];

    for (const dsn of overrideCases) {
      const env: NodeJS.ProcessEnv = {
        NODE_ENV: 'production',
        HISTORY_REQUIRED_DB_ROLE: 'veriq_api_history',
        DATABASE_URL_HISTORY: dsn,
      };
      const diag = inspectHistoryDbTarget(env);
      const summary = formatSafeHistoryDbTargetSummary(diag);
      assert.equal(summary.includes(SECRET_PW), false);
      assert.equal(summary.includes('override'), false);
      assert.equal(
        diag.hasQueryUserOverride || diag.hasQueryOptionsRoleOverride || diag.hasQueryTargetOverride,
        true
      );
      if (dsn.includes('&user=neondb_owner')) {
        assert.equal(diag.username, 'veriq_api_history');
        assert.equal(diag.effectiveUser, 'neondb_owner');
        assert.equal(diag.hasQueryUserOverride, true);
      }
      assert.throws(() => assertHistoryRuntimeDsnRole(dsn, env));

      let connectCalls = 0;
      const res = await runHistoryAuthDiagnostic({
        env: { ...env, [AUTH_DIAG_CONFIRM_ENV]: AUTH_DIAG_CONFIRM_VALUE },
        connect: true,
        createAdapter: () => {
          connectCalls += 1;
          throw new Error('Must fail before opening any connection');
        },
      });
      assert.equal(connectCalls, 0);
      assert.equal(res.authOk, false);
      assert.equal(res.errorCode, 'ROLE_GUARD_REJECTED');
    }
  });

  it('fails immediately with ROLE_IDENTITY_MISMATCH when live current_user returns neondb_owner', async () => {
    const confirmedEnv: NodeJS.ProcessEnv = {
      NODE_ENV: 'production',
      HISTORY_REQUIRED_DB_ROLE: 'veriq_api_history',
      [AUTH_DIAG_CONFIRM_ENV]: AUTH_DIAG_CONFIRM_VALUE,
      DATABASE_URL_HISTORY: `postgresql://veriq_api_history:${encodeURIComponent(SECRET_PW)}@ep-wispy-glitter-bonxzmb6.c-11.us-east-2.aws.neon.tech/neondb?sslmode=verify-full`,
    };

    let closed = false;
    const mismatchRes = await runHistoryAuthDiagnostic({
      env: confirmedEnv,
      connect: true,
      createAdapter: () => ({
        readOnlyQuery: async <T,>() => ({
          rows: [{ current_user: 'neondb_owner', current_database: 'neondb' } as T],
        }),
        close: async () => {
          closed = true;
        },
      }),
    });
    assert.equal(closed, true);
    assert.equal(mismatchRes.authOk, false);
    assert.equal(mismatchRes.expectedUser, 'veriq_api_history');
    assert.equal(mismatchRes.currentUser, 'neondb_owner');
    assert.equal(mismatchRes.currentDatabase, 'neondb');
    assert.equal(mismatchRes.errorCode, 'ROLE_IDENTITY_MISMATCH');
    assert.equal(mismatchRes.errorCategory, 'auth_failed');
    assert.match(mismatchRes.summary, /authOk=false/);
    assert.equal(mismatchRes.summary.includes(SECRET_PW), false);
  });
});
