import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { redactSensitiveText } from '../server/redaction.js';
import { NeonBranchGuardError, validateHistoryLiveTestEnv } from '../server/services/neonBranchGuard.js';

export interface HistoryLivePreflightResult {
  ok: boolean;
  code: string | null;
  summaryLine: string;
}

/**
 * Pure zero-connection preflight for local isolated runs and diagnostics.
 * Validates the complete History Neon test environment contract and reports
 * strictly non-secret diagnostic codes and status metadata.
 */
export function runHistoryLivePreflight(
  env: NodeJS.ProcessEnv = process.env
): HistoryLivePreflightResult {
  try {
    const validated = validateHistoryLiveTestEnv(env);
    const adminStatus = validated.adminTarget ? 'configured_isolated' : 'not_configured';
    return {
      ok: true,
      code: null,
      summaryLine:
        `Preflight PASS: role=${validated.runtimeTarget.username || validated.requiredRole}, ` +
        `ssl=verify-full, host_match=true, prod_blocked=true, admin_url=${adminStatus}.`,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const code = err instanceof NeonBranchGuardError ? err.code : 'PREFLIGHT_BLOCKED';
    return {
      ok: false,
      code,
      summaryLine: `Preflight BLOCKED [${code}]: ${redactSensitiveText(message, { maxLength: 320 })}`,
    };
  }
}

function main(): void {
  const result = runHistoryLivePreflight(process.env);
  if (!result.ok) {
    console.error(result.summaryLine);
    process.exitCode = 1;
    return;
  }
  console.log(result.summaryLine);
}

const isEntrypoint =
  Boolean(process.argv[1]) &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isEntrypoint) {
  main();
}
