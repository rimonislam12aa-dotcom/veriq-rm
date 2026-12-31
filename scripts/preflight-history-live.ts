import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { redactSensitiveText } from '../server/redaction.js';
import { validateHistoryLiveTestEnv } from '../server/services/neonBranchGuard.js';

export interface HistoryLivePreflightResult {
  ok: boolean;
  summaryLine: string;
}

/**
 * Pure zero-connection preflight for GitHub Actions and local isolated runs.
 * Validates the complete History Neon test environment contract and reports
 * strictly non-secret status metadata.
 */
export function runHistoryLivePreflight(
  env: NodeJS.ProcessEnv = process.env
): HistoryLivePreflightResult {
  try {
    const validated = validateHistoryLiveTestEnv(env);
    const adminStatus = validated.adminTarget ? 'configured_isolated' : 'not_configured';
    return {
      ok: true,
      summaryLine:
        `Preflight PASS: role=${validated.runtimeTarget.username || validated.requiredRole}, ` +
        `ssl=verify-full, host_match=true, prod_blocked=true, admin_url=${adminStatus}.`,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      summaryLine: `Preflight BLOCKED: ${redactSensitiveText(message, { maxLength: 320 })}`,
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
