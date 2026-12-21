import fs from 'node:fs';
import path from 'node:path';
import {
  PostgresConfigurationError,
  PostgresNodeAdapter,
  resolvePostgresConnectionString,
} from '../server/postgresAdapter.js';
import { redactSensitiveText } from '../server/redaction.js';

const REQUIRED_VERSIONS = ['001', '002', '003', '004', '005'] as const;

export interface DiscoveredMigration {
  version: string;
  filename: string;
  fullPath: string;
}

export function discoverMigrations(
  migrationsDir = path.resolve(process.cwd(), 'db/migrations')
): DiscoveredMigration[] {
  if (!fs.existsSync(migrationsDir)) {
    throw new Error('Migrations directory db/migrations does not exist.');
  }

  const entries = fs
    .readdirSync(migrationsDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && /^\d+_.*\.sql$/i.test(entry.name))
    .map((entry) => entry.name)
    .sort((a, b) => a.localeCompare(b, 'en'));

  const migrations = entries.map((filename) => {
    const match = filename.match(/^(\d+)_/);
    return {
      version: match ? match[1] : filename,
      filename,
      fullPath: path.join(migrationsDir, filename),
    };
  });

  const foundVersions = new Set(migrations.map((m) => m.version));
  for (const required of REQUIRED_VERSIONS) {
    if (!foundVersions.has(required)) {
      throw new Error(`Missing required migration version: ${required}`);
    }
  }

  return migrations;
}

export async function runMigrations(options?: {
  dryRun?: boolean;
  migrationsDir?: string;
  env?: NodeJS.ProcessEnv;
  adapter?: PostgresNodeAdapter;
}): Promise<{
  applied: string[];
  skipped: string[];
  total: number;
  dryRun: boolean;
}> {
  const dryRun = Boolean(options?.dryRun);
  const env = options?.env ?? process.env;
  const migrations = discoverMigrations(options?.migrationsDir);

  if (dryRun) {
    return {
      applied: [],
      skipped: [],
      total: migrations.length,
      dryRun: true,
    };
  }

  let adapter = options?.adapter;
  let ownsAdapter = false;

  if (!adapter) {
    const dsn = resolvePostgresConnectionString(env);
    if (!dsn || dsn.includes('CHANGE_ME')) {
      throw new PostgresConfigurationError(
        'PostgreSQL connection is not configured. Set DATABASE_URL or standard PGHOST/PGPORT/PGDATABASE/PGUSER/PGPASSWORD/PGSSLMODE variables.'
      );
    }
    adapter = new PostgresNodeAdapter({ connectionString: dsn, env });
    ownsAdapter = true;
  }

  const pool = adapter.getPool();
  const client = await pool.connect();
  const applied: string[] = [];
  const skipped: string[] = [];

  try {
    const tableCheck = await client.query<{ tbl: string | null }>(
      "SELECT to_regclass('public.schema_migrations')::text AS tbl;"
    );
    const existingVersions = new Set<string>();
    if (tableCheck.rows[0]?.tbl) {
      const rows = await client.query<{ version: string }>(
        'SELECT version FROM public.schema_migrations ORDER BY version ASC;'
      );
      for (const row of rows.rows) {
        existingVersions.add(String(row.version).trim());
      }
    }

    for (const mig of migrations) {
      if (existingVersions.has(mig.version)) {
        skipped.push(mig.filename);
        continue;
      }
      const sql = fs.readFileSync(mig.fullPath, 'utf8');
      await client.query(sql);
      applied.push(mig.filename);
    }

    const verifyRows = await client.query<{ version: string }>(
      'SELECT version FROM public.schema_migrations ORDER BY version ASC;'
    );
    const finalVersions = new Set(verifyRows.rows.map((r) => String(r.version).trim()));
    for (const required of REQUIRED_VERSIONS) {
      if (!finalVersions.has(required)) {
        throw new Error(
          `Migration verification failed: version ${required} is missing from public.schema_migrations.`
        );
      }
    }

    return {
      applied,
      skipped,
      total: migrations.length,
      dryRun: false,
    };
  } finally {
    client.release();
    if (ownsAdapter) {
      await adapter.close();
    }
  }
}

async function main() {
  const args = new Set(process.argv.slice(2));
  const dryRun = args.has('--dry-run');
  const migrations = discoverMigrations();

  if (dryRun) {
    console.log('VERIQ PostgreSQL migrations (dry-run — no database connection opened):');
    for (const mig of migrations) {
      console.log(`  - ${mig.version}: db/migrations/${mig.filename}`);
    }
    return;
  }

  console.log(`Running ${migrations.length} VERIQ PostgreSQL migrations...`);
  const result = await runMigrations({ dryRun: false });
  if (result.skipped.length > 0) {
    console.log(`Skipped already applied (${result.skipped.length}): ${result.skipped.join(', ')}`);
  }
  if (result.applied.length > 0) {
    console.log(`Applied (${result.applied.length}): ${result.applied.join(', ')}`);
  } else {
    console.log('Database schema is already up to date (0 new migrations applied).');
  }
  console.log('Verified public.schema_migrations contains versions 001..005.');
}

const isDirectEntry =
  typeof process.argv[1] === 'string' &&
  path.basename(process.argv[1]).startsWith('run-migrations');

if (isDirectEntry) {
  main().catch((err: unknown) => {
    const rawMsg = err instanceof Error ? err.message : 'Migration failed.';
    console.error(redactSensitiveText(rawMsg));
    process.exit(1);
  });
}
