import crypto from 'node:crypto';
import readline from 'node:readline/promises';
import { stdin as input } from 'node:process';
import { Writable } from 'node:stream';

const PLACEHOLDER_RE = /^(?:MY_|CHANGE_ME|REPLACE_|EXAMPLE_|dev-secret|secret123|password|admin123)/i;
const SCRAM_ITERATIONS = 4096;

/**
 * Generates a PostgreSQL 16-compatible RFC 7677 SCRAM-SHA-256 password verifier
 * so plaintext database passwords never appear in PostgreSQL statement logs,
 * pg_stat_activity, or shell command arguments.
 */
export function buildPgScramSha256Verifier(password: string, salt?: Buffer): string {
  if (password.length < 12) {
    throw new Error('Database password must be at least 12 characters long.');
  }
  if (/[\x00-\x1f\x7f]/.test(password)) {
    throw new Error('Database password must not contain control characters.');
  }
  if (PLACEHOLDER_RE.test(password)) {
    throw new Error('Database password must not use a placeholder or default value.');
  }

  const normalized = password.normalize('NFKC');
  const saltBytes = salt ?? crypto.randomBytes(16);
  const saltedPassword = crypto.pbkdf2Sync(
    Buffer.from(normalized, 'utf8'),
    saltBytes,
    SCRAM_ITERATIONS,
    32,
    'sha256'
  );
  const clientKey = crypto.createHmac('sha256', saltedPassword).update('Client Key').digest();
  const storedKey = crypto.createHash('sha256').update(clientKey).digest();
  const serverKey = crypto.createHmac('sha256', saltedPassword).update('Server Key').digest();

  return `SCRAM-SHA-256$${SCRAM_ITERATIONS}:${saltBytes.toString('base64')}$${storedKey.toString('base64')}:${serverKey.toString('base64')}`;
}

async function promptSecretFromStdin(): Promise<string> {
  process.stderr.write('Enter PostgreSQL role password (>= 12 chars): ');
  const mutedOutput = new Writable({
    write(_chunk, _encoding, callback) {
      callback();
    },
  });
  const rl = readline.createInterface({
    input,
    output: mutedOutput,
    terminal: Boolean(input.isTTY),
  });
  try {
    const answer = await rl.question('');
    process.stderr.write('\n');
    return answer;
  } finally {
    rl.close();
  }
}

async function main() {
  const envPass = process.env.VERIQ_PG_PASSWORD_INPUT;
  const password = envPass ?? (await promptSecretFromStdin());

  const verifier = buildPgScramSha256Verifier(password.trim());
  console.log(verifier);
}

const isCliEntry =
  typeof process.argv[1] === 'string' &&
  process.argv[1].endsWith('hash-pg-scram.ts');

if (isCliEntry) {
  main().catch((err: unknown) => {
    console.error(err instanceof Error ? err.message : 'Failed to generate SCRAM-SHA-256 verifier');
    process.exit(1);
  });
}
