import crypto from 'node:crypto';

export const SESSION_TOKEN_BYTES = 32;
export const SESSION_TOKEN_MIN_BYTES = 32;
export const SESSION_TOKEN_MAX_BYTES = 48;

const SESSION_TOKEN_RE = /^[A-Za-z0-9_-]{43,64}$/;
const CANONICAL_UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Generates an opaque, cryptographically secure random session credential
 * encoded as URL-safe base64url using Node.js CSPRNG (`crypto.randomBytes`).
 *
 * Strictly separated from UUIDv7 persistent entity identifiers: never uses
 * timestamps, UUIDs, or `Math.random()`.
 */
export function generateSecureSessionToken(
  byteLength = SESSION_TOKEN_BYTES
): string {
  if (
    !Number.isInteger(byteLength) ||
    byteLength < SESSION_TOKEN_MIN_BYTES ||
    byteLength > SESSION_TOKEN_MAX_BYTES
  ) {
    throw new RangeError(
      `Session token byteLength must be an integer between ${SESSION_TOKEN_MIN_BYTES} and ${SESSION_TOKEN_MAX_BYTES}.`
    );
  }
  return crypto.randomBytes(byteLength).toString('base64url');
}

/**
 * Validates that a candidate session token conforms to the opaque base64url
 * credential format and is never a UUID identifier.
 */
export function isValidSessionTokenFormat(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false;
  if (CANONICAL_UUID_RE.test(raw.trim())) return false;
  return SESSION_TOKEN_RE.test(raw);
}

/**
 * Computes the SHA-256 hex digest of an opaque session token for safe storage lookup.
 * Raw session tokens are never persisted in the database.
 */
export function hashSessionToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');
}
