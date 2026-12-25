import {
  MAX as UUID_MAX,
  NIL as UUID_NIL,
  v7 as uuidV7,
  validate as uuidValidate,
  version as uuidVersion,
} from 'uuid';

const CANONICAL_UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const LEGACY_ENTRY_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

export class InvalidUuidError extends Error {
  public readonly code = 'INVALID_UUID';
  public readonly status = 400;

  constructor(message = 'Identifier must be a valid canonical UUID.') {
    super(message);
    this.name = 'InvalidUuidError';
  }
}

export interface UuidValidationOptions {
  allowNilOrMax?: boolean;
}

/**
 * Validates that a value is a canonical 36-character RFC 4122 / RFC 9562 UUID.
 * Rejects NIL/MAX sentinel UUIDs by default unless explicitly permitted.
 */
export function isValidUuid(
  value: unknown,
  options?: UuidValidationOptions
): value is string {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (trimmed.length !== 36 || !CANONICAL_UUID_RE.test(trimmed)) {
    return false;
  }
  if (!uuidValidate(trimmed)) {
    return false;
  }
  if (!options?.allowNilOrMax) {
    const lower = trimmed.toLowerCase();
    if (lower === UUID_NIL || lower === UUID_MAX) {
      return false;
    }
  }
  return true;
}

/**
 * Returns the RFC UUID version number (e.g. 4 or 7) or null if invalid.
 */
export function getUuidVersion(value: unknown): number | null {
  if (!isValidUuid(value, { allowNilOrMax: true })) {
    return null;
  }
  try {
    return uuidVersion(value.trim());
  } catch {
    return null;
  }
}

/**
 * Checks whether a value is a valid RFC 9562 UUIDv7 identifier.
 */
export function isUuidV7(value: unknown): value is string {
  return isValidUuid(value) && getUuidVersion(value) === 7;
}

/**
 * Validates and normalizes a UUID string to canonical lowercase for PostgreSQL UUID compatibility.
 */
export function normalizeUuid(value: string, fieldName = 'id'): string {
  return assertValidUuid(value, fieldName);
}

/**
 * Asserts that an unknown value is a valid non-sentinel UUID and returns canonical lowercase form.
 */
export function assertValidUuid(value: unknown, fieldName = 'id'): string {
  if (!isValidUuid(value)) {
    throw new InvalidUuidError(`${fieldName} must be a valid non-nil UUID.`);
  }
  return value.trim().toLowerCase();
}

/**
 * Generates a time-ordered RFC 9562 UUIDv7 using the maintained `uuid` package
 * (CSPRNG entropy + monotonic sub-millisecond ordering safe for concurrent requests).
 */
export function generateUuidV7(): string {
  const generated = uuidV7().toLowerCase();
  if (!isUuidV7(generated)) {
    throw new Error('UUIDv7 generator produced an invalid identifier.');
  }
  return generated;
}

/**
 * Validates either a canonical UUID or an existing legacy VERIQ history/entry identifier
 * (e.g. `srch_*`, `inv_*`, `msg_*`, or migration-006 `entry_id` TEXT constraint).
 */
export function isValidEntryIdentifier(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 128) return false;
  return isValidUuid(trimmed) || LEGACY_ENTRY_ID_RE.test(trimmed);
}

/**
 * Preserves an existing valid UUID (e.g. legacy UUIDv4 row during reads/updates/retries)
 * or generates a fresh UUIDv7 only when no ID is supplied.
 */
export function resolveOrGenerateUuidV7(existingId?: unknown): string {
  if (
    existingId === undefined ||
    existingId === null ||
    (typeof existingId === 'string' && existingId.trim() === '')
  ) {
    return generateUuidV7();
  }
  return assertValidUuid(existingId, 'id');
}

/**
 * Preserves an existing UUID or legacy entry identifier across updates, translations,
 * and idempotent retries; generates a new UUIDv7 only when absent.
 */
export function preserveOrGenerateEntryId(existingId?: unknown): string {
  if (
    existingId === undefined ||
    existingId === null ||
    (typeof existingId === 'string' && existingId.trim() === '')
  ) {
    return generateUuidV7();
  }
  if (typeof existingId !== 'string') {
    throw new InvalidUuidError('Entry identifier must be a string.');
  }
  const trimmed = existingId.trim();
  if (isValidUuid(trimmed)) {
    return trimmed.toLowerCase();
  }
  if (LEGACY_ENTRY_ID_RE.test(trimmed)) {
    return trimmed;
  }
  throw new InvalidUuidError('Entry identifier contains invalid characters or exceeds 128 characters.');
}
