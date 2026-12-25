import {
  MAX as UUID_MAX,
  NIL as UUID_NIL,
  v7 as uuidV7,
  validate as uuidValidate,
  version as uuidVersion,
} from 'uuid';

const CANONICAL_UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const LEGACY_ENTRY_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

export function generateClientUuidV7(): string {
  return uuidV7().toLowerCase();
}

export function isValidClientUuid(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (trimmed.length !== 36 || !CANONICAL_UUID_RE.test(trimmed)) return false;
  if (!uuidValidate(trimmed)) return false;
  const lower = trimmed.toLowerCase();
  return lower !== UUID_NIL && lower !== UUID_MAX;
}

export function isClientUuidV7(value: unknown): value is string {
  return isValidClientUuid(value) && uuidVersion(value.trim()) === 7;
}

export function isValidClientEntryId(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  return isValidClientUuid(trimmed) || LEGACY_ENTRY_ID_RE.test(trimmed);
}

export function preserveOrGenerateClientEntryId(existingId?: unknown): string {
  if (typeof existingId === 'string') {
    const trimmed = existingId.trim();
    if (trimmed.length > 0) {
      if (isValidClientUuid(trimmed)) return trimmed.toLowerCase();
      if (LEGACY_ENTRY_ID_RE.test(trimmed)) return trimmed;
    }
  }
  return generateClientUuidV7();
}
