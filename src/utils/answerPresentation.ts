import type { ChatMessage } from '../types/veriq';

/**
 * Reconciles existing and incoming chat messages using both canonical message `id`
 * and `clientRequestId:role` identity so optimistic messages, retries, and reloaded
 * server records never produce duplicate user or assistant messages.
 *
 * Distinct legitimate questions with different IDs and clientRequestIds are always preserved.
 */
export function reconcileThreadMessages(
  existing: ChatMessage[],
  incoming: ChatMessage[]
): ChatMessage[] {
  const byKey = new Map<string, ChatMessage>();
  const idToKey = new Map<string, string>();
  const reqRoleToKey = new Map<string, string>();

  const upsert = (msg: ChatMessage) => {
    const idKey = `id:${msg.id}`;
    const reqRoleKey =
      msg.clientRequestId && msg.clientRequestId.trim().length > 0
        ? `req:${msg.clientRequestId.trim()}:${msg.role}`
        : null;

    const existingKey =
      (reqRoleKey ? reqRoleToKey.get(reqRoleKey) : undefined) ??
      idToKey.get(idKey) ??
      idKey;

    const prev = byKey.get(existingKey);
    if (!prev) {
      byKey.set(existingKey, msg);
    } else {
      // Prefer the server-confirmed record (higher seq > 0, or carrying responseReference)
      const prevHasRef = Boolean(prev.responseReference);
      const nextHasRef = Boolean(msg.responseReference);
      const preferNext =
        (nextHasRef && !prevHasRef) ||
        (msg.seq > 0 && prev.seq <= 0) ||
        (msg.id === prev.id) ||
        (msg.seq >= prev.seq && (nextHasRef === prevHasRef));

      if (preferNext) {
        byKey.set(existingKey, {
          ...prev,
          ...msg,
          responseReference: msg.responseReference ?? prev.responseReference ?? null,
        });
      }
    }

    idToKey.set(idKey, existingKey);
    if (reqRoleKey) {
      reqRoleToKey.set(reqRoleKey, existingKey);
    }
  };

  for (const msg of existing) upsert(msg);
  for (const msg of incoming) upsert(msg);

  return Array.from(byKey.values()).sort((a, b) => {
    if (a.seq !== b.seq) return a.seq - b.seq;
    const ta = Date.parse(a.createdAt || '');
    const tb = Date.parse(b.createdAt || '');
    if (Number.isFinite(ta) && Number.isFinite(tb) && ta !== tb) return ta - tb;
    return a.id.localeCompare(b.id);
  });
}

/**
 * Normalizes English and Bengali text for duplicate/near-duplicate comparison.
 */
export function normalizeForComparison(text: string): string {
  return text
    .normalize('NFC')
    .toLowerCase()
    .replace(/[\u0964\u0965.,!?;:'"“”‘’()[\]{}<>|/\\—–-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function tokenize(normalized: string): string[] {
  if (!normalized) return [];
  return normalized.split(' ').filter((w) => w.length >= 2);
}

/**
 * Returns true when `candidate` merely repeats `reference` (exact match, substring
 * containment covering most of candidate, or high Jaccard token overlap).
 * Preserves genuinely distinct analysis even when related to the same topic.
 */
export function isDuplicateOrRestatement(
  candidate: string | null | undefined,
  reference: string | null | undefined,
  threshold = 0.78
): boolean {
  if (!candidate || !reference) return false;
  const normCand = normalizeForComparison(candidate);
  const normRef = normalizeForComparison(reference);
  if (!normCand || !normRef) return false;
  if (normCand === normRef) return true;

  // Containment check: candidate sentence is effectively already inside reference
  if (normCand.length >= 24 && normRef.includes(normCand)) {
    return true;
  }

  const tokensCand = new Set(tokenize(normCand));
  const tokensRef = new Set(tokenize(normRef));
  if (tokensCand.size < 4 || tokensRef.size < 4) {
    return false;
  }

  let intersection = 0;
  for (const tok of tokensCand) {
    if (tokensRef.has(tok)) intersection += 1;
  }
  const union = tokensCand.size + tokensRef.size - intersection;
  const jaccard = union > 0 ? intersection / union : 0;
  const overlapCand = intersection / tokensCand.size;

  return jaccard >= threshold || (tokensCand.size >= 8 && overlapCand >= 0.9);
}

/**
 * Filters search key takeaways that simply repeat the overview paragraph verbatim
 * or nearly verbatim while keeping all unique points intact.
 */
export function deduplicateTakeaways(
  overview: string,
  takeaways: string[] | undefined | null
): string[] {
  if (!Array.isArray(takeaways) || takeaways.length === 0) return [];
  const kept: string[] = [];
  for (const raw of takeaways) {
    const clean = raw.trim();
    if (!clean) continue;
    if (isDuplicateOrRestatement(clean, overview, 0.8)) continue;
    if (kept.some((prev) => isDuplicateOrRestatement(clean, prev, 0.85))) continue;
    kept.push(clean);
  }
  return kept;
}

/**
 * Splits prose into clean readable paragraphs for natural conversational layout.
 */
export function splitIntoParagraphs(text: string | null | undefined): string[] {
  if (!text) return [];
  const cleaned = text.replace(/\r\n/g, '\n').trim();
  if (!cleaned) return [];
  return cleaned
    .split(/\n{2,}/)
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
}
