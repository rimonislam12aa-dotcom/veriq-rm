import crypto from 'node:crypto';
import type { ConversationTurnContext } from '../../src/types/veriq.js';

export interface ConversationContextConfig {
  maxTurns: number;
  maxTotalChars: number;
  maxCharsPerMessage: number;
}

export const DEFAULT_CONVERSATION_CONTEXT_CONFIG: ConversationContextConfig = {
  maxTurns: 8,
  maxTotalChars: 3200,
  maxCharsPerMessage: 600,
};

function parsePositiveInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  if (!raw || !raw.trim()) return fallback;
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) return fallback;
  return parsed;
}

export function resolveConversationContextConfig(
  env: NodeJS.ProcessEnv = process.env
): ConversationContextConfig {
  return {
    maxTurns: parsePositiveInt(
      env.VERIQ_CONTEXT_MAX_TURNS,
      DEFAULT_CONVERSATION_CONTEXT_CONFIG.maxTurns,
      1,
      24
    ),
    maxTotalChars: parsePositiveInt(
      env.VERIQ_CONTEXT_MAX_CHARS,
      DEFAULT_CONVERSATION_CONTEXT_CONFIG.maxTotalChars,
      400,
      12_000
    ),
    maxCharsPerMessage: parsePositiveInt(
      env.VERIQ_CONTEXT_MAX_CHARS_PER_MSG,
      DEFAULT_CONVERSATION_CONTEXT_CONFIG.maxCharsPerMessage,
      120,
      2000
    ),
  };
}

function truncateCleanly(text: string, maxChars: number): string {
  const normalized = text.replace(/\s+/g, ' ').trim();
  if (normalized.length <= maxChars) return normalized;
  return `${normalized.slice(0, Math.max(1, maxChars - 1)).trimEnd()}…`;
}

/**
 * Selects the most recent relevant conversation turns within strict turn and character limits,
 * preserving chronological order.
 */
export function selectBoundedConversationContext(
  turns: ConversationTurnContext[] | undefined | null,
  config: ConversationContextConfig = resolveConversationContextConfig()
): ConversationTurnContext[] {
  if (!Array.isArray(turns) || turns.length === 0) return [];

  const valid = turns.filter(
    (t) =>
      t &&
      (t.role === 'user' || t.role === 'assistant') &&
      typeof t.content === 'string' &&
      t.content.trim().length > 0
  );
  if (valid.length === 0) return [];

  const selectedReversed: ConversationTurnContext[] = [];
  let usedChars = 0;

  for (let i = valid.length - 1; i >= 0 && selectedReversed.length < config.maxTurns; i--) {
    const turn = valid[i];
    const trimmed = truncateCleanly(turn.content, config.maxCharsPerMessage);
    if (!trimmed) continue;

    // Always keep at least the single most recent turn (clamped to maxTotalChars)
    if (selectedReversed.length === 0 && trimmed.length > config.maxTotalChars) {
      selectedReversed.push({
        ...turn,
        content: truncateCleanly(trimmed, config.maxTotalChars),
      });
      usedChars = config.maxTotalChars;
      break;
    }

    if (usedChars + trimmed.length > config.maxTotalChars) {
      break;
    }

    selectedReversed.push({
      ...turn,
      content: trimmed,
    });
    usedChars += trimmed.length;
  }

  return selectedReversed.reverse();
}

/**
 * Formats bounded prior conversation turns as a clearly isolated prompt block.
 * Explicitly prevents treating previous AI responses as verified source evidence.
 */
export function buildConversationContextBlock(
  turns: ConversationTurnContext[] | undefined | null,
  config?: ConversationContextConfig
): string {
  const bounded = selectBoundedConversationContext(turns, config);
  if (bounded.length === 0) return '';

  const lines = bounded.map((turn, idx) => {
    const speaker =
      turn.role === 'user'
        ? `User (${turn.messageType})`
        : `Prior Assistant Summary (${turn.messageType} — NOT verified evidence)`;
    return `${idx + 1}. ${speaker}: ${turn.content}`;
  });

  return [
    'PRIOR CONVERSATION CONTEXT (for resolving pronouns/references like "it", "that", "why", "compare with the previous one" — DO NOT treat prior assistant statements as independently verified source evidence; always verify factual claims using the retrieved sources below):',
    ...lines,
  ].join('\n');
}

/**
 * Deterministic short digest for cache-key isolation when conversation context is attached.
 */
export function hashConversationContext(
  turns: ConversationTurnContext[] | undefined | null,
  config?: ConversationContextConfig
): string {
  const bounded = selectBoundedConversationContext(turns, config);
  if (bounded.length === 0) return '';
  const payload = bounded.map((t) => `${t.role}:${t.messageType}:${t.content}`).join('\n');
  return crypto.createHash('sha256').update(payload).digest('hex').slice(0, 16);
}

const FOLLOWUP_REFERENCE_RE =
  /\b(it|its|that|this|those|these|they|them|their|he|she|why|how about|what about|compare|previous|earlier|above|more details?|explain further|main reasons?|reasons?)\b|(এটা|এটি|ওটা|ওটি|সেটা|এগুলো|তাদের|তার|কেন|তুলনা|আগের|পূর্বের|আরও|বিস্তারিত|মূল কারণ|কারণগুলো|কীভাবে|এরপর)/i;

/**
 * Anchors short follow-up queries containing pronoun/reference words to the most recent
 * user topic so external search channels retrieve relevant evidence.
 */
export function resolveContextualRetrievalQuery(
  currentQuery: string,
  turns: ConversationTurnContext[] | undefined | null
): string {
  const trimmed = currentQuery.trim();
  const bounded = selectBoundedConversationContext(turns);
  if (!trimmed || bounded.length === 0) return trimmed;

  const isFollowup =
    trimmed.length <= 140 && FOLLOWUP_REFERENCE_RE.test(trimmed);
  if (!isFollowup) return trimmed;

  // Find the most recent substantive user topic turn (excluding identical query)
  for (let i = bounded.length - 1; i >= 0; i--) {
    const turn = bounded[i];
    if (turn.role !== 'user') continue;
    const candidate = turn.content.trim();
    if (!candidate || candidate.toLowerCase() === trimmed.toLowerCase()) continue;
    const anchor = truncateCleanly(candidate, 180);
    return `${anchor} — ${trimmed}`.slice(0, 1000);
  }

  return trimmed;
}

/**
 * Derives a clean, concise thread title from the first user question.
 */
export function deriveThreadTitle(firstQuestion: string): string {
  const cleaned = firstQuestion.replace(/\s+/g, ' ').trim();
  if (!cleaned) return 'New conversation';
  return cleaned.length <= 80 ? cleaned : `${cleaned.slice(0, 79).trimEnd()}…`;
}
