import {
  GEMINI_SEARCH_MODEL,
  generateContentWithRetryMeta,
  isGeminiConfigured,
  parseGeminiJson,
} from '../../gemini.js';
import { redactSensitiveText, sanitizeError } from '../../redaction.js';
import type {
  EntailmentJudgment,
  EntailmentLabel,
  ExtractedClaim,
  NormalizedEvidence,
  ReasoningProviderStatus,
  SemanticEvidenceAssessment,
} from './types.js';

export interface EntailmentBatchInput {
  claim: ExtractedClaim;
  items: Array<{
    evidenceId: string;
    sourceRefId: string;
    title: string;
    excerpt: string;
    url: string;
    doi: string | null;
    language: NormalizedEvidence['language'];
    contentAccessLevel: NormalizedEvidence['contentAccessLevel'];
    contextSummary: string;
  }>;
}

export interface RawEntailmentItem {
  evidenceId: string;
  sourceRefId?: string;
  label: string;
  confidence?: number | null;
  rationale: string;
  citedEvidenceIds?: string[];
  citedSpanQuote?: string | null;
  scopeNote?: string | null;
}

export interface RawEntailmentBatchResponse {
  modelUsed: string;
  results: RawEntailmentItem[];
}

/**
 * Clean replaceable adapter interface for evidence-grounded NLI entailment reasoning.
 * Keeps provider SDK details strictly decoupled from core verification and grounding checks.
 */
export interface EntailmentProviderAdapter {
  readonly id: string;
  isAvailable(): boolean;
  inferBatch(input: EntailmentBatchInput): Promise<RawEntailmentBatchResponse>;
}

const VALID_LABELS = new Set<EntailmentLabel>([
  'entailment',
  'contradiction',
  'neutral',
  'insufficient_context',
]);

function normalizeEntailmentLabel(raw: string): EntailmentLabel {
  const lower = (raw ?? '').trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (lower === 'entailment' || lower === 'entails' || lower === 'supports') {
    return 'entailment';
  }
  if (lower === 'contradiction' || lower === 'contradicts' || lower === 'refutes') {
    return 'contradiction';
  }
  if (lower === 'neutral' || lower === 'context' || lower === 'contextual') {
    return 'neutral';
  }
  return 'insufficient_context';
}

function normalizeWhitespace(s: string): string {
  return s.replace(/\s+/g, ' ').trim().toLowerCase();
}

function buildDeterministicFallbackJudgment(
  assessment: SemanticEvidenceAssessment
): EntailmentJudgment {
  let label: EntailmentLabel = 'insufficient_context';
  if (assessment.semanticRelationship === 'direct_support') {
    label = 'entailment';
  } else if (assessment.semanticRelationship === 'direct_contradiction') {
    label = 'contradiction';
  } else if (assessment.semanticRelationship === 'partial_support') {
    label = assessment.factualSupportIndicator >= 0.55 ? 'entailment' : 'insufficient_context';
  } else if (assessment.semanticRelationship === 'partial_contradiction') {
    label = 'contradiction';
  } else if (assessment.semanticRelationship === 'contextual_relevance') {
    label =
      assessment.context.scopeDifferences.length > 0 || assessment.isTopicalOnlyWithoutSupport
        ? 'neutral'
        : 'insufficient_context';
  } else {
    label = 'neutral';
  }

  return {
    evidenceId: assessment.evidenceId,
    sourceRefId: assessment.sourceRefId,
    label,
    modelConfidenceIndicator: null,
    rationale: assessment.reason,
    citedEvidenceIds: [assessment.evidenceId],
    citedSpanQuote: null,
    scopeNote:
      assessment.context.scopeDifferences.length > 0
        ? assessment.context.scopeDifferences.map((d) => `${d.dimension}: ${d.explanation}`).join('; ')
        : null,
    source: 'deterministic_fallback',
    isStatisticallyCalibratedProbability: false,
  };
}

function scrubInventedUrlsAndDois(
  text: string,
  allowedUrls: Set<string>,
  allowedDois: Set<string>,
  rejectedOut: Array<{ rawId: string; reason: string }>
): string {
  let cleaned = redactSensitiveText(text, { maxLength: 600 });

  const urlMatches = cleaned.match(/https?:\/\/[^\s)\]"',;]+/gi) ?? [];
  for (const rawUrl of urlMatches) {
    const normalized = rawUrl.replace(/[.,;]+$/, '').toLowerCase();
    if (!allowedUrls.has(normalized)) {
      rejectedOut.push({
        rawId: rawUrl,
        reason: 'Rejected URL in reasoning rationale that does not belong to supplied evidence.',
      });
      cleaned = cleaned.replace(rawUrl, '[UNVERIFIED_URL_REMOVED]');
    }
  }

  const doiMatches = cleaned.match(/\b10\.\d{4,9}\/[-._;()/:A-Z0-9]+/gi) ?? [];
  for (const rawDoi of doiMatches) {
    const normalized = rawDoi.replace(/[.,;]+$/, '').toLowerCase();
    if (!allowedDois.has(normalized)) {
      rejectedOut.push({
        rawId: rawDoi,
        reason: 'Rejected DOI in reasoning rationale that does not belong to supplied evidence.',
      });
      cleaned = cleaned.replace(rawDoi, '[UNVERIFIED_DOI_REMOVED]');
    }
  }

  return cleaned;
}

/**
 * Default server-side Gemini adapter reusing VERIQ's existing `server/gemini.ts`
 * configuration, retry/fallback queue, and safe JSON parsing.
 * Never hardcodes API keys or exposes credentials.
 */
export function createGeminiEntailmentAdapter(options?: {
  model?: string;
}): EntailmentProviderAdapter {
  const targetModel = options?.model ?? GEMINI_SEARCH_MODEL;

  return {
    id: 'gemini_nli',
    isAvailable(): boolean {
      return isGeminiConfigured();
    },
    async inferBatch(input: EntailmentBatchInput): Promise<RawEntailmentBatchResponse> {
      const systemInstruction = [
        'You are a strict evidence-grounded Natural Language Inference (NLI) engine for fact verification.',
        'Analyze EVERY supplied claim-evidence pair strictly using ONLY the supplied excerpt and title.',
        'Do NOT invent facts, DO NOT invent URLs or DOIs, DO NOT cite any evidenceId outside the supplied list.',
        'Handle Bengali (bn) and English (en) claims and evidence in all combinations (bn-bn, en-en, bn-en, en-bn).',
        'Do NOT alter or translate the factual meaning of original excerpts.',
        'Distinguish genuine factual contradictions from differences in time, location, population, definitions, or units.',
        'Allowed labels strictly: "entailment", "contradiction", "neutral", "insufficient_context".',
        'Return strict JSON: { "results": [ { "evidenceId": "...", "sourceRefId": "...", "label": "...", "confidence": 0.0-1.0, "rationale": "...", "citedEvidenceIds": ["..."], "citedSpanQuote": "verbatim substring or null", "scopeNote": "scope note or null" } ] }',
      ].join('\n');

      const promptPayload = JSON.stringify(
        {
          claim: {
            id: input.claim.id,
            originalText: input.claim.originalText,
            normalizedText: input.claim.normalizedText,
            language: input.claim.language,
            temporalContext: input.claim.temporalContext,
            geographicContext: input.claim.geographicContext,
          },
          evidenceItems: input.items.map((item) => ({
            evidenceId: item.evidenceId,
            sourceRefId: item.sourceRefId,
            title: item.title,
            excerpt: item.excerpt,
            language: item.language,
            contentAccessLevel: item.contentAccessLevel,
            contextSummary: item.contextSummary,
          })),
        },
        null,
        2
      );

      const { response, modelUsed } = await generateContentWithRetryMeta({
        model: targetModel,
        contents: `Evaluate entailment strictly from the supplied JSON evidence:\n${promptPayload}`,
        config: {
          systemInstruction,
          responseMimeType: 'application/json',
          temperature: 0,
        },
      });

      const parsed = parseGeminiJson<{ results?: RawEntailmentItem[] }>(response.text);
      const results = Array.isArray(parsed?.results) ? parsed.results : [];
      return { modelUsed, results };
    },
  };
}

export interface EntailmentExecutionResult {
  providerStatus: ReasoningProviderStatus;
  providerId: string | null;
  modelUsed: string | null;
  sanitizedErrorNote: string | null;
  judgments: EntailmentJudgment[];
  rejectedHallucinatedCitations: Array<{ rawId: string; reason: string }>;
}

/**
 * Runs evidence-grounded NLI entailment across supplied claim-evidence pairs,
 * validating every returned citation ID, URL, DOI, and quote span strictly against
 * supplied evidence. Falls back cleanly to deterministic assessments on provider outage.
 */
export class EntailmentEngine {
  private readonly adapter: EntailmentProviderAdapter;

  constructor(adapter?: EntailmentProviderAdapter) {
    this.adapter = adapter ?? createGeminiEntailmentAdapter();
  }

  public async infer(
    claim: ExtractedClaim,
    evidenceList: NormalizedEvidence[],
    semanticAssessments: SemanticEvidenceAssessment[],
    options?: { enabled?: boolean; maxItems?: number }
  ): Promise<EntailmentExecutionResult> {
    const fallbackMap = new Map(
      semanticAssessments.map((a) => [a.evidenceId, buildDeterministicFallbackJudgment(a)])
    );
    const fallbackJudgments = evidenceList.map(
      (ev) =>
        fallbackMap.get(ev.id) ?? {
          evidenceId: ev.id,
          sourceRefId: ev.sourceRefId,
          label: 'insufficient_context' as const,
          modelConfidenceIndicator: null,
          rationale: 'Insufficient context available.',
          citedEvidenceIds: [ev.id],
          citedSpanQuote: null,
          scopeNote: null,
          source: 'deterministic_fallback' as const,
          isStatisticallyCalibratedProbability: false as const,
        }
    );

    if (options?.enabled === false) {
      return {
        providerStatus: 'disabled',
        providerId: this.adapter.id,
        modelUsed: null,
        sanitizedErrorNote: null,
        judgments: fallbackJudgments,
        rejectedHallucinatedCitations: [],
      };
    }

    if (evidenceList.length === 0) {
      return {
        providerStatus: 'skipped_no_evidence',
        providerId: this.adapter.id,
        modelUsed: null,
        sanitizedErrorNote: null,
        judgments: [],
        rejectedHallucinatedCitations: [],
      };
    }

    if (!this.adapter.isAvailable()) {
      return {
        providerStatus: 'unavailable',
        providerId: this.adapter.id,
        modelUsed: null,
        sanitizedErrorNote: 'Reasoning provider is not configured or unavailable; preserved deterministic analysis.',
        judgments: fallbackJudgments,
        rejectedHallucinatedCitations: [],
      };
    }

    const maxItems = Math.min(20, Math.max(1, options?.maxItems ?? 16));
    const assessmentById = new Map(semanticAssessments.map((a) => [a.evidenceId, a]));
    const evById = new Map(evidenceList.map((e) => [e.id, e]));
    const evIdByRef = new Map(evidenceList.map((e) => [e.sourceRefId.toLowerCase(), e.id]));
    const allowedUrls = new Set(evidenceList.map((e) => e.url.trim().toLowerCase()));
    const allowedDois = new Set(
      evidenceList.map((e) => e.doi?.trim().toLowerCase()).filter((d): d is string => Boolean(d))
    );

    const items = evidenceList.slice(0, maxItems).map((ev) => {
      const a = assessmentById.get(ev.id);
      const scopeDesc = a?.context.scopeDifferences
        .map((s) => `${s.dimension}:${s.explanation}`)
        .join(' | ');
      return {
        evidenceId: ev.id,
        sourceRefId: ev.sourceRefId,
        title: ev.title,
        excerpt: ev.excerpt,
        url: ev.url,
        doi: ev.doi,
        language: ev.language,
        contentAccessLevel: ev.contentAccessLevel,
        contextSummary: scopeDesc || 'No scope mismatch flagged.',
      };
    });

    try {
      const response = await this.adapter.inferBatch({ claim, items });
      const rejectedHallucinatedCitations: Array<{ rawId: string; reason: string }> = [];
      const validatedById = new Map<string, EntailmentJudgment>();

      for (const raw of response.results) {
        if (!raw || typeof raw !== 'object') continue;
        const candidateId =
          typeof raw.evidenceId === 'string' && evById.has(raw.evidenceId)
            ? raw.evidenceId
            : typeof raw.sourceRefId === 'string' && evIdByRef.has(raw.sourceRefId.toLowerCase())
              ? evIdByRef.get(raw.sourceRefId.toLowerCase())!
              : null;

        if (!candidateId) {
          rejectedHallucinatedCitations.push({
            rawId: String(raw.evidenceId ?? raw.sourceRefId ?? 'unknown'),
            reason: 'Hallucinated or unknown evidenceId/sourceRefId not present in supplied evidence.',
          });
          continue;
        }

        const ev = evById.get(candidateId)!;
        // Strict retraction/metadata-only guard: AI may not turn retracted or metadata-only items into entailment/contradiction
        const rawLabel = normalizeEntailmentLabel(raw.label);
        const safeLabel: EntailmentLabel = !VALID_LABELS.has(rawLabel)
          ? 'insufficient_context'
          : ev.isRetracted
            ? 'neutral'
            : ev.contentAccessLevel === 'Metadata Only' || ev.contentAccessLevel === 'Source Unavailable'
              ? 'insufficient_context'
              : rawLabel;

        // Validate citedEvidenceIds strictly against supplied evidence set
        const rawCited = Array.isArray(raw.citedEvidenceIds) ? raw.citedEvidenceIds : [];
        const validCited = new Set<string>([candidateId]);
        for (const cid of rawCited) {
          if (typeof cid !== 'string') continue;
          if (evById.has(cid)) {
            validCited.add(cid);
          } else if (evIdByRef.has(cid.toLowerCase())) {
            validCited.add(evIdByRef.get(cid.toLowerCase())!);
          } else {
            rejectedHallucinatedCitations.push({
              rawId: cid,
              reason: `Hallucinated citedEvidenceId "${cid}" rejected (not in supplied evidence).`,
            });
          }
        }

        // Verify quoted span genuinely appears inside original title or excerpt
        let citedSpanQuote: string | null = null;
        if (typeof raw.citedSpanQuote === 'string' && raw.citedSpanQuote.trim().length >= 8) {
          const quoteNorm = normalizeWhitespace(raw.citedSpanQuote);
          const sourceNorm = normalizeWhitespace(`${ev.title} ${ev.excerpt}`);
          if (sourceNorm.includes(quoteNorm)) {
            citedSpanQuote = raw.citedSpanQuote.trim().slice(0, 320);
          } else {
            rejectedHallucinatedCitations.push({
              rawId: candidateId,
              reason: 'Rejected citedSpanQuote that did not appear verbatim in supplied evidence excerpt.',
            });
          }
        }

        const rawRationale = typeof raw.rationale === 'string' ? raw.rationale.trim() : '';
        const safeRationale = rawRationale
          ? scrubInventedUrlsAndDois(rawRationale, allowedUrls, allowedDois, rejectedHallucinatedCitations)
          : fallbackMap.get(candidateId)?.rationale ?? 'Evidence-grounded NLI assessment.';

        const safeScopeNote =
          typeof raw.scopeNote === 'string' && raw.scopeNote.trim()
            ? scrubInventedUrlsAndDois(raw.scopeNote.trim(), allowedUrls, allowedDois, rejectedHallucinatedCitations)
            : fallbackMap.get(candidateId)?.scopeNote ?? null;

        const confRaw = typeof raw.confidence === 'number' && Number.isFinite(raw.confidence)
          ? Number(Math.min(1, Math.max(0, raw.confidence)).toFixed(3))
          : null;

        validatedById.set(candidateId, {
          evidenceId: candidateId,
          sourceRefId: ev.sourceRefId,
          label: safeLabel,
          modelConfidenceIndicator: confRaw,
          rationale: safeRationale,
          citedEvidenceIds: Array.from(validCited),
          citedSpanQuote,
          scopeNote: safeScopeNote,
          source: 'provider_nli',
          isStatisticallyCalibratedProbability: false,
        });
      }

      const finalJudgments = evidenceList.map(
        (ev) => validatedById.get(ev.id) ?? fallbackMap.get(ev.id)!
      );

      return {
        providerStatus: 'ok',
        providerId: this.adapter.id,
        modelUsed: response.modelUsed,
        sanitizedErrorNote: null,
        judgments: finalJudgments,
        rejectedHallucinatedCitations,
      };
    } catch (err) {
      return {
        providerStatus: 'failed',
        providerId: this.adapter.id,
        modelUsed: null,
        sanitizedErrorNote: sanitizeError(err, { maxLength: 180 }),
        judgments: fallbackJudgments,
        rejectedHallucinatedCitations: [],
      };
    }
  }
}

export function createEntailmentEngine(adapter?: EntailmentProviderAdapter): EntailmentEngine {
  return new EntailmentEngine(adapter);
}
