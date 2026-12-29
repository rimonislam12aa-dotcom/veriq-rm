import type {
  AssessmentLabel,
  AssistantMessage,
  ChatMessage,
  ChatThread,
  EvidenceClassification,
  EvidenceIntelligenceSummary,
  HealthStatus,
  InvestigationReport,
  Language,
  SearchSourceItem,
  VerifiedSource,
  WebSearchResponse,
} from '../types/veriq';
import { ApiClientError, apiUrl, parseJsonResponse } from './api';
import { toSafeExternalUrl } from './url';

/**
 * Canonical mapping of real, verified Express backend endpoints.
 * Verified against server.ts, server/threadRoutes.ts, server/historyRoutes.ts,
 * server/sessionRoutes.ts, and server/jobRoutes.ts.
 */
export const VERIQ_ENDPOINTS = {
  health: '/api/health',
  search: '/api/search',
  investigate: '/api/investigate',
  translate: '/api/investigate/translate',
  assistant: '/api/assistant',
  threads: '/api/threads',
  history: '/api/history',
  sessions: '/api/sessions',
  sessionCurrent: '/api/sessions/current',
  sessionRenew: '/api/sessions/renew',
  sessionRotate: '/api/sessions/rotate',
  jobs: '/api/jobs',
} as const;

/**
 * Honest capability manifest documenting which VERIQ (4).html UI features
 * have real backend support vs local-only / unsupported status.
 */
export const VERIQ_BACKEND_CAPABILITIES = {
  investigation: true,
  webSearch: true,
  reportTranslation: true,
  followupAssistant: true,
  conversationalThreads: true,
  legacyHistory: true,
  anonymousSessionLifecycle: true,
  asyncJobsWithCancel: true,
  forceRefresh: true,
  // Explicitly unsupported on current backend (never fabricate)
  userAccountsLogin: false,
  serverProfileStorage: false,
  feedbackSubmission: false,
  binaryImageUpload: false,
  directArbitraryUrlFetch: false,
} as const;

export const DEFAULT_INVESTIGATE_TIMEOUT_MS = 120_000;
export const DEFAULT_SEARCH_TIMEOUT_MS = 75_000;
export const DEFAULT_ASSISTANT_TIMEOUT_MS = 60_000;
export const DEFAULT_TRANSLATE_TIMEOUT_MS = 75_000;
export const DEFAULT_METADATA_TIMEOUT_MS = 20_000;

const VALID_ASSESSMENTS = new Set<AssessmentLabel>([
  'Strongly Supported',
  'Partially Supported',
  'Mixed Evidence',
  'Not Sufficiently Supported',
  'Contradicted by Available Evidence',
]);

const VALID_CLASSIFICATIONS = new Set<EvidenceClassification>([
  'Strong Evidence',
  'Moderate Evidence',
  'Limited Evidence',
  'Insufficient Evidence',
  'Conflicting Evidence',
]);

const BASE_JSON_HEADERS: Record<string, string> = {
  'Content-Type': 'application/json',
  Accept: 'application/json',
  'X-Requested-With': 'VERIQ-Client',
};

export interface SessionSummaryDto {
  id: string;
  identityId?: string;
  identityKind?: string;
  createdAt?: string;
  expiresAt?: string;
  lastSeenAt?: string;
  revoked?: boolean;
  isCurrent?: boolean;
}

export interface CurrentSessionInfoResponse {
  hasSession: boolean;
  valid?: boolean;
  reason?: string | null;
  backend?: 'postgres' | 'sqlite';
  session?: SessionSummaryDto | null;
  identity?: {
    identityId: string;
    kind: string;
    verified: boolean;
    multiDeviceAccountBacked?: boolean;
  } | null;
}

export interface SessionMutationResponse {
  renewed?: boolean;
  rotated?: boolean;
  revoked?: boolean;
  cleared?: boolean;
  rotatedAt?: string;
  backend?: 'postgres' | 'sqlite';
  session?: SessionSummaryDto | null;
  message?: string;
}

export interface SourceSheetItem {
  id: string;
  url: string;
  title: string;
  host: string;
  publisher?: string;
  role?: 'supporting' | 'contradicting' | 'mixed' | 'context' | 'search';
  verificationStatus?: string;
  contentAccessLevel?: string;
  doi?: string | null;
}

export interface VeriqReportPresentation {
  reportId: string;
  assessment: AssessmentLabel;
  evidenceClassification?: EvidenceClassification;
  isInsufficientEvidence: boolean;
  insufficientReasonCode: 'zero_sources' | 'not_sufficiently_supported' | 'insufficient_classification' | 'unverifiable' | null;
  supportingSources: VerifiedSource[];
  opposingSources: VerifiedSource[];
  contextSources: VerifiedSource[];
  unmatchedSources: VerifiedSource[];
  citedSources: SourceSheetItem[];
  moreSources: SourceSheetItem[];
  uniqueHosts: string[];
  evidenceIntelligence: EvidenceIntelligenceSummary | null;
  totalSourceCount: number;
  verifiedUrlCount: number;
}

export interface VeriqSearchPresentation {
  searchId: string;
  sources: SearchSourceItem[];
  citedSources: SourceSheetItem[];
  moreSources: SourceSheetItem[];
  uniqueHosts: string[];
  isMissingSources: boolean;
  verifiedUrlCount: number;
}

export interface ValidatedThreadSendResult {
  thread: ChatThread;
  userMessage: ChatMessage;
  assistantMessage: ChatMessage;
  deduplicated: boolean;
  report?: InvestigationReport;
  searchResult?: WebSearchResponse;
  backend: 'postgres' | 'sqlite';
  cacheHit?: boolean;
  modelUsed?: string;
  fallbackUsed?: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function extractHostSafe(url: string, fallback = ''): string {
  try {
    return new URL(url).hostname.replace(/^www\./, '');
  } catch {
    return fallback || url;
  }
}

/**
 * Monotonic request counter preventing stale/out-of-order responses from overwriting
 * newer state when a user switches threads, cancels, or sends a newer query.
 */
export function createStaleResponseGuard() {
  let latestToken = 0;
  return {
    next(): number {
      latestToken += 1;
      return latestToken;
    },
    isCurrent(token: number): boolean {
      return token === latestToken;
    },
    invalidate(): void {
      latestToken += 1;
    },
  };
}

/**
 * Combines an optional caller AbortSignal with a hard timeout so requests can be
 * cancelled cleanly by the user OR fail honestly on backend timeout.
 */
export function createAbortableRequestSignal(
  timeoutMs: number,
  externalSignal?: AbortSignal
): { signal: AbortSignal; didTimeout: () => boolean; cleanup: () => void } {
  const controller = new AbortController();
  let timedOut = false;

  const onExternalAbort = () => {
    if (!controller.signal.aborted) {
      controller.abort(externalSignal?.reason);
    }
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      onExternalAbort();
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  const timer =
    timeoutMs > 0
      ? setTimeout(() => {
          timedOut = true;
          if (!controller.signal.aborted) {
            controller.abort(new Error('REQUEST_TIMEOUT'));
          }
        }, timeoutMs)
      : null;

  return {
    signal: controller.signal,
    didTimeout: () => timedOut,
    cleanup: () => {
      if (timer !== null) clearTimeout(timer);
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
    },
  };
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs: number,
  uiLanguage: Language
): Promise<Response> {
  const reqCtrl = createAbortableRequestSignal(timeoutMs, init.signal ?? undefined);
  try {
    return await fetch(url, {
      ...init,
      signal: reqCtrl.signal,
    });
  } catch (err) {
    if (reqCtrl.didTimeout()) {
      throw new ApiClientError(
        'REQUEST_TIMEOUT',
        uiLanguage === 'bn'
          ? 'সার্ভার থেকে উত্তর আসতে বেশি সময় লাগছে। দয়া করে আবার চেষ্টা করুন।'
          : 'The server took too long to respond. Please try again.',
        504
      );
    }
    throw err;
  } finally {
    reqCtrl.cleanup();
  }
}

function invalidResponseError(uiLanguage: Language, detail: string): ApiClientError {
  return new ApiClientError(
    'INVALID_API_RESPONSE',
    uiLanguage === 'bn'
      ? `ব্যাকএন্ড থেকে অসম্পূর্ণ বা অগ্রহণযোগ্য উত্তর এসেছে (${detail})।`
      : `Received an incomplete or invalid response from the backend (${detail}).`,
    502
  );
}

/**
 * Strictly validates an InvestigationReport returned from the backend without
 * inventing missing verdicts, sources, URLs, or confidence scores.
 */
export function validateInvestigationReport(
  raw: unknown,
  uiLanguage: Language = 'bn'
): InvestigationReport {
  if (!isRecord(raw)) {
    throw invalidResponseError(uiLanguage, 'report payload is not an object');
  }
  const id = typeof raw.id === 'string' && raw.id.trim() ? raw.id.trim() : '';
  const query = typeof raw.query === 'string' && raw.query.trim() ? raw.query.trim() : '';
  const reportLanguage: Language =
    raw.reportLanguage === 'bn' || raw.reportLanguage === 'en'
      ? raw.reportLanguage
      : uiLanguage;
  const detectedLanguage: Language =
    raw.detectedLanguage === 'bn' || raw.detectedLanguage === 'en'
      ? raw.detectedLanguage
      : reportLanguage;

  if (!id || !query) {
    throw invalidResponseError(uiLanguage, 'missing report id or query');
  }

  if (typeof raw.assessment !== 'string' || !VALID_ASSESSMENTS.has(raw.assessment as AssessmentLabel)) {
    throw invalidResponseError(uiLanguage, 'invalid or missing assessment label');
  }

  const sections = isRecord(raw.sections) ? raw.sections : null;
  if (!sections || !Array.isArray(sections.sourceAnalysis)) {
    throw invalidResponseError(uiLanguage, 'missing sections.sourceAnalysis');
  }

  const normalizedSources: VerifiedSource[] = sections.sourceAnalysis
    .filter((item): item is Record<string, unknown> => isRecord(item))
    .map((src, idx) => {
      const safeUrl = typeof src.url === 'string' ? toSafeExternalUrl(src.url) ?? '' : '';
      const roleRaw = src.evidenceRole;
      const evidenceRole: VerifiedSource['evidenceRole'] =
        roleRaw === 'supporting' ||
        roleRaw === 'contradicting' ||
        roleRaw === 'mixed' ||
        roleRaw === 'context'
          ? roleRaw
          : 'context';
      return {
        ...(src as unknown as VerifiedSource),
        id: typeof src.id === 'string' && src.id.trim() ? src.id.trim() : `S${idx + 1}`,
        originalTitle:
          typeof src.originalTitle === 'string' && src.originalTitle.trim()
            ? src.originalTitle.trim()
            : extractHostSafe(safeUrl || String(src.domain ?? ''), 'Source'),
        url: safeUrl,
        domain:
          typeof src.domain === 'string' && src.domain.trim()
            ? src.domain.trim()
            : safeUrl
              ? extractHostSafe(safeUrl)
              : '',
        publicationDate:
          typeof src.publicationDate === 'string' ? src.publicationDate : null,
        relevantFinding:
          typeof src.relevantFinding === 'string' ? src.relevantFinding : '',
        authorityAssessment:
          typeof src.authorityAssessment === 'string' ? src.authorityAssessment : '',
        methodologyNote:
          typeof src.methodologyNote === 'string' ? src.methodologyNote : '',
        evidenceRole,
      };
    });

  const evidenceClassification =
    typeof raw.evidenceClassification === 'string' &&
    VALID_CLASSIFICATIONS.has(raw.evidenceClassification as EvidenceClassification)
      ? (raw.evidenceClassification as EvidenceClassification)
      : undefined;

  const evAssessRaw = isRecord(sections.evidenceAssessment) ? sections.evidenceAssessment : {};
  const qAnalysisRaw = isRecord(raw.questionAnalysis) ? raw.questionAnalysis : {};
  const mapRaw = isRecord(raw.evidenceMap) ? raw.evidenceMap : {};

  return {
    id,
    query,
    detectedLanguage,
    reportLanguage,
    createdAt:
      typeof raw.createdAt === 'string' && raw.createdAt.trim()
        ? raw.createdAt
        : new Date().toISOString(),
    searchQueriesExecuted: Array.isArray(raw.searchQueriesExecuted)
      ? raw.searchQueriesExecuted.filter((q): q is string => typeof q === 'string')
      : [],
    questionAnalysis: {
      mainClaim:
        typeof qAnalysisRaw.mainClaim === 'string' ? qAnalysisRaw.mainClaim : query,
      context: typeof qAnalysisRaw.context === 'string' ? qAnalysisRaw.context : '',
      subtopics: Array.isArray(qAnalysisRaw.subtopics)
        ? qAnalysisRaw.subtopics.filter((s): s is string => typeof s === 'string')
        : [],
    },
    assessment: raw.assessment as AssessmentLabel,
    ...(evidenceClassification ? { evidenceClassification } : {}),
    assessmentRationale:
      typeof raw.assessmentRationale === 'string' ? raw.assessmentRationale : '',
    sections: {
      directAnswer:
        typeof sections.directAnswer === 'string' ? sections.directAnswer : '',
      supportingEvidence: Array.isArray(sections.supportingEvidence)
        ? sections.supportingEvidence.filter((item): item is InvestigationReport['sections']['supportingEvidence'][number] => isRecord(item) && typeof item.claim === 'string')
        : [],
      contradictingEvidence: Array.isArray(sections.contradictingEvidence)
        ? sections.contradictingEvidence.filter((item): item is InvestigationReport['sections']['contradictingEvidence'][number] => isRecord(item) && typeof item.claim === 'string')
        : [],
      sourceAnalysis: normalizedSources,
      evidenceAssessment: {
        strength: typeof evAssessRaw.strength === 'string' ? evAssessRaw.strength : '',
        limitations:
          typeof evAssessRaw.limitations === 'string' ? evAssessRaw.limitations : '',
        sourceIndependence:
          typeof evAssessRaw.sourceIndependence === 'string'
            ? evAssessRaw.sourceIndependence
            : '',
        agreementAndDisagreement:
          typeof evAssessRaw.agreementAndDisagreement === 'string'
            ? evAssessRaw.agreementAndDisagreement
            : '',
        unresolvedQuestions: Array.isArray(evAssessRaw.unresolvedQuestions)
          ? evAssessRaw.unresolvedQuestions.filter((q): q is string => typeof q === 'string')
          : [],
      },
      finalAssessment:
        typeof sections.finalAssessment === 'string' ? sections.finalAssessment : '',
    },
    evidenceMap: {
      nodes: Array.isArray(mapRaw.nodes) ? (mapRaw.nodes as InvestigationReport['evidenceMap']['nodes']) : [],
      edges: Array.isArray(mapRaw.edges) ? (mapRaw.edges as InvestigationReport['evidenceMap']['edges']) : [],
    },
    processTrace: Array.isArray(raw.processTrace)
      ? (raw.processTrace as InvestigationReport['processTrace'])
      : [],
    ...(isRecord(raw.evidenceIntelligence)
      ? {
          evidenceIntelligence: {
            ...(raw.evidenceIntelligence as unknown as EvidenceIntelligenceSummary),
            isStatisticallyCalibratedProbability: false,
          },
        }
      : {}),
  };
}

/**
 * Strictly validates a WebSearchResponse from /api/search or /api/threads/:id/messages.
 */
export function validateWebSearchResponse(
  raw: unknown,
  uiLanguage: Language = 'bn'
): WebSearchResponse {
  if (!isRecord(raw)) {
    throw invalidResponseError(uiLanguage, 'search payload is not an object');
  }
  const id = typeof raw.id === 'string' && raw.id.trim() ? raw.id.trim() : '';
  const query = typeof raw.query === 'string' && raw.query.trim() ? raw.query.trim() : '';
  const responseLanguage: Language =
    raw.responseLanguage === 'bn' || raw.responseLanguage === 'en'
      ? raw.responseLanguage
      : uiLanguage;
  const detectedLanguage: Language =
    raw.detectedLanguage === 'bn' || raw.detectedLanguage === 'en'
      ? raw.detectedLanguage
      : responseLanguage;

  if (!id || !query || typeof raw.overview !== 'string') {
    throw invalidResponseError(uiLanguage, 'missing search id, query, or overview');
  }

  const rawSources = Array.isArray(raw.sources) ? raw.sources : [];
  const normalizedSources: SearchSourceItem[] = rawSources
    .filter((item): item is Record<string, unknown> => isRecord(item))
    .map((src, idx) => {
      const safeUrl = typeof src.url === 'string' ? toSafeExternalUrl(src.url) ?? '' : '';
      return {
        ...(src as unknown as SearchSourceItem),
        id: typeof src.id === 'string' && src.id.trim() ? src.id.trim() : `S${idx + 1}`,
        originalTitle:
          typeof src.originalTitle === 'string' && src.originalTitle.trim()
            ? src.originalTitle.trim()
            : extractHostSafe(safeUrl || String(src.domain ?? ''), 'Source'),
        url: safeUrl,
        domain:
          typeof src.domain === 'string' && src.domain.trim()
            ? src.domain.trim()
            : safeUrl
              ? extractHostSafe(safeUrl)
              : '',
        publicationDate:
          typeof src.publicationDate === 'string' ? src.publicationDate : null,
        snippet: typeof src.snippet === 'string' ? src.snippet : '',
        relevanceNote: typeof src.relevanceNote === 'string' ? src.relevanceNote : '',
      };
    });

  return {
    id,
    query,
    detectedLanguage,
    responseLanguage,
    createdAt:
      typeof raw.createdAt === 'string' && raw.createdAt.trim()
        ? raw.createdAt
        : new Date().toISOString(),
    searchQueriesExecuted: Array.isArray(raw.searchQueriesExecuted)
      ? raw.searchQueriesExecuted.filter((q): q is string => typeof q === 'string')
      : [],
    overview: raw.overview,
    keyTakeaways: Array.isArray(raw.keyTakeaways)
      ? raw.keyTakeaways.filter((k): k is string => typeof k === 'string')
      : [],
    sources: normalizedSources,
  };
}

/**
 * Validates an AssistantMessage returned from /api/assistant.
 */
export function validateAssistantMessage(
  raw: unknown,
  uiLanguage: Language = 'bn'
): AssistantMessage {
  if (!isRecord(raw) || typeof raw.content !== 'string' || !raw.content.trim()) {
    throw invalidResponseError(uiLanguage, 'invalid assistant reply');
  }
  return {
    id:
      typeof raw.id === 'string' && raw.id.trim()
        ? raw.id
        : `ast_${Date.now()}`,
    role: 'assistant',
    content: raw.content,
    sourceIdsCited: Array.isArray(raw.sourceIdsCited)
      ? raw.sourceIdsCited.filter((s): s is string => typeof s === 'string')
      : undefined,
    additionalSources: Array.isArray(raw.additionalSources)
      ? (raw.additionalSources as VerifiedSource[]).filter(
          (src) => src && typeof src.originalTitle === 'string'
        )
      : undefined,
    timestamp:
      typeof raw.timestamp === 'string' && raw.timestamp.trim()
        ? raw.timestamp
        : new Date().toISOString(),
  };
}

/**
 * Maps a real backend InvestigationReport into the canonical presentation model
 * consumed by InvestigationReportView and SourcesBottomSheet (VERIQ (4).html pattern).
 * Never fabricates URLs, sources, verdicts, or confidence percentages.
 */
export function mapReportToPresentationModel(
  report: InvestigationReport
): VeriqReportPresentation {
  const allSources = Array.isArray(report.sections?.sourceAnalysis)
    ? report.sections.sourceAnalysis
    : [];

  const supportingSources = allSources.filter(
    (s) => s.evidenceRole === 'supporting' && Boolean(toSafeExternalUrl(s.url))
  );
  const opposingSources = allSources.filter(
    (s) => s.evidenceRole === 'contradicting' && Boolean(toSafeExternalUrl(s.url))
  );
  const contextSources = allSources.filter(
    (s) =>
      (s.evidenceRole === 'context' || s.evidenceRole === 'mixed') &&
      Boolean(toSafeExternalUrl(s.url))
  );
  const unmatchedSources = allSources.filter((s) => !toSafeExternalUrl(s.url));
  const verifiedUrlCount =
    supportingSources.length + opposingSources.length + contextSources.length;

  // Determine cited source IDs strictly from backend supporting/contradicting claims and evidence map
  const citedIds = new Set<string>();
  for (const item of report.sections?.supportingEvidence ?? []) {
    for (const sid of item.sourceIds ?? []) citedIds.add(sid);
  }
  for (const item of report.sections?.contradictingEvidence ?? []) {
    for (const sid of item.sourceIds ?? []) citedIds.add(sid);
  }
  for (const node of report.evidenceMap?.nodes ?? []) {
    for (const sid of node.sourceIds ?? []) citedIds.add(sid);
  }

  const toSheetItem = (src: VerifiedSource): SourceSheetItem | null => {
    const safeUrl = toSafeExternalUrl(src.url);
    if (!safeUrl) return null;
    return {
      id: src.id,
      url: safeUrl,
      title: src.originalTitle || src.domain,
      host: extractHostSafe(safeUrl, src.domain),
      publisher: src.publisher,
      role: src.evidenceRole,
      verificationStatus: src.verificationStatus,
      contentAccessLevel: src.contentAccessLevel,
      doi: src.doi,
    };
  };

  const citedSources: SourceSheetItem[] = [];
  const moreSources: SourceSheetItem[] = [];
  const seenUrls = new Set<string>();
  const uniqueHosts: string[] = [];
  const seenHosts = new Set<string>();

  for (const src of allSources) {
    const item = toSheetItem(src);
    if (!item || seenUrls.has(item.url)) continue;
    seenUrls.add(item.url);
    if (!seenHosts.has(item.host)) {
      seenHosts.add(item.host);
      uniqueHosts.push(item.host);
    }
    if (citedIds.has(src.id)) {
      citedSources.push(item);
    } else {
      moreSources.push(item);
    }
  }

  const ei = report.evidenceIntelligence ?? null;
  let insufficientReasonCode: VeriqReportPresentation['insufficientReasonCode'] = null;
  if (verifiedUrlCount === 0) {
    insufficientReasonCode = 'zero_sources';
  } else if (
    ei &&
    (ei.verificationStatus === 'Insufficient Evidence' ||
      ei.verificationStatus === 'Unverifiable')
  ) {
    insufficientReasonCode = 'unverifiable';
  } else if (report.evidenceClassification === 'Insufficient Evidence') {
    insufficientReasonCode = 'insufficient_classification';
  } else if (report.assessment === 'Not Sufficiently Supported') {
    insufficientReasonCode = 'not_sufficiently_supported';
  }

  return {
    reportId: report.id,
    assessment: report.assessment,
    evidenceClassification: report.evidenceClassification,
    isInsufficientEvidence: insufficientReasonCode !== null,
    insufficientReasonCode,
    supportingSources,
    opposingSources,
    contextSources,
    unmatchedSources,
    citedSources,
    moreSources,
    uniqueHosts,
    evidenceIntelligence: ei,
    totalSourceCount: allSources.length,
    verifiedUrlCount,
  };
}

/**
 * Maps a real backend WebSearchResponse into the presentation model consumed by
 * SearchResultsView and SourcesBottomSheet.
 */
export function mapSearchToPresentationModel(
  result: WebSearchResponse
): VeriqSearchPresentation {
  const sources = Array.isArray(result.sources) ? result.sources : [];
  const citedSources: SourceSheetItem[] = [];
  const seenUrls = new Set<string>();
  const uniqueHosts: string[] = [];
  const seenHosts = new Set<string>();

  for (const src of sources) {
    const safeUrl = toSafeExternalUrl(src.url);
    if (!safeUrl || seenUrls.has(safeUrl)) continue;
    seenUrls.add(safeUrl);
    const host = extractHostSafe(safeUrl, src.domain);
    if (!seenHosts.has(host)) {
      seenHosts.add(host);
      uniqueHosts.push(host);
    }
    citedSources.push({
      id: src.id,
      url: safeUrl,
      title: src.originalTitle || host,
      host,
      publisher: src.publisher,
      role: 'search',
      verificationStatus: src.verificationStatus,
      contentAccessLevel: src.contentAccessLevel,
      doi: src.doi,
    });
  }

  return {
    searchId: result.id,
    sources,
    citedSources,
    moreSources: [],
    uniqueHosts,
    isMissingSources: citedSources.length === 0,
    verifiedUrlCount: citedSources.length,
  };
}

export async function fetchBackendHealth(): Promise<HealthStatus | null> {
  try {
    const res = await fetchWithTimeout(
      apiUrl(VERIQ_ENDPOINTS.health),
      { method: 'GET', credentials: 'include', headers: { Accept: 'application/json' } },
      DEFAULT_METADATA_TIMEOUT_MS,
      'en'
    );
    const ct = (res.headers.get('content-type') || '').toLowerCase();
    if (!res.ok || !ct.includes('application/json')) return null;
    const raw = (await res.json()) as unknown;
    if (!isRecord(raw) || typeof raw.ok !== 'boolean' || typeof raw.searchConfigured !== 'boolean') {
      return null;
    }
    return raw as unknown as HealthStatus;
  } catch {
    return null;
  }
}

export async function translateVeriqReport(params: {
  report: InvestigationReport;
  targetLanguage: Language;
  uiLanguage: Language;
  signal?: AbortSignal;
}): Promise<InvestigationReport> {
  const res = await fetchWithTimeout(
    apiUrl(VERIQ_ENDPOINTS.translate),
    {
      method: 'POST',
      credentials: 'include',
      headers: BASE_JSON_HEADERS,
      signal: params.signal,
      body: JSON.stringify({
        report: params.report,
        targetLanguage: params.targetLanguage,
        uiLanguage: params.uiLanguage,
      }),
    },
    DEFAULT_TRANSLATE_TIMEOUT_MS,
    params.uiLanguage
  );
  const raw = await parseJsonResponse<unknown>(res, params.uiLanguage);
  return validateInvestigationReport(raw, params.uiLanguage);
}

export async function askVeriqAssistant(params: {
  report: InvestigationReport;
  question: string;
  history: Array<{ role: 'user' | 'assistant'; content: string }>;
  language: Language;
  signal?: AbortSignal;
}): Promise<AssistantMessage> {
  const res = await fetchWithTimeout(
    apiUrl(VERIQ_ENDPOINTS.assistant),
    {
      method: 'POST',
      credentials: 'include',
      headers: BASE_JSON_HEADERS,
      signal: params.signal,
      body: JSON.stringify({
        report: params.report,
        question: params.question,
        history: params.history.slice(-12),
        language: params.language,
      }),
    },
    DEFAULT_ASSISTANT_TIMEOUT_MS,
    params.language
  );
  const raw = await parseJsonResponse<unknown>(res, params.language);
  return validateAssistantMessage(raw, params.language);
}

/**
 * Validates the response from POST /api/threads/:threadId/messages
 * and attaches non-secret diagnostic response headers.
 */
export function validateThreadSendResponse(
  raw: unknown,
  headers: Pick<Headers, 'get'> | null,
  uiLanguage: Language = 'bn'
): ValidatedThreadSendResult {
  if (!isRecord(raw) || !isRecord(raw.thread) || !isRecord(raw.userMessage) || !isRecord(raw.assistantMessage)) {
    throw invalidResponseError(uiLanguage, 'invalid thread message response');
  }
  const backend: 'postgres' | 'sqlite' =
    raw.backend === 'postgres' ? 'postgres' : 'sqlite';

  return {
    thread: raw.thread as unknown as ChatThread,
    userMessage: raw.userMessage as unknown as ChatMessage,
    assistantMessage: raw.assistantMessage as unknown as ChatMessage,
    deduplicated: Boolean(raw.deduplicated),
    ...(raw.report !== undefined
      ? { report: validateInvestigationReport(raw.report, uiLanguage) }
      : {}),
    ...(raw.searchResult !== undefined
      ? { searchResult: validateWebSearchResponse(raw.searchResult, uiLanguage) }
      : {}),
    backend,
    cacheHit: headers?.get('X-VERIQ-Cache') === 'HIT',
    modelUsed: headers?.get('X-VERIQ-Model-Used') ?? undefined,
    fallbackUsed: headers?.get('X-VERIQ-Fallback-Used') === 'true',
  };
}

export async function fetchCurrentSessionInfo(
  uiLanguage: Language = 'bn'
): Promise<CurrentSessionInfoResponse> {
  const res = await fetchWithTimeout(
    apiUrl(VERIQ_ENDPOINTS.sessionCurrent),
    {
      method: 'GET',
      credentials: 'include',
      headers: { Accept: 'application/json' },
    },
    DEFAULT_METADATA_TIMEOUT_MS,
    uiLanguage
  );
  return parseJsonResponse<CurrentSessionInfoResponse>(res, uiLanguage);
}

export async function renewCurrentSessionOnServer(
  uiLanguage: Language = 'bn'
): Promise<SessionMutationResponse> {
  const res = await fetchWithTimeout(
    apiUrl(VERIQ_ENDPOINTS.sessionRenew),
    {
      method: 'POST',
      credentials: 'include',
      headers: BASE_JSON_HEADERS,
    },
    DEFAULT_METADATA_TIMEOUT_MS,
    uiLanguage
  );
  return parseJsonResponse<SessionMutationResponse>(res, uiLanguage);
}

export async function rotateCurrentSessionOnServer(
  uiLanguage: Language = 'bn'
): Promise<SessionMutationResponse> {
  const res = await fetchWithTimeout(
    apiUrl(VERIQ_ENDPOINTS.sessionRotate),
    {
      method: 'POST',
      credentials: 'include',
      headers: BASE_JSON_HEADERS,
    },
    DEFAULT_METADATA_TIMEOUT_MS,
    uiLanguage
  );
  return parseJsonResponse<SessionMutationResponse>(res, uiLanguage);
}

export async function revokeCurrentSessionOnServer(
  uiLanguage: Language = 'bn'
): Promise<SessionMutationResponse> {
  const res = await fetchWithTimeout(
    apiUrl(VERIQ_ENDPOINTS.sessionCurrent),
    {
      method: 'DELETE',
      credentials: 'include',
      headers: {
        Accept: 'application/json',
        'X-Requested-With': 'VERIQ-Client',
      },
    },
    DEFAULT_METADATA_TIMEOUT_MS,
    uiLanguage
  );
  return parseJsonResponse<SessionMutationResponse>(res, uiLanguage);
}
