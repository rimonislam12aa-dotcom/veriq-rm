import type { Request, Response } from 'express';
import type {
  EvidencePipelineMode,
  HistoryEntry,
  InvestigationReport,
  Language,
} from '../../src/types/veriq.js';
import type { CorpusRetrievalOptions } from '../corpusRetrieval.js';
import type { InvestigationExecutionResult } from '../investigator.js';
import { sanitizeError } from '../redaction.js';
import { runDualGroundedSearch, type GroundedSearchBundle } from '../search.js';
import {
  deduplicateCandidates,
  type RawRetrievedCandidate,
  type RawRetrievedSource,
  type RetrievalChannel,
} from '../searchQuality.js';
import { hashForTelemetry, type EventActorContext } from './eventRegistry.js';
import type { EventService } from './eventService.js';
import type {
  EvidenceIntelligenceReport,
  EvidenceProviderId,
  ProviderCollectionStatus,
} from './evidence/types.js';
import type { EvidenceIntelligenceService } from './evidence/evidenceIntelligenceService.js';
import {
  applyHistoryResponseHeaders,
  logSafeHistoryPersistenceFailure,
  type HistoryMutationResult,
  type HistoryPersistenceService,
} from './historyPersistence.js';
import { generateUuidV7 } from './idGenerator.js';

export type UnifiedWorkflowMode =
  | 'unified'
  | 'evidence_intelligence'
  | 'gemini_preferred';

export interface UnifiedWorkflowDependencies {
  evidenceEngine: EvidenceIntelligenceService;
  historyService?: HistoryPersistenceService;
  eventService?: EventService;
  runSearchBundle?: (
    query: string,
    language: Language,
    options?: { forceRefresh?: boolean; corpusOptions?: CorpusRetrievalOptions }
  ) => Promise<GroundedSearchBundle>;
  runInvestigate?: (
    query: string,
    requestedLanguage?: Language,
    options?: { forceRefresh?: boolean; corpusOptions?: CorpusRetrievalOptions }
  ) => Promise<InvestigationExecutionResult>;
}

export interface UnifiedInvestigationInput {
  query: string;
  language?: Language;
  uiLanguage?: Language;
  mode?: UnifiedWorkflowMode;
  forceRefresh?: boolean;
  includeCorpus?: boolean;
  corpusOptions?: CorpusRetrievalOptions;
  providers?: EvidenceProviderId[];
  verifyDois?: boolean;
  maxResultsPerProvider?: number;
  maxTotalCandidates?: number;
  enableSemanticReasoning?: boolean;
  persistHistory?: boolean;
  timeoutMs?: number;
  correlationId?: string;
  actor?: Partial<EventActorContext>;
  req?: Request;
  res?: Response;
}

export interface UnifiedInvestigationResult {
  report: InvestigationReport;
  evidenceReport: EvidenceIntelligenceReport | null;
  pipelineMode: EvidencePipelineMode;
  modelUsed: string;
  usedFallback: boolean;
  fallbackReason: string | null;
  cacheHit: boolean;
  ageSeconds: number;
  ttlRemainingSeconds: number;
  duplicatesRemovedCount: number;
  providerStatuses: ProviderCollectionStatus[];
  historyPersistence: HistoryMutationResult | null;
  correlationId: string;
  durationMs: number;
}

const DEFAULT_STEP_TIMEOUT_MS = 35_000;
const MIN_STEP_TIMEOUT_MS = 100;
const MAX_STEP_TIMEOUT_MS = 90_000;

function clampTimeout(ms?: number): number {
  if (typeof ms !== 'number' || !Number.isFinite(ms)) return DEFAULT_STEP_TIMEOUT_MS;
  return Math.min(MAX_STEP_TIMEOUT_MS, Math.max(MIN_STEP_TIMEOUT_MS, Math.round(ms)));
}

async function withSafeTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  label: string
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      reject(new Error(`WORKFLOW_TIMEOUT:${label}:${timeoutMs}ms`));
    }, timeoutMs);
  });
  try {
    return await Promise.race([promise, timeoutPromise]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function mapChannelToProviderId(channel: string): EvidenceProviderId {
  const lower = channel.toLowerCase();
  if (lower.includes('openalex')) return 'openalex';
  if (lower.includes('crossref')) return 'crossref';
  if (lower.includes('world bank')) return 'world_bank';
  if (lower.includes('pubmed')) return 'pubmed';
  if (lower.includes('doaj')) return 'doaj';
  if (lower.includes('rss')) return 'government_rss';
  if (lower.includes('google news')) return 'google_news';
  if (lower.includes('wikipedia')) return 'wikipedia';
  return 'crawler_corpus';
}

function inferRetrievalChannel(source: RawRetrievedSource): RetrievalChannel {
  const existingChannel = (source as Partial<RawRetrievedCandidate>).channel;
  if (existingChannel) return existingChannel;
  if (source.corpusMetadata?.isInternalCorpus) return 'Crawler Corpus';
  const domain = (source.domain || '').toLowerCase();
  const url = (source.url || '').toLowerCase();
  const hay = `${domain} ${url}`;
  if (hay.includes('worldbank.org')) return 'World Bank';
  if (hay.includes('pubmed') || hay.includes('ncbi.nlm.nih.gov')) return 'PubMed';
  if (hay.includes('doaj.org')) return 'DOAJ';
  if (hay.includes('wikipedia.org')) return 'Wikipedia';
  if (hay.includes('news.google.com')) return 'Google News RSS';
  if (hay.includes('.gov.bd')) return 'BD Government RSS';
  if (hay.includes('crossref.org')) return 'CrossRef';
  if (
    hay.includes('un.org') ||
    hay.includes('who.int') ||
    hay.includes('imf.org') ||
    hay.includes('adb.org') ||
    hay.includes('oecd.org') ||
    hay.includes('irena.org')
  ) {
    return 'International Org RSS';
  }
  if (source.categoryHint === 'Government & Official') return 'BD Government RSS';
  if (source.categoryHint === 'Reputable Journalism') return 'Google News RSS';
  return 'OpenAlex';
}

function toRawCandidates(sources: RawRetrievedSource[]): RawRetrievedCandidate[] {
  return sources.map((source) => {
    const existing = source as Partial<RawRetrievedCandidate>;
    return {
      ...source,
      channel: inferRetrievalChannel(source),
      ...(existing.hasAbstract !== undefined ? { hasAbstract: existing.hasAbstract } : {}),
      ...(existing.citationCount !== undefined ? { citationCount: existing.citationCount } : {}),
      ...(existing.isRetracted !== undefined ? { isRetracted: existing.isRetracted } : {}),
      ...(existing.workType !== undefined ? { workType: existing.workType } : {}),
    };
  });
}

function buildProviderStatusesFromBundle(bundle: GroundedSearchBundle): ProviderCollectionStatus[] {
  const statuses: ProviderCollectionStatus[] = [];
  for (const st of bundle.institutionalStatus ?? []) {
    const mappedStatus: ProviderCollectionStatus['status'] =
      st.status === 'skipped_by_intent'
        ? 'skipped'
        : st.status === 'ok' ||
            st.status === 'empty' ||
            st.status === 'rate_limited' ||
            st.status === 'unavailable' ||
            st.status === 'auth_error'
          ? st.status
          : 'error';
    statuses.push({
      provider: mapChannelToProviderId(st.channel),
      channel: st.channel,
      status: mappedStatus,
      retrievedCount: st.retrievedCount,
      durationMs: 0,
      ...(st.note ? { note: sanitizeError(st.note, { maxLength: 160 }) } : {}),
    });
  }
  return statuses;
}

/**
 * Phase 4 Unified End-to-End Verification Workflow.
 *
 * Connects existing VERIQ services additively without rewriting or replacing any module:
 *   Search / Evidence Collection -> Deduplication & Provenance Normalization
 *   -> Credibility & Independence Clustering -> Context & Semantic/NLI Reasoning
 *   -> Verification Outcome (all 5 statuses) -> Bilingual Report (legacyReport compatible)
 *   -> Existing HistoryPersistenceService -> Safe EventService telemetry.
 *
 * Includes safe per-step timeouts, partial-provider isolation, sanitized error reporting,
 * and automatic deterministic fallback when Gemini synthesis is unavailable or fails.
 */
export class UnifiedVerificationWorkflow {
  public readonly evidenceEngine: EvidenceIntelligenceService;
  private readonly historyService?: HistoryPersistenceService;
  private readonly eventService?: EventService;
  private readonly runSearchBundleFn: NonNullable<UnifiedWorkflowDependencies['runSearchBundle']>;
  private readonly runInvestigateFn?: UnifiedWorkflowDependencies['runInvestigate'];

  constructor(deps: UnifiedWorkflowDependencies) {
    this.evidenceEngine = deps.evidenceEngine;
    this.historyService = deps.historyService;
    this.eventService = deps.eventService;
    this.runSearchBundleFn = deps.runSearchBundle ?? runDualGroundedSearch;
    this.runInvestigateFn = deps.runInvestigate;
  }

  /**
   * Executes a complete Search -> Evidence Collection -> Semantic Reasoning ->
   * Verification -> Bilingual Report -> History Persistence workflow.
   */
  public async runUnifiedInvestigation(
    input: UnifiedInvestigationInput
  ): Promise<UnifiedInvestigationResult> {
    const startedMs = Date.now();
    const timeoutMs = clampTimeout(input.timeoutMs);
    const correlationId = input.correlationId ?? generateUuidV7();
    const mode: UnifiedWorkflowMode = input.mode ?? 'unified';
    const claim = this.evidenceEngine.extractClaim(input.query, {
      language: input.language,
    });
    const reportLanguage: Language = input.uiLanguage ?? input.language ?? claim.language;
    const actor: Partial<EventActorContext> = input.actor ?? {
      actorKind: 'system',
      verified: false,
    };

    if (this.eventService) {
      await this.eventService.emitSafe({
        eventType: 'investigation.requested',
        correlationId,
        actor,
        resource: { type: 'investigation', id: claim.id },
        metadata: {
          queryLength: claim.originalText.length,
          querySha256: hashForTelemetry(claim.originalText),
          language: claim.language,
          uiLanguage: reportLanguage,
          modelUsed: `unified_${mode}`,
        },
      });
    }

    try {
      // Path 1: Caller prefers existing Gemini investigation service with safe deterministic fallback
      if (mode === 'gemini_preferred' && this.runInvestigateFn) {
        try {
          const invRes = await withSafeTimeout(
            this.runInvestigateFn(input.query, reportLanguage, {
              forceRefresh: input.forceRefresh,
              corpusOptions: input.corpusOptions,
            }),
            timeoutMs,
            'gemini_investigate'
          );

          const attachedReport: InvestigationReport = {
            ...invRes.data,
            evidenceIntelligence: invRes.data.evidenceIntelligence
              ? { ...invRes.data.evidenceIntelligence, correlationId }
              : {
                  verificationStatus:
                    invRes.data.assessment === 'Strongly Supported'
                      ? 'Supported'
                      : invRes.data.assessment === 'Contradicted by Available Evidence'
                        ? 'Refuted'
                        : invRes.data.assessment === 'Mixed Evidence'
                          ? 'Mixed Evidence'
                          : invRes.data.sections.sourceAnalysis.length === 0
                            ? 'Unverifiable'
                            : 'Insufficient Evidence',
                  independentClusterCount: invRes.data.sections.sourceAnalysis.length,
                  totalEvidenceCount: invRes.data.sections.sourceAnalysis.length,
                  supportingIndependentCount: invRes.data.sections.supportingEvidence.length,
                  contradictingIndependentCount: invRes.data.sections.contradictingEvidence.length,
                  partialIndependentCount: 0,
                  contradictionCount: invRes.data.sections.contradictingEvidence.length,
                  scopeDifferenceCount: 0,
                  rejectedCitationCount: 0,
                  credibilityLevel: 'moderate',
                  uncertaintyLevel:
                    invRes.data.sections.sourceAnalysis.length === 0
                      ? 'very_high'
                      : invRes.data.assessment === 'Mixed Evidence' ||
                          invRes.data.assessment === 'Not Sufficiently Supported'
                        ? 'high'
                        : 'moderate',
                  pipelineMode: 'gemini_with_evidence_intelligence',
                  fallbackUsed: invRes.usedFallback,
                  correlationId,
                  isStatisticallyCalibratedProbability: false,
                },
          };

          const historyPersistence = await this.persistIfEnabled(attachedReport, input);

          await this.emitCompleted(correlationId, actor, claim.originalText, attachedReport, {
            modelUsed: invRes.modelUsed,
            cacheHit: invRes.cacheHit,
            durationMs: Date.now() - startedMs,
          });

          return {
            report: attachedReport,
            evidenceReport: null,
            pipelineMode: 'gemini_with_evidence_intelligence',
            modelUsed: invRes.modelUsed,
            usedFallback: invRes.usedFallback,
            fallbackReason: null,
            cacheHit: invRes.cacheHit,
            ageSeconds: invRes.ageSeconds,
            ttlRemainingSeconds: invRes.ttlRemainingSeconds,
            duplicatesRemovedCount: 0,
            providerStatuses: [],
            historyPersistence,
            correlationId,
            durationMs: Date.now() - startedMs,
          };
        } catch (primaryErr) {
          const safeFallbackReason = sanitizeError(primaryErr, { maxLength: 200 });
          const fallbackRes = await this.runDeterministicEvidencePath(claim.originalText, {
            ...input,
            language: claim.language,
            uiLanguage: reportLanguage,
            enableSemanticReasoning: false,
            timeoutMs,
            correlationId,
            fallbackUsed: true,
            fallbackReason: safeFallbackReason,
            pipelineMode: 'deterministic_fallback',
          });

          const historyPersistence = await this.persistIfEnabled(fallbackRes.report, input);

          await this.emitCompleted(
            correlationId,
            actor,
            claim.originalText,
            fallbackRes.report,
            {
              modelUsed: 'evidence_intelligence_fallback',
              cacheHit: false,
              durationMs: Date.now() - startedMs,
            }
          );

          return {
            ...fallbackRes,
            historyPersistence,
            durationMs: Date.now() - startedMs,
          };
        }
      }

      // Path 2: Unified Search -> Evidence Intelligence -> Semantic Reasoning -> Verification
      const unifiedRes = await this.runDeterministicEvidencePath(claim.originalText, {
        ...input,
        language: claim.language,
        uiLanguage: reportLanguage,
        enableSemanticReasoning:
          input.enableSemanticReasoning ?? (mode === 'evidence_intelligence'),
        timeoutMs,
        correlationId,
        fallbackUsed: false,
        fallbackReason: null,
        pipelineMode: 'evidence_intelligence_v1',
      });

      const historyPersistence = await this.persistIfEnabled(unifiedRes.report, input);

      await this.emitCompleted(
        correlationId,
        actor,
        claim.originalText,
        unifiedRes.report,
        {
          modelUsed: unifiedRes.modelUsed,
          cacheHit: false,
          durationMs: Date.now() - startedMs,
        }
      );

      return {
        ...unifiedRes,
        historyPersistence,
        durationMs: Date.now() - startedMs,
      };
    } catch (err) {
      if (this.eventService) {
        await this.eventService.emitSafe({
          eventType: 'investigation.failed',
          correlationId,
          actor,
          resource: { type: 'investigation', id: claim.id },
          metadata: {
            queryLength: claim.originalText.length,
            querySha256: hashForTelemetry(claim.originalText),
            uiLanguage: reportLanguage,
            modelUsed: `unified_${mode}`,
            durationMs: Date.now() - startedMs,
            errorCode: 'UNIFIED_WORKFLOW_FAILED',
          },
        });
      }
      throw err;
    }
  }

  /**
   * Executes Search Bundle retrieval (or EvidenceCollector when provider filters are specified),
   * deduplicates while preserving exact provenance, and passes directly to EvidenceIntelligenceService.
   */
  private async runDeterministicEvidencePath(
    claimText: string,
    input: UnifiedInvestigationInput & {
      language: Language;
      uiLanguage: Language;
      timeoutMs: number;
      correlationId: string;
      fallbackUsed: boolean;
      fallbackReason: string | null;
      pipelineMode: EvidencePipelineMode;
    }
  ): Promise<Omit<UnifiedInvestigationResult, 'historyPersistence' | 'durationMs'>> {
    const useProviderCollector = Boolean(
      (input.providers && input.providers.length > 0) ||
        input.maxResultsPerProvider !== undefined ||
        input.maxTotalCandidates !== undefined
    );

    let evidenceReport: EvidenceIntelligenceReport;
    let duplicatesRemovedCount = 0;
    let searchOutageNote: string | null = null;

    if (useProviderCollector) {
      evidenceReport = await withSafeTimeout(
        this.evidenceEngine.verifyClaim(claimText, {
          language: input.language,
          uiLanguage: input.uiLanguage,
          providers: input.providers,
          includeCorpus: input.includeCorpus,
          corpusOptions: input.corpusOptions,
          verifyDois: input.verifyDois,
          maxResultsPerProvider: input.maxResultsPerProvider,
          maxTotalCandidates: input.maxTotalCandidates,
          enableSemanticReasoning: input.enableSemanticReasoning,
          persistHistory: false, // Unified workflow owns persistence & headers once
          correlationId: input.correlationId,
          actor: input.actor,
        }),
        input.timeoutMs,
        'evidence_collect_and_verify'
      );
    } else {
      // Reuse existing Search Engine grounded bundle with graceful empty-result fallback on outage
      let bundle: GroundedSearchBundle | null = null;
      try {
        bundle = await withSafeTimeout(
          this.runSearchBundleFn(claimText, input.language, {
            forceRefresh: input.forceRefresh,
            corpusOptions: input.corpusOptions,
          }),
          input.timeoutMs,
          'search_bundle'
        );
      } catch (searchErr) {
        searchOutageNote = sanitizeError(searchErr, { maxLength: 180 });
      }

      if (bundle) {
        const deduped = deduplicateCandidates(toRawCandidates(bundle.sources));
        duplicatesRemovedCount =
          (bundle.qualitySummary?.duplicatesRemovedCount ?? 0) + deduped.duplicatesRemovedCount;
        const providerStatuses = buildProviderStatusesFromBundle(bundle);
        evidenceReport = await this.evidenceEngine.verifyFromCandidatesAsync(
          claimText,
          deduped.unique,
          {
            language: input.language,
            uiLanguage: input.uiLanguage,
            queryExecuted: bundle.searchQueriesExecuted.join(' | ') || claimText,
            providerStatuses,
            enableSemanticReasoning: input.enableSemanticReasoning,
          }
        );
      } else {
        // Fallback to multi-provider EvidenceCollector when search bundle failed
        evidenceReport = await withSafeTimeout(
          this.evidenceEngine.verifyClaim(claimText, {
            language: input.language,
            uiLanguage: input.uiLanguage,
            includeCorpus: input.includeCorpus,
            corpusOptions: input.corpusOptions,
            verifyDois: input.verifyDois,
            enableSemanticReasoning: input.enableSemanticReasoning,
            persistHistory: false,
            correlationId: input.correlationId,
            actor: input.actor,
          }),
          input.timeoutMs,
          'evidence_fallback_collect'
        );
      }
    }

    const semanticFallbackUsed = Boolean(
      evidenceReport.semanticReasoning &&
        (evidenceReport.semanticReasoning.providerStatus === 'unavailable' ||
          evidenceReport.semanticReasoning.providerStatus === 'failed')
    );
    const usedFallback =
      input.fallbackUsed || Boolean(searchOutageNote) || semanticFallbackUsed;
    const effectiveFallbackReason =
      input.fallbackReason ??
      searchOutageNote ??
      evidenceReport.semanticReasoning?.sanitizedErrorNote ??
      null;
    const effectivePipelineMode: EvidencePipelineMode =
      input.fallbackUsed || Boolean(searchOutageNote)
        ? 'deterministic_fallback'
        : input.pipelineMode;

    const report: InvestigationReport = {
      ...evidenceReport.legacyReport,
      evidenceIntelligence: {
        ...(evidenceReport.legacyReport.evidenceIntelligence ?? {
          verificationStatus: evidenceReport.verificationStatus,
          independentClusterCount: evidenceReport.independenceClusters.length,
          totalEvidenceCount: evidenceReport.citations.length,
          supportingIndependentCount:
            evidenceReport.confidence.claimSupport.supportingIndependentCount,
            contradictingIndependentCount:
              evidenceReport.confidence.claimSupport.contradictingIndependentCount,
            partialIndependentCount:
              evidenceReport.confidence.claimSupport.partialIndependentCount,
          contradictionCount: evidenceReport.contradictions.length,
          scopeDifferenceCount:
            evidenceReport.semanticReasoning?.contextualDifferences.length ?? 0,
          rejectedCitationCount:
            evidenceReport.semanticReasoning?.rejectedHallucinatedCitations.length ?? 0,
          credibilityLevel: evidenceReport.confidence.sourceCredibility.level,
          uncertaintyLevel: evidenceReport.confidence.overallUncertainty.level,
          isStatisticallyCalibratedProbability: false as const,
        }),
        pipelineMode: effectivePipelineMode,
        fallbackUsed: usedFallback,
        ...(effectiveFallbackReason
          ? { fallbackReason: effectiveFallbackReason.slice(0, 220) }
          : {}),
        correlationId: input.correlationId,
        isStatisticallyCalibratedProbability: false,
      },
    };

    const modelUsed = input.fallbackUsed
      ? 'evidence_intelligence_fallback'
      : evidenceReport.semanticReasoning?.providerStatus === 'ok'
        ? evidenceReport.semanticReasoning.modelUsed ?? 'evidence_intelligence_v1'
        : 'evidence_intelligence_v1';

    return {
      report,
      evidenceReport,
      pipelineMode: effectivePipelineMode,
      modelUsed,
      usedFallback,
      fallbackReason: effectiveFallbackReason,
      cacheHit: false,
      ageSeconds: 0,
      ttlRemainingSeconds: 0,
      duplicatesRemovedCount,
      providerStatuses: evidenceReport.providerStatuses,
      correlationId: input.correlationId,
    };
  }

  /**
   * Retrieves a caller-owned investigation from existing HistoryPersistenceService
   * (zero duplicate persistence systems; enforces session isolation).
   */
  public async getInvestigationForRequest(
    req: Request,
    res: Response,
    investigationId: string
  ): Promise<HistoryEntry | null> {
    if (!this.historyService) return null;
    const listed = await this.historyService.listForRequest(req, res);
    const match = listed.entries.find(
      (entry) => entry.type === 'investigation' && entry.id === investigationId
    );
    return match ?? null;
  }

  private async persistIfEnabled(
    report: InvestigationReport,
    input: UnifiedInvestigationInput
  ): Promise<HistoryMutationResult | null> {
    if (
      input.persistHistory === false ||
      !this.historyService ||
      !input.req ||
      !input.res
    ) {
      return null;
    }
    try {
      return await this.historyService.persistInvestigationOutcome(
        input.req,
        input.res,
        report
      );
    } catch (persistErr) {
      logSafeHistoryPersistenceFailure(
        'unified_workflow.investigate',
        persistErr,
        this.historyService.backend
      );
      const fallbackOutcome: HistoryMutationResult = {
        persisted: false,
        status: 'database_error',
        backend: this.historyService.backend,
        hasSession: false,
        errorCode: 'HISTORY_STORAGE_UNAVAILABLE',
        message: 'Persistent history storage write failed.',
      };
      if (!input.res.headersSent) {
        applyHistoryResponseHeaders(input.res, fallbackOutcome);
      }
      return fallbackOutcome;
    }
  }

  private async emitCompleted(
    correlationId: string,
    actor: Partial<EventActorContext>,
    queryText: string,
    report: InvestigationReport,
    meta: { modelUsed: string; cacheHit: boolean; durationMs: number }
  ): Promise<void> {
    if (!this.eventService) return;
    await this.eventService.emitSafe({
      eventType: 'investigation.completed',
      correlationId,
      actor,
      resource: { type: 'investigation', id: report.id },
      metadata: {
        queryLength: queryText.length,
        querySha256: hashForTelemetry(queryText),
        language: report.reportLanguage,
        modelUsed: meta.modelUsed,
        cacheHit: meta.cacheHit,
        sourceCount: report.sections.sourceAnalysis.length,
        assessment: report.assessment,
        durationMs: meta.durationMs,
      },
    });
  }
}

export function createUnifiedVerificationWorkflow(
  deps: UnifiedWorkflowDependencies
): UnifiedVerificationWorkflow {
  return new UnifiedVerificationWorkflow(deps);
}
