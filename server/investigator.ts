import { ThinkingLevel, Type } from '@google/genai';
import {
  coalesceInFlight,
  normalizeQueryKey,
  SmartTtlCache,
} from './cache.js';
import {
  generateContentWithRetry,
  generateContentWithRetryMeta,
  GEMINI_INVESTIGATION_MODEL,
  GEMINI_SEARCH_MODEL,
  detectLanguage,
  parseGeminiJson,
} from './gemini.js';
import type { CorpusRetrievalOptions } from './corpusRetrieval.js';
import { runDualGroundedSearch, type GroundedSearchBundle } from './search.js';
import {
  detectLikelySyndicationClusters,
  verifyPublicationDateAgainstSource,
} from './searchQuality.js';
import {
  calibrateEvidenceClassification,
  evaluateSourceReliability,
} from './sourceReliability.js';
import {
  generateUuidV7,
  preserveOrGenerateEntryId,
} from './services/idGenerator.js';
import {
  buildConversationContextBlock,
  hashConversationContext,
  resolveContextualRetrievalQuery,
} from './services/conversationContext.js';
import type {
  AssessmentLabel,
  AssistantMessage,
  ConversationTurnContext,
  EvidenceItem,
  EvidenceMapEdge,
  EvidenceMapNode,
  InvestigationReport,
  InvestigationStepTrace,
  Language,
  SourceCategory,
  VerifiedSource,
} from '../src/types/veriq.js';

const VALID_ASSESSMENTS: AssessmentLabel[] = [
  'Strongly Supported',
  'Partially Supported',
  'Mixed Evidence',
  'Not Sufficiently Supported',
  'Contradicted by Available Evidence',
];

function sanitizeSourceIds(ids: unknown, validSet: Set<string>): string[] {
  if (!Array.isArray(ids)) return [];
  const clean: string[] = [];
  for (const id of ids) {
    if (typeof id === 'string' && validSet.has(id) && !clean.includes(id)) {
      clean.push(id);
    }
  }
  return clean;
}

export function buildEvidenceIntegrityBrief(bundle: GroundedSearchBundle): string {
  const categoryCounts = new Map<SourceCategory, number>();
  const missingDates: string[] = [];
  const snippetOnlyIds: string[] = [];
  const corpusIds: string[] = [];
  const doiIssues: string[] = [];
  const lowCredibilityIds: string[] = [];

  for (const s of bundle.sources) {
    categoryCounts.set(s.categoryHint, (categoryCounts.get(s.categoryHint) ?? 0) + 1);
    if (!s.publicationDate) missingDates.push(s.id);
    if (s.corpusMetadata?.isInternalCorpus) {
      corpusIds.push(s.id);
    }
    if (
      s.url.includes('news.google.com/rss/articles') ||
      s.corpusMetadata?.contentDepth === 'snippet' ||
      s.contentAccessLevel === 'Snippet Only' ||
      s.contentAccessLevel === 'Metadata Only' ||
      s.extractedText.length < 180
    ) {
      snippetOnlyIds.push(s.id);
    }
    if (s.verificationStatus === 'metadata_mismatch' || s.verificationStatus === 'verification_failed') {
      doiIssues.push(`${s.id} (${s.verificationStatus}: ${s.verificationNote || 'DOI verification caveat'})`);
    }
    if (s.reliabilityTier === 'priority_4_other') {
      lowCredibilityIds.push(s.id);
    }
  }

  const clusters = detectLikelySyndicationClusters(bundle.sources);
  const unavailableChannels = (bundle.institutionalStatus ?? [])
    .filter((st) => st.status === 'unavailable' || st.status === 'rate_limited' || st.status === 'auth_error')
    .map((st) => `${st.channel} (${st.status})`);

  const lines: string[] = ['EVIDENCE INTEGRITY & INDEPENDENCE AUDIT:'];
  const catSummary = Array.from(categoryCounts.entries())
    .map(([k, v]) => `${k}: ${v}`)
    .join(', ');
  lines.push(`- Category Mix: ${catSummary || 'None'}`);
  if (corpusIds.length > 0) {
    lines.push(
      `- Internal Crawler Corpus Sources (indexed locally — NOT live external verification and NOT automatically authoritative; verify claims independently and NEVER convert crawl/fetched timestamps into publication dates): ${corpusIds.join(', ')}`
    );
  }
  if (clusters.length > 0) {
    lines.push(
      `- Potential Non-Independent / Shared-Story Clusters (do NOT treat as independent confirmation): ${clusters
        .map((c) => `[${c.sourceIds.join(', ')}] (${c.reason})`)
        .join('; ')}`
    );
  }
  if (missingDates.length > 0) {
    lines.push(`- Missing Publication Dates (keep null unless stated in text): ${missingDates.join(', ')}`);
  }
  if (snippetOnlyIds.length > 0) {
    lines.push(`- Snippet/Summary-Only Sources (full article body not retrieved; DO NOT claim full paper/article was reviewed): ${snippetOnlyIds.join(', ')}`);
  }
  if (doiIssues.length > 0) {
    lines.push(`- DOI / Metadata Verification Warnings (DO NOT cite as confirmed authoritative studies): ${doiIssues.join('; ')}`);
  }
  if (lowCredibilityIds.length > 0) {
    lines.push(`- Lower-Priority General/Blog/Reference Sources (must NOT be weighted equal to peer-reviewed/institutional evidence): ${lowCredibilityIds.join(', ')}`);
  }
  if (unavailableChannels.length > 0) {
    lines.push(`- Institutional Channels Unavailable/Limited During This Query: ${unavailableChannels.join(', ')}`);
  }
  return lines.join('\n');
}

export function calibrateAssessmentLabel(
  proposed: AssessmentLabel | undefined,
  verifiedSources: VerifiedSource[],
  bundle: GroundedSearchBundle
): AssessmentLabel {
  if (verifiedSources.length === 0) {
    return 'Not Sufficiently Supported';
  }
  let label: AssessmentLabel =
    proposed && VALID_ASSESSMENTS.includes(proposed) ? proposed : 'Not Sufficiently Supported';

  if (verifiedSources.length === 1 && label === 'Strongly Supported') {
    label = 'Partially Supported';
  }

  const corpusSourceIds = new Set(
    bundle.sources.filter((s) => s.corpusMetadata?.isInternalCorpus).map((s) => s.id)
  );
  const externalVerifiedSources = verifiedSources.filter((s) => !corpusSourceIds.has(s.id));

  // Unverified internal crawler corpus documents must NOT establish Strongly Supported on their own
  if (label === 'Strongly Supported' && externalVerifiedSources.length === 0) {
    label = 'Partially Supported';
  }

  const hasAuthoritativePrimary = externalVerifiedSources.some(
    (s) =>
      s.category === 'Government & Official' ||
      s.category === 'International Organization' ||
      s.category === 'Academic & Scientific' ||
      s.category === 'Policy & Think Tank'
  );
  const clusters = detectLikelySyndicationClusters(bundle.sources);
  const clusteredIds = new Set(clusters.flatMap((c) => c.sourceIds));
  const independentSourceCount =
    verifiedSources.length - clusteredIds.size + clusters.length;

  if (
    label === 'Strongly Supported' &&
    !hasAuthoritativePrimary &&
    independentSourceCount <= 1
  ) {
    label = 'Partially Supported';
  }

  return label;
}

const investigationCache = new SmartTtlCache<InvestigationReport>(60, 30 * 60 * 1000);
const translationCache = new SmartTtlCache<InvestigationReport>(60, 30 * 60 * 1000);

export interface InvestigationExecutionResult {
  data: InvestigationReport;
  cacheHit: boolean;
  ageSeconds: number;
  ttlRemainingSeconds: number;
  modelUsed: string;
  usedFallback: boolean;
}

export async function runEvidenceInvestigationWithMeta(
  query: string,
  requestedLanguage?: Language,
  options?: {
    forceRefresh?: boolean;
    corpusOptions?: CorpusRetrievalOptions;
    conversationContext?: ConversationTurnContext[];
  }
): Promise<InvestigationExecutionResult> {
  const detectedLanguage = detectLanguage(query);
  const reportLanguage: Language = requestedLanguage ?? detectedLanguage;
  const hasCustomCorpusOptions = Boolean(
    options?.corpusOptions?.sqlitePath ||
      options?.corpusOptions?.postgresAdapter ||
      options?.corpusOptions?.backend ||
      options?.corpusOptions?.env
  );
  const contextHash = hashConversationContext(options?.conversationContext);
  const cacheKey = contextHash
    ? `${reportLanguage}:${normalizeQueryKey(query)}:ctx:${contextHash}`
    : `${reportLanguage}:${normalizeQueryKey(query)}`;

  if (!options?.forceRefresh && !hasCustomCorpusOptions) {
    const cachedMeta = investigationCache.getWithMeta(cacheKey);
    if (cachedMeta) {
      return {
        data: cachedMeta.value,
        cacheHit: true,
        ageSeconds: cachedMeta.ageSeconds,
        ttlRemainingSeconds: cachedMeta.ttlRemainingSeconds,
        modelUsed: 'cache',
        usedFallback: false,
      };
    }
  } else if (options?.forceRefresh) {
    investigationCache.delete(cacheKey);
  }

  const executeInvestigation = async (): Promise<InvestigationExecutionResult> => {
    const targetLangName = reportLanguage === 'bn' ? 'Bangla (বাংলা)' : 'English';

    // Step 1 & 2: Multi-source live web, academic, institutional & internal crawler corpus retrieval
    const retrievalQuery = resolveContextualRetrievalQuery(
      query,
      options?.conversationContext
    );
    const contextBlock = buildConversationContextBlock(options?.conversationContext);
    const bundle = await runDualGroundedSearch(retrievalQuery, detectedLanguage, options);
    const validSourceIds = new Set(bundle.sources.map((s) => s.id));

  const sourceListText = bundle.sources
    .map((s) => {
      const originInfo = s.corpusMetadata?.isInternalCorpus
        ? ` | Origin: Internal Crawler Corpus (Indexed Document — NOT live verification; Crawled/Retrieved At: ${
            s.corpusMetadata.fetchedAt ?? 'Unknown'
          } — NOT publication date; Depth: ${s.corpusMetadata.contentDepth}; PubDate Source: ${
            s.corpusMetadata.publicationDateSource ?? 'None'
          })`
        : ' | Origin: Live External Search';
      const metaBits = [
        s.doi ? `DOI: ${s.doi}` : null,
        s.authors?.length ? `Authors: ${s.authors.slice(0, 4).join(', ')}` : null,
        s.reliabilityTier ? `Priority Tier: ${s.reliabilityTier}` : null,
        s.verificationStatus ? `Verification: ${s.verificationStatus}` : null,
        s.contentAccessLevel ? `Access Level: ${s.contentAccessLevel}` : null,
        s.studyType ? `Study/Doc Type: ${s.studyType}` : null,
        s.evidenceNature ? `Nature: ${s.evidenceNature}` : null,
      ]
        .filter(Boolean)
        .join(' | ');
      return `[${s.id}] Original Title: "${s.originalTitle}" | Publisher: ${s.publisher ?? s.domain} | Domain: ${s.domain} | Category Hint: ${s.categoryHint}${
        metaBits ? ` | ${metaBits}` : ''
      }${originInfo} | Publication Date: ${s.publicationDate ?? 'Not specified'} | URL: ${s.url}\nExtracted Evidence: ${s.extractedText}`;
    })
    .join('\n\n');

  const evidenceIntegrityBrief = buildEvidenceIntegrityBrief(bundle);

  const synthesisPrompt = `You are VERIQ, an independent Evidence Investigation & Fact Verification Engine.
Core Philosophy: Evidence before conclusions. Never fabricate sources, URLs, publication dates, authors, DOIs, statistics, or quotations. Distinguish retrieved facts from AI interpretation. Preserve scientific qualifications, correlation-vs-causation boundaries, and uncertainty honestly.

USER QUESTION / CLAIM:
"${query}"
${contextBlock ? `\n${contextBlock}\n` : ''}
REPORT OUTPUT LANGUAGE: ${targetLangName}
IMPORTANT: Write all analytical text, summaries, claims, interpretations, limitations, and conclusions in ${targetLangName}. However, do NOT translate or alter the original source titles or URLs.

RETRIEVAL CHANNELS USED:
${bundle.retrievalChannelsUsed.join(', ') || 'None'}

SEARCH QUERIES EXECUTED:
${bundle.searchQueriesExecuted.join(' | ') || 'Direct search executed'}

${evidenceIntegrityBrief}

VERIFIED RETRIEVED SOURCES & EXTRACTED EVIDENCE (ONLY CITE THESE IDs):
${sourceListText || 'NO EXTERNAL WEB SOURCES RETRIEVED.'}

INSTRUCTIONS FOR STRUCTURED 8-STEP INVESTIGATION:
1. Question Analysis: Identify the main claim/question, relevant regional/scientific context, and 3-5 key subtopics (e.g., if about energy/environment, cover full life cycle, policy targets, grid readiness, financing, and local context).
2. Qualitative Assessment: Choose exactly one qualitative label based ONLY on the retrieved evidence:
   - "Strongly Supported"
   - "Partially Supported"
   - "Mixed Evidence"
   - "Not Sufficiently Supported"
   - "Contradicted by Available Evidence"
   (If NO sources were retrieved, only 1 source exists, evidence is snippet-only/unverified, or evidence comes solely from unverified Internal Crawler Corpus documents, you MUST NOT choose "Strongly Supported". Never treat multiple news outlets repeating the same announcement as independent verification. Never treat observational correlation as proven causation.)
3. Section A (directAnswer): Concise, balanced direct answer grounded strictly in retrieved evidence. Explicitly distinguish verified institutional/statistical facts, peer-reviewed academic findings, secondary media reporting, and indexed Internal Crawler Corpus documents. Accurately disclose when only abstracts or snippets were reviewed vs full text.
4. Section B (supportingEvidence): 2-5 distinct findings supporting the claim. For each, separate "sourceFinding" (what retrieved sources actually report, preserving sample/study qualifications and correlation-vs-causation limits) from "interpretation" (analytical implication), tag "directness" ("direct" vs "indirect"), and cite exact "sourceIds" from [${Array.from(validSourceIds).join(', ')}].
5. Section C (contradictingEvidence): 2-5 distinct contradicting findings, counter-evidence, policy implementation gaps, methodological limitations, or caveats. Separate "sourceFinding" from "interpretation", tag "directness" ("direct" vs "indirect"), citing exact "sourceIds". If sources did not address a key counter-aspect, explicitly note that gap.
6. Section D (sourceAnalysis): Evaluate EVERY retrieved source ID in [${Array.from(validSourceIds).join(', ')}]. Assign category, publicationDate (ONLY if explicitly present in retrieved publication metadata/content, else null — NEVER guess and NEVER use crawl/retrieved timestamps as publication dates), relevantFinding, authorityAssessment (explicitly distinguish primary/peer-reviewed evidence from secondary news reporting, flag any DOI verification warnings or unverified Internal Crawler Corpus status), methodologyNote (explicitly state whether only abstract/snippet/metadata or full text was reviewed and note study methodology), and evidenceRole ("supporting" | "contradicting" | "mixed" | "context").
7. Section E (evidenceAssessment): Evaluate strength, limitations (including any missing dates, abstract-only/snippet-only access limits, study design limits, or unavailable institutional channels), sourceIndependence (explicitly state whether news outlets appear to report the same underlying announcement vs independent confirmation, and distinguish crawler-corpus archive items from live external evidence), agreementAndDisagreement, and 2-4 concrete unresolvedQuestions.
8. Section F (finalAssessment): Balanced final conclusion reflecting "Evidence before conclusions" and transparent uncertainty.
9. Evidence Map: Create nodes (1 "main_claim" node, 2-4 "supporting" nodes, 2-4 "contradicting" nodes, 1-3 "research" nodes, 1-2 "unresolved" nodes) and edges connecting them strictly based on the investigated evidence (no unsupported links).
10. Process Trace: Briefly summarize the 8 investigation steps actually performed for this query in ${targetLangName}.`;

  const execRes = await generateContentWithRetryMeta({
    model: GEMINI_INVESTIGATION_MODEL,
    contents: synthesisPrompt,
    config: {
      responseMimeType: 'application/json',
      thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          questionAnalysis: {
            type: Type.OBJECT,
            properties: {
              mainClaim: { type: Type.STRING },
              context: { type: Type.STRING },
              subtopics: { type: Type.ARRAY, items: { type: Type.STRING } },
            },
            required: ['mainClaim', 'context', 'subtopics'],
          },
          assessment: {
            type: Type.STRING,
            enum: VALID_ASSESSMENTS,
          },
          assessmentRationale: { type: Type.STRING },
          directAnswer: { type: Type.STRING },
          supportingEvidence: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                id: { type: Type.STRING },
                claim: { type: Type.STRING },
                sourceFinding: { type: Type.STRING },
                interpretation: { type: Type.STRING },
                directness: { type: Type.STRING, enum: ['direct', 'indirect'] },
                sourceIds: { type: Type.ARRAY, items: { type: Type.STRING } },
              },
              required: ['id', 'claim', 'sourceFinding', 'interpretation', 'sourceIds'],
            },
          },
          contradictingEvidence: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                id: { type: Type.STRING },
                claim: { type: Type.STRING },
                sourceFinding: { type: Type.STRING },
                interpretation: { type: Type.STRING },
                directness: { type: Type.STRING, enum: ['direct', 'indirect'] },
                sourceIds: { type: Type.ARRAY, items: { type: Type.STRING } },
              },
              required: ['id', 'claim', 'sourceFinding', 'interpretation', 'sourceIds'],
            },
          },
          sourceEvaluations: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                sourceId: { type: Type.STRING },
                category: {
                  type: Type.STRING,
                  enum: [
                    'Government & Official',
                    'Academic & Scientific',
                    'International Organization',
                    'Reputable Journalism',
                    'Policy & Think Tank',
                    'Other Web Source',
                  ],
                },
                publicationDate: { type: Type.STRING, nullable: true },
                relevantFinding: { type: Type.STRING },
                authorityAssessment: { type: Type.STRING },
                methodologyNote: { type: Type.STRING },
                evidenceRole: {
                  type: Type.STRING,
                  enum: ['supporting', 'contradicting', 'mixed', 'context'],
                },
              },
              required: [
                'sourceId',
                'category',
                'relevantFinding',
                'authorityAssessment',
                'methodologyNote',
                'evidenceRole',
              ],
            },
          },
          evidenceAssessment: {
            type: Type.OBJECT,
            properties: {
              strength: { type: Type.STRING },
              limitations: { type: Type.STRING },
              sourceIndependence: { type: Type.STRING },
              agreementAndDisagreement: { type: Type.STRING },
              unresolvedQuestions: { type: Type.ARRAY, items: { type: Type.STRING } },
            },
            required: [
              'strength',
              'limitations',
              'sourceIndependence',
              'agreementAndDisagreement',
              'unresolvedQuestions',
            ],
          },
          finalAssessment: { type: Type.STRING },
          evidenceMap: {
            type: Type.OBJECT,
            properties: {
              nodes: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    id: { type: Type.STRING },
                    type: {
                      type: Type.STRING,
                      enum: ['main_claim', 'supporting', 'contradicting', 'research', 'unresolved'],
                    },
                    label: { type: Type.STRING },
                    summary: { type: Type.STRING },
                    sourceIds: { type: Type.ARRAY, items: { type: Type.STRING } },
                  },
                  required: ['id', 'type', 'label', 'summary', 'sourceIds'],
                },
              },
              edges: {
                type: Type.ARRAY,
                items: {
                  type: Type.OBJECT,
                  properties: {
                    from: { type: Type.STRING },
                    to: { type: Type.STRING },
                    relation: {
                      type: Type.STRING,
                      enum: ['supports', 'contradicts', 'qualifies', 'investigates', 'gap'],
                    },
                    label: { type: Type.STRING },
                  },
                  required: ['from', 'to', 'relation', 'label'],
                },
              },
            },
            required: ['nodes', 'edges'],
          },
          processTrace: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                step: { type: Type.INTEGER },
                title: { type: Type.STRING },
                summary: { type: Type.STRING },
              },
              required: ['step', 'title', 'summary'],
            },
          },
        },
        required: [
          'questionAnalysis',
          'assessment',
          'assessmentRationale',
          'directAnswer',
          'supportingEvidence',
          'contradictingEvidence',
          'sourceEvaluations',
          'evidenceAssessment',
          'finalAssessment',
          'evidenceMap',
          'processTrace',
        ],
      },
    },
  });

  const response = execRes.response;
  const parsed = parseGeminiJson<{
    questionAnalysis?: InvestigationReport['questionAnalysis'];
    assessment?: AssessmentLabel;
    assessmentRationale?: string;
    directAnswer?: string;
    supportingEvidence?: EvidenceItem[];
    contradictingEvidence?: EvidenceItem[];
    sourceEvaluations?: Array<{
      sourceId: string;
      category: SourceCategory;
      publicationDate?: string | null;
      relevantFinding: string;
      authorityAssessment: string;
      methodologyNote: string;
      evidenceRole: VerifiedSource['evidenceRole'];
    }>;
    evidenceAssessment?: InvestigationReport['sections']['evidenceAssessment'];
    finalAssessment?: string;
    evidenceMap?: {
      nodes: EvidenceMapNode[];
      edges: EvidenceMapEdge[];
    };
    processTrace?: InvestigationStepTrace[];
  }>(response.text);

  // Re-attach ONLY real verified URLs and original titles from Stage 1; never fabricate missing dates
  const evalMap = new Map((parsed.sourceEvaluations ?? []).map((e) => [e.sourceId, e]));
  const verifiedSources: VerifiedSource[] = bundle.sources.map((raw) => {
    const ev = evalMap.get(raw.id);
    const isCorpus = Boolean(raw.corpusMetadata?.isInternalCorpus);
    const reliability = evaluateSourceReliability({
      url: raw.url,
      domain: raw.domain,
      channel: isCorpus ? 'Crawler Corpus' : 'OpenAlex',
      categoryHint: ev?.category ?? raw.categoryHint,
      originalTitle: raw.originalTitle,
      extractedText: raw.extractedText,
      publisher: raw.publisher,
      doi: raw.doi,
      workType: raw.publicationType,
      verificationStatus: raw.verificationStatus,
      verificationNote: raw.verificationNote,
      isInternalCorpus: isCorpus,
      corpusContentDepth: raw.corpusMetadata?.contentDepth,
    });
    const contentAccessLevel = raw.contentAccessLevel ?? reliability.contentAccessLevel;
    return {
      id: raw.id,
      originalTitle: raw.originalTitle,
      url: raw.url,
      domain: raw.domain,
      category: ev?.category ?? raw.categoryHint,
      publicationDate: verifyPublicationDateAgainstSource(ev?.publicationDate, raw),
      relevantFinding: ev?.relevantFinding ?? raw.extractedText.slice(0, 260),
      authorityAssessment:
        ev?.authorityAssessment ||
        (isCorpus
          ? `${raw.publisher || raw.domain} (Internal Crawler Corpus — unverified indexed document)`
          : raw.publisher || raw.domain),
      methodologyNote:
        ev?.methodologyNote ||
        (isCorpus
          ? `Retrieved from internal crawler corpus (${raw.corpusMetadata?.contentDepth ?? 'full_text'}); requires independent verification.`
          : `${contentAccessLevel}`),
      evidenceRole: ev?.evidenceRole ?? 'context',
      ...(raw.publisher ? { publisher: raw.publisher } : {}),
      ...(raw.doi ? { doi: raw.doi } : {}),
      ...(raw.authors?.length ? { authors: raw.authors } : {}),
      reliabilityTier: raw.reliabilityTier ?? reliability.reliabilityTier,
      verificationStatus: raw.verificationStatus ?? reliability.verificationStatus,
      ...(raw.verificationNote ? { verificationNote: raw.verificationNote } : {}),
      contentAccessLevel,
      evidenceNature: raw.evidenceNature ?? reliability.evidenceNature,
      studyType: raw.studyType ?? reliability.studyType,
      ...(raw.limitations?.length
        ? { limitations: raw.limitations }
        : reliability.warnings.length > 0
          ? { limitations: reliability.warnings }
          : {}),
    };
  });

  const cleanSupporting: EvidenceItem[] = (parsed.supportingEvidence ?? []).map((item, idx) => ({
    id: item.id || `SUP_${idx + 1}`,
    claim: item.claim ?? '',
    sourceFinding: item.sourceFinding ?? '',
    interpretation: item.interpretation ?? '',
    directness: item.directness === 'indirect' ? 'indirect' : 'direct',
    sourceIds: sanitizeSourceIds(item.sourceIds, validSourceIds),
  }));

  const cleanContradicting: EvidenceItem[] = (parsed.contradictingEvidence ?? []).map((item, idx) => ({
    id: item.id || `CON_${idx + 1}`,
    claim: item.claim ?? '',
    sourceFinding: item.sourceFinding ?? '',
    interpretation: item.interpretation ?? '',
    directness: item.directness === 'indirect' ? 'indirect' : 'direct',
    sourceIds: sanitizeSourceIds(item.sourceIds, validSourceIds),
  }));

  const rawNodes = parsed.evidenceMap?.nodes ?? [];
  const validNodeIds = new Set(rawNodes.map((n) => n.id));
  const cleanNodes: EvidenceMapNode[] = rawNodes.map((node) => ({
    id: node.id,
    type: node.type,
    label: node.label,
    summary: node.summary,
    sourceIds: sanitizeSourceIds(node.sourceIds, validSourceIds),
  }));
  const cleanEdges: EvidenceMapEdge[] = (parsed.evidenceMap?.edges ?? []).filter(
    (edge) => validNodeIds.has(edge.from) && validNodeIds.has(edge.to)
  );

  // Calibrate qualitative assessment AND 5-tier research EvidenceClassification deterministically
  const finalAssessmentLabel = calibrateAssessmentLabel(
    parsed.assessment,
    verifiedSources,
    bundle
  );
  const clusters = detectLikelySyndicationClusters(bundle.sources);
  const clusteredIds = new Set(clusters.flatMap((c) => c.sourceIds));
  const independentSourceCount =
    verifiedSources.length - clusteredIds.size + clusters.length;
  const evidenceClassification = calibrateEvidenceClassification(
    finalAssessmentLabel,
    verifiedSources,
    independentSourceCount
  );

  const finalReport: InvestigationReport = {
    id: generateUuidV7(),
    query,
    detectedLanguage,
    reportLanguage,
    createdAt: new Date().toISOString(),
    searchQueriesExecuted: bundle.searchQueriesExecuted,
    questionAnalysis: parsed.questionAnalysis ?? {
      mainClaim: query,
      context: '',
      subtopics: [],
    },
    assessment: finalAssessmentLabel,
    evidenceClassification,
    assessmentRationale: parsed.assessmentRationale ?? '',
    sections: {
      directAnswer: parsed.directAnswer ?? '',
      supportingEvidence: cleanSupporting,
      contradictingEvidence: cleanContradicting,
      sourceAnalysis: verifiedSources,
      evidenceAssessment: parsed.evidenceAssessment ?? {
        strength: '',
        limitations: '',
        sourceIndependence: '',
        agreementAndDisagreement: '',
        unresolvedQuestions: [],
      },
      finalAssessment: parsed.finalAssessment ?? '',
    },
    evidenceMap: {
      nodes: cleanNodes,
      edges: cleanEdges,
    },
    processTrace: parsed.processTrace ?? [],
  };

    if (!hasCustomCorpusOptions) {
      investigationCache.set(cacheKey, finalReport);
    }
    return {
      data: finalReport,
      cacheHit: false,
      ageSeconds: 0,
      ttlRemainingSeconds: 30 * 60,
      modelUsed: execRes.modelUsed,
      usedFallback: execRes.usedFallback,
    };
  };

  if (hasCustomCorpusOptions) {
    return executeInvestigation();
  }
  return coalesceInFlight(`investigate:${cacheKey}`, executeInvestigation);
}

export async function runEvidenceInvestigation(
  query: string,
  requestedLanguage?: Language
): Promise<InvestigationReport> {
  const res = await runEvidenceInvestigationWithMeta(query, requestedLanguage);
  return res.data;
}

export async function translateInvestigationReport(
  report: InvestigationReport,
  targetLanguage: Language
): Promise<InvestigationReport> {
  if (report.reportLanguage === targetLanguage) {
    return report;
  }

  const cacheKey = `${targetLanguage}:${normalizeQueryKey(report.query)}:${report.id}`;
  const cachedTranslation = translationCache.get(cacheKey);
  if (cachedTranslation) {
    return cachedTranslation;
  }

  const targetLangName = targetLanguage === 'bn' ? 'Bangla (বাংলা)' : 'English';

  // Build a payload excluding immutable fields (urls, originalTitles, ids)
  const translatablePayload = {
    questionAnalysis: report.questionAnalysis,
    assessmentRationale: report.assessmentRationale,
    directAnswer: report.sections.directAnswer,
    supportingEvidence: report.sections.supportingEvidence.map((e) => ({
      id: e.id,
      claim: e.claim,
      sourceFinding: e.sourceFinding,
      interpretation: e.interpretation,
    })),
    contradictingEvidence: report.sections.contradictingEvidence.map((e) => ({
      id: e.id,
      claim: e.claim,
      sourceFinding: e.sourceFinding,
      interpretation: e.interpretation,
    })),
    sourceEvaluations: report.sections.sourceAnalysis.map((s) => ({
      id: s.id,
      relevantFinding: s.relevantFinding,
      authorityAssessment: s.authorityAssessment,
      methodologyNote: s.methodologyNote,
    })),
    evidenceAssessment: report.sections.evidenceAssessment,
    finalAssessment: report.sections.finalAssessment,
    evidenceMapNodes: report.evidenceMap.nodes.map((n) => ({
      id: n.id,
      label: n.label,
      summary: n.summary,
    })),
    evidenceMapEdges: report.evidenceMap.edges.map((e, idx) => ({
      idx,
      label: e.label,
    })),
    processTrace: report.processTrace,
  };

  const res = await generateContentWithRetry({
    model: GEMINI_SEARCH_MODEL,
    contents: `Translate the following structured VERIQ evidence investigation report faithfully into ${targetLangName}.
CRITICAL RULES:
- Preserve all factual meanings, citations, nuances, uncertainty, and analytical distinctions accurately.
- Keep all IDs ("id", "idx", "step") strictly unchanged.
- Do NOT invent new claims or alter numbers/units.
- Return valid JSON matching the exact schema.

DATA:
${JSON.stringify(translatablePayload)}`,
    config: {
      responseMimeType: 'application/json',
    },
  });

  const translated = parseGeminiJson<typeof translatablePayload>(res.text);

  const supMap = new Map((translated.supportingEvidence ?? []).map((x) => [x.id, x]));
  const conMap = new Map((translated.contradictingEvidence ?? []).map((x) => [x.id, x]));
  const srcMap = new Map((translated.sourceEvaluations ?? []).map((x) => [x.id, x]));
  const nodeMap = new Map((translated.evidenceMapNodes ?? []).map((x) => [x.id, x]));
  const edgeMap = new Map((translated.evidenceMapEdges ?? []).map((x) => [x.idx, x.label]));

  const translatedReport: InvestigationReport = {
    ...report,
    id: preserveOrGenerateEntryId(report.id),
    reportLanguage: targetLanguage,
    questionAnalysis: translated.questionAnalysis ?? report.questionAnalysis,
    assessmentRationale: translated.assessmentRationale ?? report.assessmentRationale,
    sections: {
      directAnswer: translated.directAnswer ?? report.sections.directAnswer,
      supportingEvidence: report.sections.supportingEvidence.map((orig) => {
        const t = supMap.get(orig.id);
        return t
          ? {
              ...orig,
              claim: t.claim || orig.claim,
              sourceFinding: t.sourceFinding || orig.sourceFinding,
              interpretation: t.interpretation || orig.interpretation,
            }
          : orig;
      }),
      contradictingEvidence: report.sections.contradictingEvidence.map((orig) => {
        const t = conMap.get(orig.id);
        return t
          ? {
              ...orig,
              claim: t.claim || orig.claim,
              sourceFinding: t.sourceFinding || orig.sourceFinding,
              interpretation: t.interpretation || orig.interpretation,
            }
          : orig;
      }),
      // Strictly preserve originalTitle, url, domain, category, publicationDate
      sourceAnalysis: report.sections.sourceAnalysis.map((orig) => {
        const t = srcMap.get(orig.id);
        return t
          ? {
              ...orig,
              relevantFinding: t.relevantFinding || orig.relevantFinding,
              authorityAssessment: t.authorityAssessment || orig.authorityAssessment,
              methodologyNote: t.methodologyNote || orig.methodologyNote,
            }
          : orig;
      }),
      evidenceAssessment: translated.evidenceAssessment ?? report.sections.evidenceAssessment,
      finalAssessment: translated.finalAssessment ?? report.sections.finalAssessment,
    },
    evidenceMap: {
      nodes: report.evidenceMap.nodes.map((orig) => {
        const t = nodeMap.get(orig.id);
        return t
          ? {
              ...orig,
              label: t.label || orig.label,
              summary: t.summary || orig.summary,
            }
          : orig;
      }),
      edges: report.evidenceMap.edges.map((orig, idx) => ({
        ...orig,
        label: edgeMap.get(idx) || orig.label,
      })),
    },
    processTrace: translated.processTrace ?? report.processTrace,
  };

  translationCache.set(cacheKey, translatedReport);
  return translatedReport;
}

export async function answerAssistantFollowUp(
  report: InvestigationReport,
  question: string,
  chatHistory: Array<{ role: 'user' | 'assistant'; content: string }>,
  preferredLanguage?: Language
): Promise<AssistantMessage> {
  const questionLang = detectLanguage(question);
  const outputLang: Language =
    question.match(/[\u0980-\u09FF]/) ? 'bn' : preferredLanguage ?? report.reportLanguage;
  const outputLangName = outputLang === 'bn' ? 'Bangla (বাংলা)' : 'English';

  const needsFreshSearch =
    /additional research|more research|find.*research|new source|more source|search again|আরও গবেষণা|নতুন উৎস|অতিরিক্ত গবেষণা|খুঁজে বের/i.test(
      question
    );

  let additionalSources: VerifiedSource[] = [];
  let extraSearchContext = '';

  if (needsFreshSearch) {
    const bundle = await runDualGroundedSearch(`${report.query} — ${question}`, questionLang);
    const existingUrls = new Set(report.sections.sourceAnalysis.map((s) => s.url));
    let nextIdx = report.sections.sourceAnalysis.length + 1;

    for (const s of bundle.sources) {
      if (!existingUrls.has(s.url)) {
        existingUrls.add(s.url);
        const isCorpus = Boolean(s.corpusMetadata?.isInternalCorpus);
        additionalSources.push({
          id: `S${nextIdx++}`,
          originalTitle: s.originalTitle,
          url: s.url,
          domain: s.domain,
          category: s.categoryHint,
          publicationDate: s.publicationDate,
          relevantFinding: s.extractedText.slice(0, 320),
          authorityAssessment: isCorpus
            ? `${s.publisher || s.domain} (Internal Crawler Corpus — unverified)`
            : s.publisher || s.domain,
          methodologyNote: isCorpus
            ? `Retrieved from internal crawler corpus (${s.corpusMetadata?.contentDepth ?? 'full_text'}) during follow-up research; requires independent verification.`
            : `${s.contentAccessLevel ?? 'Abstract Reviewed'} during follow-up research.`,
          evidenceRole: 'context',
          ...(s.publisher ? { publisher: s.publisher } : {}),
          ...(s.doi ? { doi: s.doi } : {}),
          ...(s.authors?.length ? { authors: s.authors } : {}),
          ...(s.reliabilityTier ? { reliabilityTier: s.reliabilityTier } : {}),
          ...(s.verificationStatus ? { verificationStatus: s.verificationStatus } : {}),
          ...(s.verificationNote ? { verificationNote: s.verificationNote } : {}),
          ...(s.contentAccessLevel ? { contentAccessLevel: s.contentAccessLevel } : {}),
          ...(s.evidenceNature ? { evidenceNature: s.evidenceNature } : {}),
          ...(s.studyType ? { studyType: s.studyType } : {}),
          ...(s.limitations?.length ? { limitations: s.limitations } : {}),
        });
        if (additionalSources.length >= 5) break;
      }
    }
    extraSearchContext = additionalSources
      .map((s) => `[${s.id}] ${s.originalTitle}: ${s.relevantFinding}`)
      .join('\n');
  }

  const allSourcesText = [...report.sections.sourceAnalysis, ...additionalSources]
    .map(
      (s) =>
        `[${s.id}] ${s.originalTitle} (${s.domain}) | Category: ${s.category} | Date: ${
          s.publicationDate ?? 'Not specified'
        } | Finding: ${s.relevantFinding} | Authority: ${s.authorityAssessment} | URL: ${s.url}`
    )
    .join('\n');

  const historyText = chatHistory
    .slice(-6)
    .map((m) => `${m.role === 'user' ? 'User' : 'Assistant'}: ${m.content}`)
    .join('\n');

  const prompt = `You are the VERIQ Investigation Assistant operating strictly within the evidence retrieved for the active investigation.

ACTIVE INVESTIGATION CLAIM: "${report.query}"
ASSESSMENT: ${report.assessment} (${report.assessmentRationale})

DIRECT ANSWER:
${report.sections.directAnswer}

SUPPORTING EVIDENCE:
${report.sections.supportingEvidence
  .map((e) => `- ${e.claim} [Sources: ${e.sourceIds.join(', ')}]: ${e.sourceFinding}`)
  .join('\n')}

CONTRADICTING EVIDENCE & LIMITATIONS:
${report.sections.contradictingEvidence
  .map((e) => `- ${e.claim} [Sources: ${e.sourceIds.join(', ')}]: ${e.sourceFinding}`)
  .join('\n')}

EVIDENCE GAPS & UNRESOLVED QUESTIONS:
${report.sections.evidenceAssessment.unresolvedQuestions.join(' | ')}

AVAILABLE VERIFIED SOURCES:
${allSourcesText}

${extraSearchContext ? `ADDITIONAL LIVE SEARCH FINDINGS:\n${extraSearchContext}\n` : ''}
RECENT CONVERSATION:
${historyText || 'None'}

USER FOLLOW-UP QUESTION (Detected language: ${questionLang}):
"${question}"

INSTRUCTIONS:
1. Answer in ${outputLangName}.
2. Clearly distinguish between:
   - Source Information (what the cited sources [S1], [S2], etc. actually state)
   - Analytical Interpretation (your synthesis, comparison, or explanation of gaps)
3. Cite exact source IDs like [S1] whenever referencing a source. Never invent source IDs, URLs, or facts outside the retrieved evidence.
4. If the retrieved sources do not contain the requested detail, say so transparently.`;

  const res = await generateContentWithRetry({
    model: GEMINI_SEARCH_MODEL,
    contents: prompt,
    config: {
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          answer: { type: Type.STRING },
          sourceIdsCited: {
            type: Type.ARRAY,
            items: { type: Type.STRING },
          },
        },
        required: ['answer', 'sourceIdsCited'],
      },
    },
  });

  const parsed = parseGeminiJson<{
    answer?: string;
    sourceIdsCited?: string[];
  }>(res.text);

  const validAllIds = new Set([
    ...report.sections.sourceAnalysis.map((s) => s.id),
    ...additionalSources.map((s) => s.id),
  ]);

  return {
    id: generateUuidV7(),
    role: 'assistant',
    content: parsed.answer ?? '',
    sourceIdsCited: sanitizeSourceIds(parsed.sourceIdsCited, validAllIds),
    additionalSources: additionalSources.length > 0 ? additionalSources : undefined,
    timestamp: new Date().toISOString(),
  };
}
