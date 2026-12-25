import type {
  AssessmentLabel,
  EvidenceClassification,
  EvidenceItem,
  InvestigationReport,
  Language,
  VerifiedSource,
} from '../../../src/types/veriq.js';
import { generateUuidV7 } from '../idGenerator.js';
import type {
  ContradictionFinding,
  EvidenceIntelligenceReport,
  EvidenceRelevanceMatch,
  ExtractedClaim,
  IndependenceCluster,
  NormalizedEvidence,
  ProviderCollectionStatus,
  SemanticReasoningSummary,
  SourceCredibilityAssessment,
  VerificationOutcomeStatus,
  VerifiedCitationRecord,
} from './types.js';
import type { VerificationEvaluationResult } from './verificationEngine.js';

export interface BuildReportInput {
  id?: string;
  createdAt?: string;
  reportLanguage: Language;
  claim: ExtractedClaim;
  evidenceList: NormalizedEvidence[];
  credibilityAssessments: SourceCredibilityAssessment[];
  matches: EvidenceRelevanceMatch[];
  clusters: IndependenceCluster[];
  contradictions: ContradictionFinding[];
  evaluation: VerificationEvaluationResult;
  providerStatuses: ProviderCollectionStatus[];
  queryExecuted: string;
  semanticReasoning?: SemanticReasoningSummary;
}

function mapOutcomeToLegacyAssessment(
  status: VerificationOutcomeStatus,
  hasPartial: boolean
): AssessmentLabel {
  switch (status) {
    case 'Supported':
      return 'Strongly Supported';
    case 'Refuted':
      return 'Contradicted by Available Evidence';
    case 'Mixed Evidence':
      return 'Mixed Evidence';
    case 'Insufficient Evidence':
      return hasPartial ? 'Partially Supported' : 'Not Sufficiently Supported';
    case 'Unverifiable':
      return 'Not Sufficiently Supported';
  }
}

function mapOutcomeToClassification(
  status: VerificationOutcomeStatus,
  credLevel: string
): EvidenceClassification {
  if (status === 'Mixed Evidence') return 'Conflicting Evidence';
  if (status === 'Unverifiable') return 'Insufficient Evidence';
  if (status === 'Supported' || status === 'Refuted') {
    return credLevel === 'high' ? 'Strong Evidence' : 'Moderate Evidence';
  }
  return credLevel === 'high' || credLevel === 'moderate'
    ? 'Limited Evidence'
    : 'Insufficient Evidence';
}

function buildLocalizedMethodology(lang: Language): string {
  if (lang === 'bn') {
    return [
      'এই প্রতিবেদনটি VERIQ-এর প্রমাণ বিশ্লেষণ ইঞ্জিন (Evidence Intelligence Engine) দ্বারা নির্ধারিত নিয়মভিত্তিক পদ্ধতিতে তৈরি হয়েছে।',
      'প্রক্রিয়ায় রয়েছে: (১) দাবি নিষ্কাশন ও স্বাভাবিকীকরণ (মূল দাবি অক্ষত রেখে), (২) বহু-উৎস থেকে প্রমাণ সংগ্রহ (OpenAlex, Crossref, World Bank, PubMed, DOAJ, সরকারি RSS, Google News, Wikipedia এবং ঐচ্ছিক অভ্যন্তরীণ কর্পাস),',
      '(৩) সাত-মাত্রিক স্বচ্ছ উৎস নির্ভরযোগ্যতা মূল্যায়ন (জনপ্রিয়তা বা র‍্যাঙ্কিং নির্ভর নয় এবং প্রাতিষ্ঠানিক পরিচয়কে স্বয়ংক্রিয়ভাবে বিশ্বস্ত ধরা হয় না),',
      '(৪) সিন্ডিকেটেড ও অনুলিপি উৎস শনাক্ত করে স্বাধীন উৎস ক্লাস্টারিং, (৫) সরাসরি বিরোধ বনাম সময়/ভৌগোলিক পরিসরগত পার্থক্য নির্ণয়,',
      'এবং (৬) পৃথক আত্মবিশ্বাস ও অনিশ্চয়তা সূচকসহ ব্যাখ্যাযোগ্য সিদ্ধান্ত। সকল সূচক হিউরিস্টিক নির্দেশক এবং পরিসংখ্যানগতভাবে ক্যালিব্রেটেড সম্ভাবনা নয়।',
    ].join(' ');
  }
  return [
    'This report was produced by the VERIQ Evidence Intelligence Engine using a transparent, deterministic pipeline:',
    '(1) verbatim-preserving claim extraction and normalization,',
    '(2) multi-provider evidence collection across OpenAlex, Crossref, World Bank, PubMed, DOAJ, Government RSS, Google News, Wikipedia, and optional internal corpus,',
    '(3) seven-dimension source credibility assessment (excluding search rank/popularity as proof and never auto-trusting academic or government labels alone),',
    '(4) union-find independence clustering to collapse duplicate or syndicated wire copies,',
    '(5) contradiction detection separating direct factual conflicts from temporal or geographic scope differences,',
    'and (6) explainable verdict synthesis with separate credibility, relevance, independence, support, and uncertainty indicators. All numeric indicators are heuristic structural measures and NOT statistically calibrated probabilities.',
  ].join(' ');
}

function buildLimitationsList(
  lang: Language,
  evaluation: VerificationEvaluationResult,
  providerStatuses: ProviderCollectionStatus[]
): string[] {
  const failedProviders = providerStatuses
    .filter((p) => p.status === 'error' || p.status === 'rate_limited' || p.status === 'unavailable')
    .map((p) => `${p.provider} (${p.status})`);

  const limits: string[] = [];
  if (lang === 'bn') {
    limits.push(
      'দাবি-প্রমাণ মিল ও বিরোধ নির্ণয় নির্ধারিত নিয়ম ও দ্বিভাষিক ধারণা-ম্যাপিংয়ের ওপর ভিত্তি করে সম্পন্ন হয়েছে; সূক্ষ্ম অর্থগত যুক্তির ক্ষেত্রে মানবিক পর্যালোচনা প্রয়োজন হতে পারে।'
    );
    limits.push(
      'হিউরিস্টিক নির্ভরযোগ্যতা ও সমর্থন সূচকসমূহ পরিসংখ্যানগতভাবে ক্যালিব্রেটেড সম্ভাবনা নয়।'
    );
    if (failedProviders.length > 0) {
      limits.push(`কিছু উৎস প্রদানকারী অস্থায়ীভাবে অনুপলব্ধ বা সীমিত ছিল: ${failedProviders.join(', ')}।`);
    }
    for (const f of evaluation.uncertaintyFactors) {
      limits.push(f);
    }
  } else {
    limits.push(
      'Claim-evidence alignment and contradiction detection use deterministic lexical and bilingual concept-mapping heuristics; nuanced scientific or legal entailment warrants human review.'
    );
    limits.push(
      'Numeric credibility, relevance, independence, and support indicators are transparent heuristics and NOT statistically calibrated probabilities.'
    );
    if (failedProviders.length > 0) {
      limits.push(`One or more providers did not return results due to availability limits: ${failedProviders.join(', ')}.`);
    }
    for (const f of evaluation.uncertaintyFactors) {
      limits.push(f);
    }
  }
  return Array.from(new Set(limits));
}

function buildVerifiedCitations(evidenceList: NormalizedEvidence[]): VerifiedCitationRecord[] {
  // Never fabricate DOIs, URLs, authors, publishers, or dates — preserve exact retrieved values
  return evidenceList.map((ev) => ({
    sourceRefId: ev.sourceRefId,
    evidenceId: ev.id,
    title: ev.title,
    authors: [...ev.authors],
    publisher: ev.publisher,
    publicationDate: ev.publicationDate,
    url: ev.url,
    doi: ev.doi,
    provider: ev.provider,
    retrievedAt: ev.retrievedAt,
    verificationStatus: ev.verificationStatus,
  }));
}

function buildLegacyInvestigationReport(
  reportId: string,
  createdAt: string,
  lang: Language,
  claim: ExtractedClaim,
  evidenceList: NormalizedEvidence[],
  credibilityById: Map<string, SourceCredibilityAssessment>,
  matchById: Map<string, EvidenceRelevanceMatch>,
  contradictions: ContradictionFinding[],
  evaluation: VerificationEvaluationResult,
  queryExecuted: string,
  limitations: string[]
): InvestigationReport {
  const hasPartial = evaluation.confidence.claimSupport.partialIndependentCount > 0;
  const assessment = mapOutcomeToLegacyAssessment(evaluation.status, hasPartial);
  const evidenceClassification = mapOutcomeToClassification(
    evaluation.status,
    evaluation.confidence.sourceCredibility.level
  );

  const sourceAnalysis: VerifiedSource[] = evidenceList.map((ev) => {
    const match = matchById.get(ev.id)!;
    const cred = credibilityById.get(ev.id)!;
    const role: VerifiedSource['evidenceRole'] =
      match.claimAlignment === 'supports'
        ? 'supporting'
        : match.claimAlignment === 'refutes'
          ? 'contradicting'
          : match.claimAlignment === 'partial_support'
            ? 'mixed'
            : 'context';

    return {
      id: ev.sourceRefId,
      originalTitle: ev.title,
      url: ev.url,
      domain: ev.domain,
      category: ev.categoryHint,
      publicationDate: ev.publicationDate,
      relevantFinding: ev.excerpt || ev.title,
      authorityAssessment: cred.rationale,
      methodologyNote: `${ev.studyType} via ${ev.channel} (${ev.contentAccessLevel})`,
      evidenceRole: role,
      publisher: ev.publisher ?? undefined,
      doi: ev.doi,
      authors: ev.authors.length > 0 ? ev.authors : undefined,
      reliabilityTier: ev.rawReliabilityTier,
      verificationStatus: ev.verificationStatus,
      verificationNote: ev.verificationNote ?? undefined,
      contentAccessLevel: ev.contentAccessLevel,
      evidenceNature: ev.evidenceNature,
      studyType: ev.studyType,
      limitations: cred.limitations.length > 0 ? cred.limitations : undefined,
    };
  });

  const supportingItems: EvidenceItem[] = evidenceList
    .filter((ev) => {
      const m = matchById.get(ev.id);
      return m && (m.claimAlignment === 'supports' || m.claimAlignment === 'partial_support');
    })
    .map((ev) => {
      const m = matchById.get(ev.id)!;
      return {
        id: `sup-${ev.sourceRefId}`,
        claim: claim.originalText,
        sourceFinding: ev.excerpt || ev.title,
        interpretation: m.alignmentReason,
        sourceIds: [ev.sourceRefId],
        directness: m.claimAlignment === 'supports' ? 'direct' : 'indirect',
      };
    });

  const contradictingItems: EvidenceItem[] = evidenceList
    .filter((ev) => matchById.get(ev.id)?.claimAlignment === 'refutes')
    .map((ev) => {
      const m = matchById.get(ev.id)!;
      return {
        id: `con-${ev.sourceRefId}`,
        claim: claim.originalText,
        sourceFinding: ev.excerpt || ev.title,
        interpretation: m.alignmentReason,
        sourceIds: [ev.sourceRefId],
        directness: 'direct',
      };
    });

  const rationale = lang === 'bn' ? evaluation.rationaleBn : evaluation.rationaleEn;

  const nodes: InvestigationReport['evidenceMap']['nodes'] = [
    {
      id: 'claim-root',
      type: 'main_claim',
      label: claim.originalText.slice(0, 80),
      summary: rationale,
      sourceIds: evidenceList.map((e) => e.sourceRefId),
    },
  ];
  const edges: InvestigationReport['evidenceMap']['edges'] = [];

  for (const item of supportingItems.slice(0, 8)) {
    nodes.push({
      id: item.id,
      type: 'supporting',
      label: item.sourceIds.join(', '),
      summary: item.interpretation,
      sourceIds: item.sourceIds,
    });
    edges.push({
      from: item.id,
      to: 'claim-root',
      relation: item.directness === 'direct' ? 'supports' : 'qualifies',
      label: item.directness === 'direct' ? 'Supports' : 'Partial',
    });
  }

  for (const item of contradictingItems.slice(0, 8)) {
    nodes.push({
      id: item.id,
      type: 'contradicting',
      label: item.sourceIds.join(', '),
      summary: item.interpretation,
      sourceIds: item.sourceIds,
    });
    edges.push({
      from: item.id,
      to: 'claim-root',
      relation: 'contradicts',
      label: 'Contradicts',
    });
  }

  return {
    id: reportId,
    query: claim.originalText,
    detectedLanguage: claim.language,
    reportLanguage: lang,
    createdAt,
    searchQueriesExecuted: queryExecuted ? [queryExecuted] : [],
    questionAnalysis: {
      mainClaim: claim.originalText,
      context: `Category: ${claim.category}`,
      subtopics: [
        ...claim.geographicContext.countries,
        ...claim.temporalContext.rawExpressions,
      ].slice(0, 6),
    },
    assessment,
    evidenceClassification,
    assessmentRationale: rationale,
    sections: {
      directAnswer: `${evaluation.status}: ${rationale}`,
      supportingEvidence: supportingItems,
      contradictingEvidence: contradictingItems,
      sourceAnalysis,
      evidenceAssessment: {
        strength: evaluation.confidence.sourceCredibility.summary,
        limitations: limitations.join(' '),
        sourceIndependence: evaluation.confidence.evidenceIndependence.summary,
        agreementAndDisagreement:
          contradictions.length > 0
            ? contradictions.map((c) => c.explanation).join(' ')
            : lang === 'bn'
              ? 'কোনো সরাসরি বিরোধ শনাক্ত হয়নি।'
              : 'No direct factual contradictions detected among independent sources.',
        unresolvedQuestions: evaluation.uncertaintyFactors,
      },
      finalAssessment: `${evaluation.status} — ${rationale}`,
    },
    evidenceMap: { nodes, edges },
    processTrace: [
      { step: 1, title: 'Claim Extraction', summary: `Normalized (${claim.language}) with UUIDv7 ${claim.id}.` },
      { step: 2, title: 'Evidence Collection', summary: `Retrieved ${evidenceList.length} valid normalized source(s).` },
      { step: 3, title: 'Credibility Assessment', summary: evaluation.confidence.sourceCredibility.summary },
      { step: 4, title: 'Independence Clustering', summary: evaluation.confidence.evidenceIndependence.summary },
      { step: 5, title: 'Contradiction Analysis', summary: `${contradictions.length} finding(s) recorded.` },
      { step: 6, title: 'Verification Verdict', summary: `${evaluation.status} (uncertainty: ${evaluation.confidence.overallUncertainty.level}).` },
    ],
  };
}

/**
 * Generates a structured, explainable Evidence Intelligence Report in Bengali (`bn`) or
 * English (`en`), including verified citations and a backward-compatible `legacyReport`
 * for existing HistoryPersistenceService storage without modifying database migrations 001–008.
 */
export function buildEvidenceIntelligenceReport(
  input: BuildReportInput
): EvidenceIntelligenceReport {
  const reportId = input.id ?? generateUuidV7();
  const createdAt = input.createdAt ?? new Date().toISOString();
  const lang = input.reportLanguage;

  const credById = new Map(input.credibilityAssessments.map((c) => [c.evidenceId, c]));
  const matchById = new Map(input.matches.map((m) => [m.evidenceId, m]));

  const packItem = (evidence: NormalizedEvidence) => ({
    evidence,
    match: matchById.get(evidence.id)!,
    credibility: credById.get(evidence.id)!,
  });

  const supportingEvidence = input.evidenceList
    .filter((ev) => {
      const align = matchById.get(ev.id)?.claimAlignment;
      return align === 'supports' || align === 'partial_support';
    })
    .map(packItem);

  const contradictingEvidence = input.evidenceList
    .filter((ev) => matchById.get(ev.id)?.claimAlignment === 'refutes')
    .map(packItem);

  const contextualEvidence = input.evidenceList
    .filter((ev) => {
      const align = matchById.get(ev.id)?.claimAlignment;
      return align === 'neutral_context' || align === 'insufficient_overlap';
    })
    .map(packItem);

  const citations = buildVerifiedCitations(input.evidenceList);
  const baseMethodology = buildLocalizedMethodology(lang);
  const methodology = input.semanticReasoning
    ? `${baseMethodology} ${input.semanticReasoning.summaryText}`
    : baseMethodology;
  const limitations = Array.from(
    new Set([
      ...buildLimitationsList(lang, input.evaluation, input.providerStatuses),
      ...(input.semanticReasoning?.limitations ?? []),
    ])
  );
  const verificationRationale =
    lang === 'bn' ? input.evaluation.rationaleBn : input.evaluation.rationaleEn;

  const legacyReport = buildLegacyInvestigationReport(
    reportId,
    createdAt,
    lang,
    input.claim,
    input.evidenceList,
    credById,
    matchById,
    input.contradictions,
    input.evaluation,
    input.queryExecuted,
    limitations
  );

  if (input.semanticReasoning) {
    legacyReport.processTrace.push({
      step: 7,
      title: lang === 'bn' ? 'সেমান্টিক ও NLI বিশ্লেষণ' : 'Semantic & NLI Reasoning',
      summary: input.semanticReasoning.summaryText,
    });
    if (input.semanticReasoning.contextualDifferences.length > 0) {
      const ctxText = input.semanticReasoning.contextualDifferences
        .map((c) => `[${c.sourceRefId}] ${c.explanation}`)
        .join(' ');
      legacyReport.sections.evidenceAssessment.agreementAndDisagreement =
        `${legacyReport.sections.evidenceAssessment.agreementAndDisagreement} ${ctxText}`.trim();
    }
  }

  const unavailableProviders = input.providerStatuses
    .filter((p) => p.status === 'error' || p.status === 'rate_limited' || p.status === 'unavailable' || p.status === 'auth_error')
    .map((p) => `${p.provider}:${p.status}`)
    .slice(0, 12);

  legacyReport.evidenceIntelligence = {
    verificationStatus: input.evaluation.status,
    independentClusterCount: input.evaluation.confidence.evidenceIndependence.independentClusterCount,
    totalEvidenceCount: input.evaluation.confidence.evidenceIndependence.totalEvidenceCount,
    supportingIndependentCount: input.evaluation.confidence.claimSupport.supportingIndependentCount,
    contradictingIndependentCount: input.evaluation.confidence.claimSupport.contradictingIndependentCount,
    partialIndependentCount: input.evaluation.confidence.claimSupport.partialIndependentCount,
    contradictionCount: input.contradictions.length,
    scopeDifferenceCount: input.semanticReasoning?.contextualDifferences.length ?? 0,
    rejectedCitationCount: input.semanticReasoning?.rejectedHallucinatedCitations.length ?? 0,
    credibilityLevel: input.evaluation.confidence.sourceCredibility.level,
    uncertaintyLevel: input.evaluation.confidence.overallUncertainty.level,
    ...(input.semanticReasoning
      ? {
          semanticProviderStatus: input.semanticReasoning.providerStatus,
          semanticProviderUsed: input.semanticReasoning.providerId,
          semanticSummary: input.semanticReasoning.summaryText.slice(0, 420),
        }
      : {}),
    pipelineMode: 'evidence_intelligence_v1',
    fallbackUsed: Boolean(
      input.semanticReasoning &&
        (input.semanticReasoning.providerStatus === 'unavailable' ||
          input.semanticReasoning.providerStatus === 'failed')
    ),
    ...(input.semanticReasoning?.sanitizedErrorNote
      ? { fallbackReason: input.semanticReasoning.sanitizedErrorNote.slice(0, 220) }
      : {}),
    ...(unavailableProviders.length > 0 ? { unavailableProviders } : {}),
    isStatisticallyCalibratedProbability: false,
  };

  return {
    id: reportId,
    createdAt,
    reportLanguage: lang,
    detectedLanguage: input.claim.language,
    claim: input.claim,
    verificationStatus: input.evaluation.status,
    verificationRationale,
    supportingEvidence,
    contradictingEvidence,
    contextualEvidence,
    sourceAssessments: input.credibilityAssessments,
    matches: input.matches,
    independenceClusters: input.clusters,
    contradictions: input.contradictions,
    confidence: input.evaluation.confidence,
    provenance: input.evaluation.provenance,
    citations,
    providerStatuses: input.providerStatuses,
    methodology,
    limitations,
    ...(input.semanticReasoning ? { semanticReasoning: input.semanticReasoning } : {}),
    legacyReport,
  };
}
