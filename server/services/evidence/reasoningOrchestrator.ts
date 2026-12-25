import type { Language } from '../../../src/types/veriq.js';
import {
  createEntailmentEngine,
  type EntailmentEngine,
  type EntailmentProviderAdapter,
} from './entailmentEngine.js';
import { analyzeSemanticMatches } from './semanticAnalyzer.js';
import type {
  EvidenceRelevanceMatch,
  ExtractedClaim,
  NormalizedEvidence,
  ReasoningConclusionItem,
  SemanticReasoningSummary,
} from './types.js';

export interface ReasoningOrchestratorOptions {
  entailmentEngine?: EntailmentEngine;
  entailmentAdapter?: EntailmentProviderAdapter;
}

export interface RunSemanticReasoningOptions {
  reportLanguage?: Language;
  enableNliProvider?: boolean;
  maxNliItems?: number;
}

/**
 * Phase 2 Reasoning Orchestrator.
 *
 * Coordinates:
 * 1. Fine-grained Context Analysis (time, location, population, definition, units, negation, attribution)
 * 2. Bilingual Semantic Claim Matching (bn-bn, en-en, bn-en, en-bn; topical != factual support)
 * 3. Evidence-grounded NLI Entailment via replaceable provider adapter (with hallucination guard)
 * 4. Structured Supporting/Contradicting reasoning linked to exact supplied evidence IDs
 *
 * Preserves existing independence clusters and never treats uncalibrated model confidence as proof.
 */
export class ReasoningOrchestrator {
  public readonly entailmentEngine: EntailmentEngine;

  constructor(options?: ReasoningOrchestratorOptions) {
    this.entailmentEngine =
      options?.entailmentEngine ?? createEntailmentEngine(options?.entailmentAdapter);
  }

  public async run(
    claim: ExtractedClaim,
    evidenceList: NormalizedEvidence[],
    existingMatches: EvidenceRelevanceMatch[],
    options?: RunSemanticReasoningOptions
  ): Promise<SemanticReasoningSummary> {
    const lang: Language = options?.reportLanguage ?? claim.language;
    const assessments = analyzeSemanticMatches(claim, evidenceList, existingMatches);
    const nli = await this.entailmentEngine.infer(claim, evidenceList, assessments, {
      enabled: options?.enableNliProvider,
      maxItems: options?.maxNliItems,
    });

    const entailmentById = new Map(nli.judgments.map((j) => [j.evidenceId, j]));
    const evById = new Map(evidenceList.map((e) => [e.id, e]));

    const supportingReasoning: ReasoningConclusionItem[] = [];
    const contradictingReasoning: ReasoningConclusionItem[] = [];
    const contextualDifferences: SemanticReasoningSummary['contextualDifferences'] = [];

    for (const a of assessments) {
      const ent = entailmentById.get(a.evidenceId);
      const ev = evById.get(a.evidenceId);
      const label = ent?.label ?? 'insufficient_context';

      if (a.context.scopeDifferences.length > 0) {
        contextualDifferences.push({
          evidenceId: a.evidenceId,
          sourceRefId: a.sourceRefId,
          dimensions: a.context.scopeDifferences.map((s) => s.dimension),
          explanation: a.context.scopeDifferences.map((s) => s.explanation).join(' '),
        });
      }

      if (ev?.isRetracted) continue;

      const isSupport =
        a.semanticRelationship === 'direct_support' ||
        a.semanticRelationship === 'partial_support' ||
        (label === 'entailment' && a.context.scopeDifferences.length === 0);

      const isContradict =
        a.semanticRelationship === 'direct_contradiction' ||
        a.semanticRelationship === 'partial_contradiction' ||
        (label === 'contradiction' && a.context.scopeDifferences.length === 0);

      const reasoningText = ent?.rationale || a.reason;
      const item: ReasoningConclusionItem = {
        evidenceId: a.evidenceId,
        sourceRefId: a.sourceRefId,
        relationship: a.semanticRelationship,
        entailmentLabel: label,
        reasoning: reasoningText,
        originalExcerpt: a.originalEvidenceExcerpt,
        isIndependentLead: a.isIndependentLead,
        clusterId: a.clusterId,
      };

      if (isSupport && !isContradict) {
        supportingReasoning.push(item);
      } else if (isContradict && !isSupport) {
        contradictingReasoning.push(item);
      }
    }

    const languagePairsAnalyzed = Array.from(new Set(assessments.map((a) => a.languagePair)));

    const limitations: string[] = [];
    if (nli.providerStatus === 'unavailable' || nli.providerStatus === 'failed') {
      limitations.push(
        lang === 'bn'
          ? 'বাহ্যিক NLI/AI রিজনিং প্রদানকারী অনুপলব্ধ থাকায় নির্ধারিত (deterministic) সেমান্টিক বিশ্লেষণ ব্যবহার করা হয়েছে; কোনো AI উত্তর তৈরি করা হয়নি।'
          : 'External NLI reasoning provider was unavailable or failed; deterministic semantic analysis was preserved without fabricating AI output.'
      );
    } else if (nli.providerStatus === 'disabled') {
      limitations.push(
        lang === 'bn'
          ? 'বাহ্যিক NLI রিজনিং নিষ্ক্রিয় ছিল; শুধুমাত্র নির্ধারিত সেমান্টিক ও প্রসঙ্গ বিশ্লেষণ সম্পন্ন হয়েছে।'
          : 'External NLI reasoning was disabled; deterministic semantic and context analysis were applied.'
      );
    }
    if (nli.rejectedHallucinatedCitations.length > 0) {
      limitations.push(
        lang === 'bn'
          ? `${nli.rejectedHallucinatedCitations.length}টি অযাচাইকৃত বা কাল্পনিক উদ্ধৃতি/URL/DOI প্রত্যাখ্যান করা হয়েছে।`
          : `${nli.rejectedHallucinatedCitations.length} ungrounded or hallucinated citation/URL/DOI reference(s) were rejected.`
      );
    }
    limitations.push(
      lang === 'bn'
        ? 'সেমান্টিক ও এনটেইলমেন্ট সূচকসমূহ পরিসংখ্যানগতভাবে ক্যালিব্রেটেড সম্ভাবনা নয়।'
        : 'Semantic relevance and entailment indicators are uncalibrated analytical signals, NOT statistical probabilities.'
    );

    const independentSupportCount = supportingReasoning.filter((r) => r.isIndependentLead).length;
    const independentContradictCount = contradictingReasoning.filter((r) => r.isIndependentLead).length;
    const providerLabel =
      nli.providerStatus === 'ok'
        ? `${nli.providerId ?? 'provider'} (${nli.modelUsed ?? 'default'})`
        : `${nli.providerStatus} (deterministic fallback)`;

    const summaryText =
      lang === 'bn'
        ? `সেমান্টিক বিশ্লেষণ (${providerLabel}): ${assessments.length}টি উৎস পরীক্ষা করে ${independentSupportCount}টি স্বাধীন সমর্থনকারী ও ${independentContradictCount}টি স্বাধীন বিরোধিতাকারী যুক্তি পাওয়া গেছে; ${contextualDifferences.length}টি প্রসঙ্গগত পার্থক্য (সময়/স্থান/সংজ্ঞা/একক) শনাক্ত হয়েছে।`
        : `Semantic reasoning (${providerLabel}): analyzed ${assessments.length} source(s), identifying ${independentSupportCount} independent supporting and ${independentContradictCount} independent contradicting reasoning link(s), plus ${contextualDifferences.length} contextual scope difference(s).`;

    return {
      enabled: options?.enableNliProvider !== false,
      providerStatus: nli.providerStatus,
      providerId: nli.providerId,
      modelUsed: nli.modelUsed,
      sanitizedErrorNote: nli.sanitizedErrorNote,
      languagePairsAnalyzed,
      assessments,
      entailments: nli.judgments,
      supportingReasoning,
      contradictingReasoning,
      contextualDifferences,
      rejectedHallucinatedCitations: nli.rejectedHallucinatedCitations,
      summaryText,
      limitations,
      isStatisticallyCalibratedProbability: false,
    };
  }
}

export function createReasoningOrchestrator(
  options?: ReasoningOrchestratorOptions
): ReasoningOrchestrator {
  return new ReasoningOrchestrator(options);
}
