import type {
  ClaimAlignment,
  ConfidenceAndUncertainty,
  ContradictionFinding,
  CredibilityBand,
  EvidenceRelevanceMatch,
  ExtractedClaim,
  IndependenceCluster,
  NormalizedEvidence,
  ProvenanceChainRecord,
  SemanticReasoningSummary,
  SeparateConfidenceDimension,
  SourceCredibilityAssessment,
  UncertaintyLevel,
  VerificationOutcomeStatus,
} from './types.js';

export interface VerificationEvaluationResult {
  status: VerificationOutcomeStatus;
  confidence: ConfidenceAndUncertainty;
  provenance: ProvenanceChainRecord;
  rationaleEn: string;
  rationaleBn: string;
  uncertaintyFactors: string[];
}

function levelFromIndicator(score: number): SeparateConfidenceDimension['level'] {
  if (score >= 75) return 'high';
  if (score >= 52) return 'moderate';
  if (score >= 30) return 'low';
  return 'very_low';
}

function isEligibleIndependentLead(
  ev: NormalizedEvidence,
  match: EvidenceRelevanceMatch,
  cred: SourceCredibilityAssessment
): boolean {
  if (!match.isIndependentLead) return false;
  if (ev.isRetracted) return false;
  if (ev.verificationStatus === 'verification_failed') return false;
  if (cred.overallTier === 'very_low') return false;
  if (match.claimAlignment === 'insufficient_overlap') return false;
  return true;
}

function average(nums: number[]): number {
  if (nums.length === 0) return 0;
  return Math.round(nums.reduce((sum, n) => sum + n, 0) / nums.length);
}

function isStrongCredibility(band: CredibilityBand): boolean {
  return band === 'high' || band === 'moderate';
}

/**
 * Explainable Verification Engine.
 *
 * Strict epistemic rules:
 * - Outcomes are strictly limited to: Supported, Refuted, Mixed Evidence,
 *   Insufficient Evidence, Unverifiable.
 * - Only independent cluster leads (non-retracted, non-failed verification, relevant)
 *   count toward affirmative or refuting counts — syndicated copies never inflate evidence.
 * - Internal crawler corpus records alone cannot produce a definitive Supported/Refuted verdict.
 * - Never forces a definitive verdict when evidence is weak, snippet-only, conflicting, or absent.
 * - Separates source credibility, evidence relevance, evidence independence, claim support,
 *   and overall uncertainty. Heuristic indicators are explicitly NOT calibrated probabilities.
 */
export function evaluateVerificationOutcome(
  claim: ExtractedClaim,
  evidenceList: NormalizedEvidence[],
  credibilityAssessments: SourceCredibilityAssessment[],
  matches: EvidenceRelevanceMatch[],
  clusters: IndependenceCluster[],
  contradictions: ContradictionFinding[],
  semanticReasoning?: SemanticReasoningSummary
): VerificationEvaluationResult {
  const evById = new Map(evidenceList.map((e) => [e.id, e]));
  const credById = new Map(credibilityAssessments.map((c) => [c.evidenceId, c]));

  // Integrate semantic/NLI assessments as additional evidence WITHOUT overriding safety guards
  const effectiveMatches: EvidenceRelevanceMatch[] = semanticReasoning
    ? matches.map((m) => {
        const ev = evById.get(m.evidenceId);
        const sem = semanticReasoning.assessments.find((a) => a.evidenceId === m.evidenceId);
        const ent = semanticReasoning.entailments.find((e) => e.evidenceId === m.evidenceId);
        if (!ev || !sem) return m;
        // Preserve retraction, metadata-only, and scope guards unconditionally
        if (
          ev.isRetracted ||
          ev.verificationStatus === 'verification_failed' ||
          ev.contentAccessLevel === 'Metadata Only' ||
          ev.contentAccessLevel === 'Source Unavailable'
        ) {
          return {
            ...m,
            claimAlignment: m.claimAlignment === 'insufficient_overlap' ? 'insufficient_overlap' : 'neutral_context',
          };
        }
        let refined: ClaimAlignment = m.claimAlignment;
        if (sem.context.scopeDifferences.length > 0) {
          // Scope differences (time/location/population/definition/unit) cannot force direct support or contradiction
          refined = m.claimAlignment === 'insufficient_overlap' ? 'insufficient_overlap' : 'neutral_context';
        } else if (ent?.source === 'provider_nli') {
          if (ent.label === 'entailment') {
            refined = sem.semanticRelationship === 'partial_support' ? 'partial_support' : 'supports';
          } else if (ent.label === 'contradiction') {
            refined = 'refutes';
          } else if (ent.label === 'neutral') {
            refined = 'neutral_context';
          } else {
            refined = 'neutral_context';
          }
        } else if (sem.isTopicalOnlyWithoutSupport && m.claimAlignment === 'supports') {
          // Guard against confusing topical similarity with factual support
          refined = 'neutral_context';
        } else if (sem.semanticRelationship === 'partial_contradiction' && m.claimAlignment !== 'partial_support') {
          // Hedged/preliminary opposing wording must not force a conclusive Refuted verdict alone
          refined = 'neutral_context';
        } else if (sem.semanticRelationship === 'direct_contradiction' && m.claimAlignment !== 'refutes') {
          refined = 'refutes';
        }
        return {
          ...m,
          claimAlignment: refined,
          alignmentReason: ent?.source === 'provider_nli' ? ent.rationale : m.alignmentReason,
        };
      })
    : matches;

  const matchById = new Map(effectiveMatches.map((m) => [m.evidenceId, m]));

  const relevantMatches = effectiveMatches.filter((m) => m.claimAlignment !== 'insufficient_overlap');
  const independentLeads = effectiveMatches.filter((m) => m.isIndependentLead);
  const eligibleLeads = relevantMatches.filter((m) => {
    const ev = evById.get(m.evidenceId);
    const cred = credById.get(m.evidenceId);
    return ev && cred && isEligibleIndependentLead(ev, m, cred);
  });

  const externalEligibleLeads = eligibleLeads.filter((m) => {
    const ev = evById.get(m.evidenceId);
    return Boolean(ev && !ev.provenance.isInternalCorpus);
  });

  const supportingLeads = externalEligibleLeads.filter((m) => m.claimAlignment === 'supports');
  const refutingLeads = externalEligibleLeads.filter((m) => m.claimAlignment === 'refutes');
  const partialLeads = externalEligibleLeads.filter((m) => m.claimAlignment === 'partial_support');

  const strongSupporting = supportingLeads.filter((m) => {
    const cred = credById.get(m.evidenceId);
    return Boolean(cred && isStrongCredibility(cred.overallTier));
  });
  const strongRefuting = refutingLeads.filter((m) => {
    const cred = credById.get(m.evidenceId);
    return Boolean(cred && isStrongCredibility(cred.overallTier));
  });

  const hasSubstantiveContent = externalEligibleLeads.some((m) => {
    const ev = evById.get(m.evidenceId);
    return Boolean(
      ev &&
        (ev.contentAccessLevel === 'Full Text Reviewed' ||
          ev.contentAccessLevel === 'Abstract Reviewed' ||
          ev.evidenceNature === 'official_dataset')
    );
  });

  const retractedCount = evidenceList.filter((e) => e.isRetracted).length;
  const failedVerificationCount = evidenceList.filter(
    (e) => e.verificationStatus === 'verification_failed'
  ).length;
  const hasUnsupportedNumeric = contradictions.some((c) => c.kind === 'unsupported_assertion');
  const hasDirectContradiction = contradictions.some((c) => c.kind === 'direct_contradiction');
  const hasTemporalScopeGap = contradictions.some((c) => c.kind === 'temporal_disagreement');
  const hasGeoScopeGap = contradictions.some((c) => c.kind === 'geographic_disagreement');

  // Determine strict outcome status
  let status: VerificationOutcomeStatus;
  let rationaleEn: string;
  let rationaleBn: string;

  const usableRelevantTotal = externalEligibleLeads.length;
  const directionalTotal = supportingLeads.length + refutingLeads.length;
  const hasOnlyInternalCorpus =
    eligibleLeads.length > 0 && externalEligibleLeads.length === 0;
  const hasNoUsableEvidence =
    evidenceList.length === 0 ||
    relevantMatches.length === 0 ||
    (eligibleLeads.length === 0 &&
      (retractedCount > 0 || failedVerificationCount > 0 || evidenceList.length > 0));

  if (hasNoUsableEvidence) {
    status = 'Unverifiable';
    if (evidenceList.length === 0) {
      rationaleEn =
        'No evidence documents were retrieved from configured providers; the claim cannot be verified with available data.';
      rationaleBn =
        'কনফিগারকৃত উৎসসমূহ থেকে কোনো তথ্য-প্রমাণ পাওয়া যায়নি; উপলব্ধ তথ্যের ভিত্তিতে দাবিটি যাচাই করা সম্ভব নয়।';
    } else if (retractedCount === evidenceList.length || failedVerificationCount === evidenceList.length) {
      rationaleEn =
        'All retrieved candidate sources were either retracted or failed authoritative metadata verification; no verifiable evidence remains.';
      rationaleBn =
        'সংগৃহীত সকল উৎস হয় প্রত্যাহৃত (retracted) অথবা মেটাডেটা যাচাইয়ে ব্যর্থ হয়েছে; কোনো যাচাইযোগ্য প্রমাণ অবশিষ্ট নেই।';
    } else {
      rationaleEn =
        'Retrieved sources lacked sufficient topical overlap or reliable attribution to verify or refute this claim.';
      rationaleBn =
        'সংগৃহীত উৎসসমূহে দাবিটি যাচাই বা খণ্ডন করার মতো পর্যাপ্ত প্রাসঙ্গিকতা বা নির্ভরযোগ্য তথ্য নেই।';
    }
  } else if (hasOnlyInternalCorpus) {
    status = 'Insufficient Evidence';
    rationaleEn =
      'Only internal crawler corpus archive records matched this claim. Independent external corroboration is required before assigning a Supported or Refuted outcome.';
    rationaleBn =
      'শুধুমাত্র অভ্যন্তরীণ ক্রলার আর্কাইভের সাথে দাবিটির মিল পাওয়া গেছে। সমর্থিত বা খণ্ডিত সিদ্ধান্ত দেওয়ার আগে স্বাধীন বাহ্যিক উৎসের নিশ্চয়তা প্রয়োজন।';
  } else if (
    (supportingLeads.length > 0 && refutingLeads.length > 0) ||
    (hasDirectContradiction && directionalTotal >= 2)
  ) {
    status = 'Mixed Evidence';
    rationaleEn = `Independent sources disagree directly on the claim: ${supportingLeads.length} independent cluster(s) support it while ${refutingLeads.length} independent cluster(s) refute it.`;
    rationaleBn = `স্বাধীন উৎসসমূহের মধ্যে সরাসরি মতভিন্নতা রয়েছে: ${supportingLeads.length}টি স্বাধীন ক্লাস্টার দাবিটি সমর্থন করে এবং ${refutingLeads.length}টি স্বাধীন ক্লাস্টার এর বিরোধিতা করে।`;
  } else if (refutingLeads.length >= 2 && strongRefuting.length >= 1 && supportingLeads.length === 0) {
    status = 'Refuted';
    rationaleEn = `${refutingLeads.length} independent source cluster(s) (including ${strongRefuting.length} with moderate-to-high credibility) contradict the claim on the same scope with no independent opposing support.`;
    rationaleBn = `${refutingLeads.length}টি স্বাধীন উৎস ক্লাস্টার (যার মধ্যে ${strongRefuting.length}টি মধ্যম থেকে উচ্চ নির্ভরযোগ্যতাসম্পন্ন) একই প্রেক্ষাপটে দাবিটির বিরোধিতা করেছে এবং বিপরীতে কোনো স্বাধীন সমর্থন পাওয়া যায়নি।`;
  } else if (
    refutingLeads.length === 1 &&
    strongRefuting.length === 1 &&
    supportingLeads.length === 0 &&
    partialLeads.length === 0 &&
    hasSubstantiveContent
  ) {
    const refEv = evById.get(refutingLeads[0].evidenceId);
    const isAuthoritativePrimary =
      refEv &&
      (refEv.evidenceNature === 'official_dataset' ||
        (refEv.evidenceNature === 'primary_evidence' &&
          refEv.verificationStatus === 'verified_metadata'));
    if (isAuthoritativePrimary) {
      status = 'Refuted';
      rationaleEn =
        'One authoritative, verified primary source or official dataset with substantive content directly contradicts the claim, with no independent corroborating support found.';
      rationaleBn =
        'একটি যাচাইকৃত প্রাথমিক উৎস বা সরকারি/প্রাতিষ্ঠানিক ডেটাসেট সরাসরি দাবিটির বিরোধিতা করেছে এবং কোনো স্বাধীন সমর্থন পাওয়া যায়নি।';
    } else {
      status = 'Insufficient Evidence';
      rationaleEn =
        'Only a single independent source contradicts the claim without primary-dataset confirmation or independent corroboration.';
      rationaleBn =
        'মাত্র একটি স্বাধীন উৎস দাবিটির বিরোধিতা করেছে; প্রাথমিক ডেটাসেট বা অতিরিক্ত স্বাধীন উৎসের সমর্থন না থাকায় চূড়ান্ত সিদ্ধান্ত দেওয়া যায়নি।';
    }
  } else if (
    supportingLeads.length >= 2 &&
    strongSupporting.length >= 1 &&
    refutingLeads.length === 0 &&
    !hasUnsupportedNumeric
  ) {
    status = 'Supported';
    rationaleEn = `${supportingLeads.length} independent source cluster(s) (including ${strongSupporting.length} with moderate-to-high credibility) support the claim on the same scope without contradicting independent evidence.`;
    rationaleBn = `${supportingLeads.length}টি স্বাধীন উৎস ক্লাস্টার (যার মধ্যে ${strongSupporting.length}টি মধ্যম থেকে উচ্চ নির্ভরযোগ্যতাসম্পন্ন) একই প্রেক্ষাপটে দাবিটি সমর্থন করে এবং কোনো বিরোধী স্বাধীন প্রমাণ পাওয়া যায়নি।`;
  } else if (
    supportingLeads.length >= 1 &&
    refutingLeads.length === 0 &&
    partialLeads.length === 0 &&
    hasSubstantiveContent &&
    !hasUnsupportedNumeric
  ) {
    const supEv = evById.get(supportingLeads[0].evidenceId);
    const supCred = credById.get(supportingLeads[0].evidenceId);
    if (
      supEv &&
      supCred &&
      supCred.overallTier === 'high' &&
      (supEv.evidenceNature === 'official_dataset' ||
        (supEv.evidenceNature === 'primary_evidence' &&
          supEv.verificationStatus === 'verified_metadata'))
    ) {
      status = 'Supported';
      rationaleEn =
        'Supported by a verified high-credibility primary study or official dataset directly addressing the claim scope, with no contradicting evidence retrieved.';
      rationaleBn =
        'একটি যাচাইকৃত উচ্চ-নির্ভরযোগ্য প্রাথমিক গবেষণা বা প্রাতিষ্ঠানিক ডেটাসেট সরাসরি দাবিটি সমর্থন করে এবং কোনো বিরোধী প্রমাণ পাওয়া যায়নি।';
    } else {
      status = 'Insufficient Evidence';
      rationaleEn =
        'Only one independent source aligns with the claim. Additional independent corroboration is needed to reach a definitive Supported verdict.';
      rationaleBn =
        'মাত্র একটি স্বাধীন উৎস দাবিটির সাথে সামঞ্জস্যপূর্ণ। নিশ্চিত সমর্থিত সিদ্ধান্তের জন্য অতিরিক্ত স্বাধীন উৎসের নিশ্চয়তা প্রয়োজন।';
    }
  } else if (partialLeads.length > 0 && refutingLeads.length > 0) {
    status = 'Mixed Evidence';
    rationaleEn = `Partial supporting evidence (${partialLeads.length} cluster(s)) coexists with contradicting independent evidence (${refutingLeads.length} cluster(s)).`;
    rationaleBn = `আংশিক সমর্থনমূলক প্রমাণের (${partialLeads.length}টি ক্লাস্টার) পাশাপাশি বিরোধিতাকারী স্বাধীন প্রমাণও (${refutingLeads.length}টি ক্লাস্টার) পাওয়া গেছে।`;
  } else if (usableRelevantTotal > 0) {
    status = 'Insufficient Evidence';
    if (hasUnsupportedNumeric) {
      rationaleEn = `Relevant evidence was retrieved (${usableRelevantTotal} independent cluster(s)), but specific numeric figure(s) cited in the claim (${claim.numericMentions.join(', ')}) were not directly confirmed.`;
      rationaleBn = `প্রাসঙ্গিক উৎস পাওয়া গেছে (${usableRelevantTotal}টি স্বাধীন ক্লাস্টার), কিন্তু দাবিতে উল্লিখিত নির্দিষ্ট সংখ্যা (${claim.numericMentions.join(', ')}) সরাসরি নিশ্চিত করা যায়নি।`;
    } else if (!hasSubstantiveContent) {
      rationaleEn = `Retrieved evidence (${usableRelevantTotal} independent cluster(s)) consists solely of snippets or metadata without full-text or abstract verification.`;
      rationaleBn = `সংগৃহীত উৎসসমূহ (${usableRelevantTotal}টি স্বাধীন ক্লাস্টার) শুধুমাত্র সংক্ষিপ্ত স্নিপেট বা মেটাডেটায় সীমাবদ্ধ; পূর্ণ পাঠ্য বা সারসংক্ষেপ যাচাই করা যায়নি।`;
    } else {
      rationaleEn = `Available relevant evidence (${usableRelevantTotal} independent cluster(s)) is partial, contextual, or lacks sufficient independent confirmation to definitively support or refute the claim.`;
      rationaleBn = `উপলব্ধ প্রাসঙ্গিক প্রমাণ (${usableRelevantTotal}টি স্বাধীন ক্লাস্টার) আংশিক বা প্রাসঙ্গিক প্রেক্ষাপটমূলক হওয়ায় দাবিটি চূড়ান্তভাবে সমর্থন বা খণ্ডন করা সম্ভব নয়।`;
    }
  } else {
    status = 'Unverifiable';
    rationaleEn = 'Insufficient verifiable evidence exists to assess this claim.';
    rationaleBn = 'দাবিটি মূল্যায়নের জন্য পর্যাপ্ত যাচাইযোগ্য প্রমাণ উপলব্ধ নেই।';
  }

  // Separate confidence & uncertainty dimensions (explicitly NOT calibrated probabilities)
  const credScores = (externalEligibleLeads.length > 0 ? externalEligibleLeads : eligibleLeads)
    .map((m) => credById.get(m.evidenceId)?.structuralIndicator ?? 0);
  const credAvg = average(credScores);

  const relScores = relevantMatches.map((m) => Math.round(m.semanticSimilarity * 100));
  const relAvg = average(relScores);

  const clusterCount = clusters.length;
  const totalCount = evidenceList.length;
  const independentEligibleCount = externalEligibleLeads.length;
  const independenceScore =
    totalCount === 0
      ? 0
      : Math.min(
          100,
          Math.round(
            (independentEligibleCount / Math.max(1, 3)) * 60 +
              (clusterCount / Math.max(1, totalCount)) * 40
          )
        );

  const maxDirectional = Math.max(supportingLeads.length, refutingLeads.length);
  const supportScore =
    status === 'Mixed Evidence'
      ? 35
      : status === 'Unverifiable'
        ? 0
        : status === 'Insufficient Evidence'
          ? Math.min(48, partialLeads.length * 16 + maxDirectional * 20)
          : Math.min(92, 55 + maxDirectional * 15 + (hasSubstantiveContent ? 10 : 0));

  const uncertaintyFactors: string[] = [];
  if (totalCount === 0) {
    uncertaintyFactors.push('No external evidence documents were retrieved.');
  }
  if (independentEligibleCount < 2 && totalCount > 0) {
    uncertaintyFactors.push('Fewer than two independent, eligible external source clusters.');
  }
  if (totalCount > clusterCount) {
    uncertaintyFactors.push(
      `${totalCount - clusterCount} duplicate or syndicated source(s) were collapsed into existing independence clusters.`
    );
  }
  if (!hasSubstantiveContent && totalCount > 0) {
    uncertaintyFactors.push('Evidence is limited to snippets or metadata without full-text review.');
  }
  if (retractedCount > 0) {
    uncertaintyFactors.push(`${retractedCount} retracted source(s) excluded from affirmative reasoning.`);
  }
  if (failedVerificationCount > 0) {
    uncertaintyFactors.push(`${failedVerificationCount} source(s) failed authoritative metadata verification.`);
  }
  if (hasDirectContradiction) {
    uncertaintyFactors.push('Direct contradiction exists among independent sources on the same scope.');
  }
  if (hasUnsupportedNumeric) {
    uncertaintyFactors.push('Specific numeric figure(s) in the claim lack direct corroboration.');
  }
  if (hasTemporalScopeGap) {
    uncertaintyFactors.push('Some retrieved sources address a different timeframe than the claim.');
  }
  if (hasGeoScopeGap) {
    uncertaintyFactors.push('Some retrieved sources address a different geographic scope.');
  }
  if (hasOnlyInternalCorpus) {
    uncertaintyFactors.push('Only internal crawler archive records matched; external verification is absent.');
  }
  if (semanticReasoning) {
    if (semanticReasoning.providerStatus === 'unavailable' || semanticReasoning.providerStatus === 'failed') {
      uncertaintyFactors.push('External semantic NLI provider unavailable; deterministic reasoning fallback used.');
    }
    if (semanticReasoning.contextualDifferences.length > 0) {
      uncertaintyFactors.push(
        `${semanticReasoning.contextualDifferences.length} evidence item(s) exhibit contextual scope differences (time/location/population/definition/unit).`
      );
    }
    if (semanticReasoning.rejectedHallucinatedCitations.length > 0) {
      uncertaintyFactors.push(
        `${semanticReasoning.rejectedHallucinatedCitations.length} ungrounded reasoning citation(s) were rejected by verification guards.`
      );
    }
  }

  let uncertaintyLevel: UncertaintyLevel;
  if (status === 'Unverifiable' || totalCount === 0) {
    uncertaintyLevel = 'very_high';
  } else if (
    status === 'Mixed Evidence' ||
    status === 'Insufficient Evidence' ||
    uncertaintyFactors.length >= 4
  ) {
    uncertaintyLevel = 'high';
  } else if (uncertaintyFactors.length >= 2 || independentEligibleCount === 1) {
    uncertaintyLevel = 'moderate';
  } else {
    uncertaintyLevel = 'low';
  }

  const semanticAvg = semanticReasoning
    ? average(
        semanticReasoning.assessments
          .filter((a) => a.semanticRelationship !== 'irrelevant')
          .map((a) => Math.round(a.topicalSimilarity * 100))
      )
    : undefined;

  const entailmentCounts = semanticReasoning
    ? {
        entailmentCount: semanticReasoning.entailments.filter((e) => e.label === 'entailment').length,
        contradictionCount: semanticReasoning.entailments.filter((e) => e.label === 'contradiction').length,
        neutralCount: semanticReasoning.entailments.filter((e) => e.label === 'neutral').length,
        insufficientContextCount: semanticReasoning.entailments.filter((e) => e.label === 'insufficient_context').length,
      }
    : undefined;

  const entailmentIndicator = semanticReasoning && entailmentCounts
    ? semanticReasoning.entailments.length === 0
      ? 0
      : Math.round(
          ((entailmentCounts.entailmentCount + entailmentCounts.contradictionCount) /
            semanticReasoning.entailments.length) *
            100
        )
    : 0;

  const confidence: ConfidenceAndUncertainty = {
    ...(semanticReasoning && semanticAvg !== undefined
      ? {
          semanticRelevance: {
            level: levelFromIndicator(semanticAvg),
            heuristicIndicator: semanticAvg,
            summary: `Semantic topical relevance across ${semanticReasoning.assessments.filter((a) => a.semanticRelationship !== 'irrelevant').length} related source(s). Distinct from factual support and NOT a calibrated probability.`,
          },
        }
      : {}),
    ...(semanticReasoning && entailmentCounts
      ? {
          entailmentAssessment: {
            level: levelFromIndicator(entailmentIndicator),
            heuristicIndicator: entailmentIndicator,
            ...entailmentCounts,
            providerUsed: semanticReasoning.providerStatus === 'ok' ? semanticReasoning.providerId : null,
            providerStatus: semanticReasoning.providerStatus,
            summary: `NLI labels: ${entailmentCounts.entailmentCount} entailment, ${entailmentCounts.contradictionCount} contradiction, ${entailmentCounts.neutralCount} neutral, ${entailmentCounts.insufficientContextCount} insufficient_context (${semanticReasoning.providerStatus}). NOT a calibrated probability.`,
          },
        }
      : {}),
    sourceCredibility: {
      level: levelFromIndicator(credAvg),
      heuristicIndicator: credAvg,
      summary:
        credScores.length > 0
          ? `Average structural credibility indicator across ${credScores.length} eligible independent source(s) (not a calibrated probability).`
          : 'No eligible sources available to score structural credibility.',
    },
    evidenceRelevance: {
      level: levelFromIndicator(relAvg),
      heuristicIndicator: relAvg,
      summary:
        relScores.length > 0
          ? `Average lexical/bilingual-concept relevance across ${relScores.length} matched source(s).`
          : 'No relevant evidence matched the claim.',
    },
    evidenceIndependence: {
      level: levelFromIndicator(independenceScore),
      heuristicIndicator: independenceScore,
      independentClusterCount: clusterCount,
      totalEvidenceCount: totalCount,
      summary: `${clusterCount} unique independence cluster(s) identified from ${totalCount} total candidate record(s); ${independentEligibleCount} eligible external cluster(s) used for verdict logic.`,
    },
    claimSupport: {
      level: levelFromIndicator(supportScore),
      heuristicIndicator: supportScore,
      supportingIndependentCount: supportingLeads.length,
      contradictingIndependentCount: refutingLeads.length,
      partialIndependentCount: partialLeads.length,
      summary: `${supportingLeads.length} supporting, ${refutingLeads.length} contradicting, and ${partialLeads.length} partially aligned independent external cluster(s).`,
    },
    overallUncertainty: {
      level: uncertaintyLevel,
      factors: uncertaintyFactors,
      summary:
        uncertaintyFactors.length > 0
          ? `Uncertainty rated "${uncertaintyLevel}" due to ${uncertaintyFactors.length} documented factor(s).`
          : `Uncertainty rated "${uncertaintyLevel}" with corroborating independent evidence and no major scope conflicts.`,
    },
    isStatisticallyCalibratedProbability: false,
    methodologyNote:
      'All indicators are transparent, deterministic heuristic measures (0–100) derived from rule-based source metadata, lexical/bilingual overlap, and independence clustering. They are NOT statistically calibrated probabilities of truth.',
  };

  // Build traceable provenance chain: original claim -> extracted claim -> evidence -> reasoning -> outcome
  const provenance: ProvenanceChainRecord = {
    originalClaim: claim.originalText,
    extractedClaimId: claim.id,
    extractedClaimNormalized: claim.normalizedText,
    links: evidenceList.map((ev) => {
      const m = matchById.get(ev.id)!;
      const c = credById.get(ev.id)!;
      return {
        evidenceId: ev.id,
        sourceRefId: ev.sourceRefId,
        provider: ev.provider,
        url: ev.url,
        title: ev.title,
        excerpt: ev.excerpt,
        alignment: m.claimAlignment,
        credibilityTier: c.overallTier,
        isIndependentLead: m.isIndependentLead,
        reasoning: `${m.alignmentReason} [Credibility: ${c.overallTier}; ${
          m.isIndependentLead ? 'independent cluster lead' : `grouped as non-independent duplicate of ${m.duplicateOfEvidenceId}`
        }]`,
      };
    }),
    finalOutcome: status,
  };

  // Ensure unused variable lint passes cleanly
  void independentLeads;

  return {
    status,
    confidence,
    provenance,
    rationaleEn,
    rationaleBn,
    uncertaintyFactors,
  };
}
