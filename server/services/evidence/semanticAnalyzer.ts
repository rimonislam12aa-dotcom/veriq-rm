import { convertBanglaDigits, normalizeClaimText } from './claimExtractor.js';
import { analyzeClaimEvidenceContext } from './contextAnalyzer.js';
import { detectTextLanguage } from './evidenceNormalizer.js';
import type {
  ClaimEvidenceContextAnalysis,
  EvidenceRelevanceMatch,
  ExtractedClaim,
  LanguagePairTag,
  NormalizedEvidence,
  SemanticEvidenceAssessment,
  SemanticRelationship,
} from './types.js';

const STOPWORDS = new Set([
  'the', 'and', 'for', 'are', 'but', 'not', 'you', 'all', 'can', 'had', 'was',
  'one', 'our', 'out', 'has', 'have', 'been', 'were', 'they', 'their', 'this', 'that',
  'with', 'from', 'into', 'than', 'then', 'about', 'would', 'there', 'which', 'what',
  'when', 'where', 'will', 'more', 'some', 'such', 'only', 'also', 'very', 'over',
  'after', 'before', 'between', 'during', 'under', 'both', 'each', 'many', 'most',
  'এবং', 'কিন্তু', 'যদি', 'তবে', 'কারণ', 'যে', 'যা', 'এই', 'সেই', 'এটি', 'তার',
  'তাদের', 'হয়', 'হয়', 'হয়েছে', 'হয়েছে', 'হবে', 'করা', 'করে', 'করেছে', 'করছে',
  'থেকে', 'দিয়ে', 'দিয়ে', 'নিয়ে', 'নিয়ে', 'জন্য', 'সাথে', 'সঙ্গে', 'মধ্যে', 'একটি',
]);

// Expanded bilingual concept bridge supporting bn->bn, en->en, bn->en, and en->bn
const BILINGUAL_CONCEPTS: Array<[RegExp, string]> = [
  [/বাংলাদেশ/g, 'bangladesh'],
  [/ভারত/g, 'india'],
  [/পাকিস্তান/g, 'pakistan'],
  [/চীন/g, 'china'],
  [/যুক্তরাষ্ট্র|আমেরিকা|মার্কিন/g, 'usa'],
  [/যুক্তরাজ্য|ব্রিটেন/g, 'uk'],
  [/সৌর/g, 'solar'],
  [/বায়ু|বায়ু/g, 'wind'],
  [/নবায়নযোগ্য|নবায়নযোগ্য/g, 'renewable'],
  [/বিদ্যুৎ/g, 'electricity'],
  [/জ্বালানি/g, 'energy'],
  [/জলবায়ু|জলবায়ু/g, 'climate'],
  [/কার্বন/g, 'carbon'],
  [/মুদ্রাস্ফীতি|মূল্যস্ফীতি/g, 'inflation'],
  [/জিডিপি/g, 'gdp'],
  [/রেমিট্যান্স/g, 'remittance'],
  [/রপ্তানি/g, 'export'],
  [/আমদানি/g, 'import'],
  [/অর্থনীতি|অর্থনৈতিক/g, 'economy'],
  [/স্বাস্থ্য/g, 'health'],
  [/টিকা/g, 'vaccine'],
  [/ক্যান্সার/g, 'cancer'],
  [/রোগ/g, 'disease'],
  [/মৃত্যুহার/g, 'mortality'],
  [/সক্ষমতা|ক্ষমতা/g, 'capacity'],
  [/উৎপাদন/g, 'generation'],
  [/বেড়েছে|বেড়েছে|বৃদ্ধি/g, 'increase'],
  [/কমেছে|হ্রাস/g, 'decrease'],
  [/সরকার|সরকারি/g, 'government'],
  [/নীতি/g, 'policy'],
  [/শিক্ষা/g, 'education'],
  [/দারিদ্র্য/g, 'poverty'],
  [/জনসংখ্যা/g, 'population'],
  [/শতাংশ/g, 'percent'],
  [/প্রমাণ/g, 'evidence'],
];

const INCREASE_RE =
  /\b(increase[sd]?|increasing|rose|risen|grew|growth|expanded|higher|surge[sd]?|jump(?:ed)?|up\s+by|doubled)\b|(বেড়েছে|বেড়েছে|বৃদ্ধি|বেশি|দ্বিগুণ)/i;
const DECREASE_RE =
  /\b(decrease[sd]?|decreasing|fell|fallen|drop(?:ped)?|decline[sd]?|declining|lower|shrink|shrunk|down\s+by|reduced|halved)\b|(কমেছে|হ্রাস|নিম্নমুখী|কমা|অর্ধেক)/i;
const STRONG_AFFIRM_RE =
  /\b(confirms?|confirmed|proves?|proved|corroborates?|verified|supports?|supported|consistent with|achieved|effective)\b|(নিশ্চিত করেছে|প্রমাণ করেছে|সমর্থন করে|যাচাইকৃত|অর্জন করেছে|কার্যকর)/i;
const STRONG_REFUTE_RE =
  /\b(refutes?|refuted|disproves?|debunked|contradicts?|contrary to|false|no evidence|not supported|no link|no causal|denied|denies|rejected)\b|(কোনো প্রমাণ নেই|প্রমাণিত নয়|প্রমাণিত নয়|খণ্ডন|বিরোধী|মিথ্যা|ভুল|অস্বীকার|বাতিল|পাওয়া যায়নি|পাওয়া যায়নি)/i;

function tokenizeConceptSet(text: string): Set<string> {
  let norm = convertBanglaDigits(normalizeClaimText(text).toLowerCase());
  for (const [re, canonical] of BILINGUAL_CONCEPTS) {
    norm = norm.replace(re, ` ${canonical} `);
  }
  const tokens = norm
    .replace(/[^\p{L}\p{N}%.\s-]/gu, ' ')
    .split(/\s+/)
    .map((t) => t.replace(/^-+|-+$/g, '').trim())
    .filter((t) => t.length >= 2 && !STOPWORDS.has(t));
  return new Set(tokens);
}

function computeTopicalSimilarity(claimText: string, evidenceText: string): number {
  const a = tokenizeConceptSet(claimText);
  const b = tokenizeConceptSet(evidenceText);
  if (a.size === 0 || b.size === 0) return 0;
  let shared = 0;
  for (const tok of a) {
    if (b.has(tok)) shared += 1;
  }
  const union = a.size + b.size - shared;
  const jaccard = union > 0 ? shared / union : 0;
  const containment = shared / Math.min(a.size, b.size);
  return Number(Math.min(1, Math.max(jaccard, containment * 0.72)).toFixed(3));
}

export function detectLanguagePair(
  claim: ExtractedClaim,
  evidence: NormalizedEvidence
): LanguagePairTag {
  const evLang =
    evidence.language === 'bn' || evidence.language === 'en'
      ? evidence.language
      : detectTextLanguage(`${evidence.title} ${evidence.excerpt}`);
  if (evLang === 'mixed' || evLang === 'unknown') return 'mixed';
  if (claim.language === 'bn' && evLang === 'bn') return 'bn-bn';
  if (claim.language === 'en' && evLang === 'en') return 'en-en';
  if (claim.language === 'bn' && evLang === 'en') return 'bn-en';
  return 'en-bn';
}

/**
 * Evaluates semantic claim-evidence relationships across bn-bn, en-en, bn-en, and en-bn pairs.
 *
 * Key safeguards:
 * - Strictly preserves originalClaimText and originalEvidenceExcerpt verbatim.
 * - Never equates topical similarity with factual support.
 * - Uses full Context Analysis (time, location, population, definitions, units, comparisons,
 *   qualifications, negation, attribution) to distinguish genuine contradictions from scope differences.
 */
export function analyzeSemanticMatch(
  claim: ExtractedClaim,
  evidence: NormalizedEvidence,
  existingMatch: Pick<EvidenceRelevanceMatch, 'clusterId' | 'isIndependentLead'>,
  precomputedContext?: ClaimEvidenceContextAnalysis
): SemanticEvidenceAssessment {
  const context = precomputedContext ?? analyzeClaimEvidenceContext(claim, evidence);
  const languagePair = detectLanguagePair(claim, evidence);
  const evText = `${evidence.title} ${evidence.excerpt}`;
  const topicalSimilarity = computeTopicalSimilarity(claim.normalizedText, evText);

  const claimInc = INCREASE_RE.test(claim.normalizedText);
  const claimDec = DECREASE_RE.test(claim.normalizedText);
  const evInc = INCREASE_RE.test(evText);
  const evDec = DECREASE_RE.test(evText);
  const evAffirm = STRONG_AFFIRM_RE.test(evText);
  const evRefute = STRONG_REFUTE_RE.test(evText);

  const directionConflict =
    (claimInc && evDec && !evInc) || (claimDec && evInc && !evDec);
  const directionAligned =
    (claimInc && evInc && !evDec) || (claimDec && evDec && !evInc);
  const nonUnitNumConflict = context.numbers.discrepancies.some((d) => !d.isUnitMismatch);
  const hasScopeGap = context.scopeDifferences.length > 0;
  const isInsufficientDepth =
    evidence.contentAccessLevel === 'Metadata Only' ||
    evidence.contentAccessLevel === 'Source Unavailable';

  let semanticRelationship: SemanticRelationship = 'irrelevant';
  let factualSupportIndicator = 0;
  let reason = 'Low topical and contextual overlap with the claim.';
  let isTopicalOnlyWithoutSupport = false;

  if (evidence.isRetracted) {
    semanticRelationship = 'contextual_relevance';
    factualSupportIndicator = 0;
    reason = 'Retracted source retained strictly for audit/context — cannot support or refute the claim.';
    isTopicalOnlyWithoutSupport = topicalSimilarity >= 0.2;
  } else if (topicalSimilarity < 0.16 && context.entities.sharedEntities.length === 0) {
    semanticRelationship = 'irrelevant';
    factualSupportIndicator = 0;
    reason = `Low topical overlap (${topicalSimilarity}) and no shared entities.`;
  } else if (isInsufficientDepth) {
    semanticRelationship = 'contextual_relevance';
    factualSupportIndicator = 0;
    reason = `Only "${evidence.contentAccessLevel}" is available; topical match alone cannot establish factual support.`;
    isTopicalOnlyWithoutSupport = topicalSimilarity >= 0.22;
  } else if (directionConflict || (evRefute && !evAffirm) || (context.negation.hasPolarityInversion && !evAffirm) || nonUnitNumConflict) {
    if (hasScopeGap) {
      // Genuine contradiction cannot be claimed when time/location/population/definition/unit differ
      semanticRelationship = 'contextual_relevance';
      factualSupportIndicator = 0.15;
      reason = `Opposing wording or figure appears under a different scope (${context.scopeDifferences
        .map((s) => s.dimension)
        .join(', ')}); treated as contextual difference rather than direct contradiction.`;
      isTopicalOnlyWithoutSupport = true;
    } else if (topicalSimilarity >= 0.26 || context.entities.sharedEntities.length >= 1) {
      if (context.qualifications.evidenceIsHedged && !evRefute && !nonUnitNumConflict) {
        semanticRelationship = 'partial_contradiction';
        factualSupportIndicator = 0.35;
        reason = 'Evidence contains hedged/qualified opposing findings on matching scope.';
      } else {
        semanticRelationship = 'direct_contradiction';
        factualSupportIndicator = 0;
        reason = nonUnitNumConflict
          ? context.numbers.discrepancies.find((d) => !d.isUnitMismatch)!.reason
          : directionConflict
            ? 'Evidence reports an opposite directional trend on the same subject and scope.'
            : 'Evidence explicitly negates or refutes the claim on the same scope.';
      }
    } else {
      semanticRelationship = 'contextual_relevance';
      factualSupportIndicator = 0.1;
      reason = 'Divergent cues detected, but overlap is too low to establish contradiction.';
      isTopicalOnlyWithoutSupport = true;
    }
  } else if (hasScopeGap) {
    semanticRelationship = 'contextual_relevance';
    factualSupportIndicator = 0.2;
    reason = `Topically related (${topicalSimilarity}), but scope differs (${context.scopeDifferences
      .map((s) => s.dimension)
      .join(', ')}); cannot be treated as direct factual support.`;
    isTopicalOnlyWithoutSupport = true;
  } else if (
    (evAffirm || directionAligned || context.numbers.matched.length > 0) &&
    (topicalSimilarity >= 0.28 || (topicalSimilarity >= 0.2 && context.entities.sharedEntities.length >= 1))
  ) {
    const missingClaimNumbers =
      context.numbers.claimNumbers.length > 0 && context.numbers.matched.length === 0;
    const isHedgedOrSecondary =
      context.qualifications.evidenceIsHedged || context.attribution.isSecondaryAttributedClaim;

    if (missingClaimNumbers) {
      semanticRelationship = 'partial_support';
      factualSupportIndicator = 0.52;
      reason =
        'Evidence aligns conceptually on matching scope, but specific numeric figures in the claim are not directly confirmed.';
    } else if (evAffirm && context.negation.evidenceNegated) {
      semanticRelationship = 'partial_support';
      factualSupportIndicator = 0.48;
      reason = 'Evidence contains both affirming and qualifying/negating statements.';
    } else if (isHedgedOrSecondary && !evAffirm) {
      semanticRelationship = 'partial_support';
      factualSupportIndicator = 0.58;
      reason = context.qualifications.evidenceIsHedged
        ? 'Evidence aligns with the claim using qualified/uncertain language.'
        : 'Secondary attributed reporting aligns with the claim without primary confirmation.';
    } else {
      semanticRelationship = 'direct_support';
      factualSupportIndicator = Number(Math.min(0.95, 0.7 + topicalSimilarity * 0.25).toFixed(3));
      reason =
        context.numbers.matched.length > 0
          ? `Direct factual alignment including matching figure(s): ${context.numbers.matched
              .map((m) => m.claimRaw)
              .join(', ')}.`
          : 'Strong semantic, directional, and contextual alignment confirming the claim.';
    }
  } else {
    // Crucially: high topical similarity WITHOUT affirmative/numeric/directional support is CONTEXT ONLY!
    semanticRelationship = 'contextual_relevance';
    factualSupportIndicator = Number(Math.min(0.28, topicalSimilarity * 0.35).toFixed(3));
    reason =
      'Topically relevant background or entity mention without explicit factual confirmation or refutation of the claim.';
    isTopicalOnlyWithoutSupport = topicalSimilarity >= 0.25;
  }

  return {
    evidenceId: evidence.id,
    sourceRefId: evidence.sourceRefId,
    languagePair,
    originalClaimText: claim.originalText,
    originalEvidenceExcerpt: evidence.excerpt,
    topicalSimilarity,
    factualSupportIndicator: Number(factualSupportIndicator.toFixed(3)),
    semanticRelationship,
    reason,
    isTopicalOnlyWithoutSupport,
    context,
    clusterId: existingMatch.clusterId,
    isIndependentLead: existingMatch.isIndependentLead,
  };
}

export function analyzeSemanticMatches(
  claim: ExtractedClaim,
  evidenceList: NormalizedEvidence[],
  existingMatches: EvidenceRelevanceMatch[]
): SemanticEvidenceAssessment[] {
  const byId = new Map(existingMatches.map((m) => [m.evidenceId, m]));
  return evidenceList.map((ev) => {
    const existing = byId.get(ev.id) ?? {
      clusterId: ev.id,
      isIndependentLead: true,
    };
    return analyzeSemanticMatch(claim, ev, existing);
  });
}
