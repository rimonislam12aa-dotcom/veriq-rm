import {
  computeTitleSimilarity,
  normalizeComparableUrl,
} from '../../searchQuality.js';
import { generateUuidV7 } from '../idGenerator.js';
import {
  convertBanglaDigits,
  extractGeographicContext,
  extractNumericMentions,
  extractTemporalContext,
  normalizeClaimText,
} from './claimExtractor.js';
import type {
  ClaimAlignment,
  ContradictionFinding,
  EvidenceRelevanceMatch,
  ExtractedClaim,
  IndependenceCluster,
  NormalizedEvidence,
} from './types.js';

const STOPWORDS = new Set([
  'the', 'and', 'for', 'are', 'but', 'not', 'you', 'all', 'can', 'had', 'her', 'was',
  'one', 'our', 'out', 'has', 'have', 'been', 'were', 'they', 'their', 'this', 'that',
  'with', 'from', 'into', 'than', 'then', 'about', 'would', 'there', 'which', 'what',
  'when', 'where', 'will', 'more', 'some', 'such', 'only', 'also', 'very', 'over',
  'after', 'before', 'between', 'during', 'under', 'both', 'each', 'many', 'most',
  'এবং', 'কিন্তু', 'যদি', 'তবে', 'কারণ', 'যে', 'যা', 'এই', 'সেই', 'এটি', 'তার',
  'তাদের', 'হয়', 'হয়', 'হয়েছে', 'হয়েছে', 'হবে', 'করা', 'করে', 'করেছে', 'করছে',
  'থেকে', 'দিয়ে', 'দিয়ে', 'নিয়ে', 'নিয়ে', 'জন্য', 'সাথে', 'সঙ্গে', 'মধ্যে', 'একটি',
]);

// Cross-lingual core concept normalization so Bangla claims match English evidence & vice versa
const BILINGUAL_CONCEPT_MAP: Array<[RegExp, string]> = [
  [/বাংলাদেশ/g, 'bangladesh'],
  [/ভারত/g, 'india'],
  [/চীন/g, 'china'],
  [/যুক্তরাষ্ট্র|আমেরিকা|মার্কিন/g, 'usa'],
  [/সৌর/g, 'solar'],
  [/নবায়নযোগ্য|নবায়নযোগ্য/g, 'renewable'],
  [/বিদ্যুৎ/g, 'electricity'],
  [/জ্বালানি/g, 'energy'],
  [/জলবায়ু|জলবায়ু/g, 'climate'],
  [/কার্বন/g, 'carbon'],
  [/মুদ্রাস্ফীতি|মূল্যস্ফীতি/g, 'inflation'],
  [/জিডিপি/g, 'gdp'],
  [/রেমিট্যান্স/g, 'remittance'],
  [/অর্থনীতি|অর্থনৈতিক/g, 'economy'],
  [/স্বাস্থ্য/g, 'health'],
  [/টিকা/g, 'vaccine'],
  [/ক্যান্সার/g, 'cancer'],
  [/রোগ/g, 'disease'],
  [/বেড়েছে|বেড়েছে|বৃদ্ধি/g, 'increase'],
  [/কমেছে|হ্রাস/g, 'decrease'],
  [/সরকার|সরকারি/g, 'government'],
  [/নীতি/g, 'policy'],
];

const NEGATION_CUES_RE =
  /\b(no evidence|not supported|does not|did not|do not|cannot|never|false|debunked|refuted|contradicts?|contrary|disproves?|no link|no causal|no significant|failed to|fails to|declined|decreased|dropped|fell|unproven|myth|hoax|denied|denies|rejected|unlikely)\b|(কোনো প্রমাণ নেই|প্রমাণিত নয়|প্রমাণিত নয়|ভুল|মিথ্যা|অস্বীকার|বাতিল|বিরোধী|নেই|নয়|নয়|কমেছে|হ্রাস পেয়েছে|হ্রাস পেয়েছে|ব্যর্থ|পাওয়া যায়নি|পাওয়া যায়নি)/i;

const AFFIRMATION_CUES_RE =
  /\b(supports?|confirms?|confirmed|proves?|consistent with|increased|rose|grew|expanded|improved|achieved|effective|reduces?|causes?|associated with|verified|corroborates?)\b|(নিশ্চিত করেছে|প্রমাণ করে|বেড়েছে|বেড়েছে|বৃদ্ধি পেয়েছে|বৃদ্ধি পেয়েছে|উন্নতি|অর্জন করেছে|কার্যকর|সমর্থন করে)/i;

const INCREASE_RE = /\b(increase[sd]?|increasing|rose|risen|grew|growth|expanded|higher|surge[sd]?|jump(?:ed)?|up\s+by)\b|(বেড়েছে|বেড়েছে|বৃদ্ধি|বেশি)/i;
const DECREASE_RE = /\b(decrease[sd]?|decreasing|fell|fallen|drop(?:ped)?|decline[sd]?|declining|lower|shrink|shrunk|down\s+by|reduced)\b|(কমেছে|হ্রাস|নিম্নমুখী|কমা)/i;

const WIRE_SERVICE_RE = /\b(reuters|associated press|ap news|afp|bss|bangladesh sangbad sangstha|pti|press trust of india|ani|xinhua|বাসস|রয়টার্স|এপি|এএফপি)\b/i;

function tokenizeSemantic(text: string): Set<string> {
  let normalized = convertBanglaDigits(text.normalize('NFC').toLowerCase());
  for (const [re, replacement] of BILINGUAL_CONCEPT_MAP) {
    normalized = normalized.replace(re, ` ${replacement} `);
  }
  const tokens = normalized
    .replace(/[^\p{L}\p{N}%.\s-]/gu, ' ')
    .split(/\s+/)
    .map((t) => t.replace(/^-+|-+$/g, '').trim())
    .filter((t) => t.length >= 2 && !STOPWORDS.has(t));
  return new Set(tokens);
}

function jaccardAndOverlap(a: Set<string>, b: Set<string>): { jaccard: number; overlap: number } {
  if (a.size === 0 || b.size === 0) return { jaccard: 0, overlap: 0 };
  let shared = 0;
  for (const tok of a) {
    if (b.has(tok)) shared += 1;
  }
  const union = a.size + b.size - shared;
  return {
    jaccard: union > 0 ? shared / union : 0,
    overlap: shared / Math.min(a.size, b.size),
  };
}

function extractEntityTokens(text: string): Set<string> {
  const geo = extractGeographicContext(normalizeClaimText(text));
  const entities = new Set<string>([...geo.countries, ...geo.regions]);
  // Capitalized acronyms / proper names (Latin)
  const acronymMatches = text.match(/\b[A-Z]{2,8}\b/g) ?? [];
  for (const acr of acronymMatches) {
    if (!['THE', 'AND', 'FOR', 'NOT', 'BUT', 'PDF', 'RSS', 'DOI', 'URL'].includes(acr)) {
      entities.add(acr.toLowerCase());
    }
  }
  const properMatches = text.match(/\b[A-Z][a-z]{2,}(?:\s+[A-Z][a-z]{2,})?\b/g) ?? [];
  for (const p of properMatches) {
    const lower = p.toLowerCase();
    if (!STOPWORDS.has(lower) && !['this', 'that', 'abstract', 'summary', 'official', 'peer'].includes(lower)) {
      entities.add(lower);
    }
  }
  return entities;
}

function extractNumericValues(text: string): Array<{ raw: string; value: number; isPercent: boolean }> {
  const mentions = extractNumericMentions(normalizeClaimText(text));
  const parsed: Array<{ raw: string; value: number; isPercent: boolean }> = [];
  for (const raw of mentions) {
    const numMatch = raw.replace(/,/g, '').match(/\d+(?:\.\d+)?/);
    if (!numMatch) continue;
    const val = Number(numMatch[0]);
    if (!Number.isFinite(val)) continue;
    const isPercent = /%|percent|percentage|শতাংশ/i.test(raw);
    parsed.push({ raw, value: val, isPercent });
  }
  return parsed;
}

function extractWireServiceTag(ev: NormalizedEvidence): string | null {
  const match = `${ev.publisher ?? ''} ${ev.excerpt}`.match(WIRE_SERVICE_RE);
  return match ? match[0].toLowerCase() : null;
}

/**
 * Clusters duplicate, syndicated, or non-independent evidence sources so wire copies,
 * mirrored press releases, identical DOIs, or near-duplicate headlines are NEVER counted
 * as independent confirmation.
 */
export function buildIndependenceClusters(
  evidenceList: NormalizedEvidence[]
): IndependenceCluster[] {
  const parent = evidenceList.map((_, i) => i);
  const reasons = new Map<string, string>();

  const find = (i: number): number => {
    while (parent[i] !== i) {
      parent[i] = parent[parent[i]];
      i = parent[i];
    }
    return i;
  };
  const unite = (i: number, j: number, reason: string): void => {
    const ri = find(i);
    const rj = find(j);
    if (ri !== rj) {
      parent[rj] = ri;
      if (!reasons.has(String(ri))) {
        reasons.set(String(ri), reason);
      }
    }
  };

  for (let i = 0; i < evidenceList.length; i++) {
    for (let j = i + 1; j < evidenceList.length; j++) {
      const a = evidenceList[i];
      const b = evidenceList[j];

      if (a.doi && b.doi && a.doi.toLowerCase() === b.doi.toLowerCase()) {
        unite(i, j, `Shared DOI (${a.doi})`);
        continue;
      }

      const normA = normalizeComparableUrl(a.url);
      const normB = normalizeComparableUrl(b.url);
      if (normA && normB && normA === normB) {
        unite(i, j, 'Duplicate canonical URL');
        continue;
      }

      const titleSim = computeTitleSimilarity(a.title, b.title);
      const textA = `${a.title} ${a.excerpt}`;
      const textB = `${b.title} ${b.excerpt}`;
      const oppositeDirection =
        (INCREASE_RE.test(textA) && DECREASE_RE.test(textB) && !DECREASE_RE.test(textA) && !INCREASE_RE.test(textB)) ||
        (DECREASE_RE.test(textA) && INCREASE_RE.test(textB) && !INCREASE_RE.test(textA) && !DECREASE_RE.test(textB));
      const oppositePolarity =
        (NEGATION_CUES_RE.test(textA) && !AFFIRMATION_CUES_RE.test(textA) && AFFIRMATION_CUES_RE.test(textB) && !NEGATION_CUES_RE.test(textB)) ||
        (NEGATION_CUES_RE.test(textB) && !AFFIRMATION_CUES_RE.test(textB) && AFFIRMATION_CUES_RE.test(textA) && !NEGATION_CUES_RE.test(textA));

      // Never collapse opposing claims from different domains as duplicates
      if (a.domain !== b.domain && (oppositeDirection || oppositePolarity)) {
        continue;
      }

      if (titleSim.exactNormalized || titleSim.jaccard >= 0.78) {
        unite(i, j, 'Near-identical headline (likely syndicated copy or duplicate story)');
        continue;
      }

      // Check shared excerpt content (syndicated wire report copied verbatim with different headline)
      const excerptTokensA = tokenizeSemantic(a.excerpt);
      const excerptTokensB = tokenizeSemantic(b.excerpt);
      const excerptSim = jaccardAndOverlap(excerptTokensA, excerptTokensB);
      if (excerptTokensA.size >= 16 && excerptTokensB.size >= 16 && excerptSim.jaccard >= 0.72) {
        unite(i, j, 'Substantially overlapping excerpt text (likely syndicated/republished report)');
        continue;
      }

      // Shared wire-service attribution + matching topic/date
      const wireA = extractWireServiceTag(a);
      const wireB = extractWireServiceTag(b);
      if (wireA && wireB && wireA === wireB && excerptSim.jaccard >= 0.25) {
        unite(i, j, `Shared wire-service attribution (${wireA.toUpperCase()})`);
        continue;
      }

      // Same publisher/domain reporting same event
      if (
        a.domain === b.domain &&
        a.categoryHint === 'Reputable Journalism' &&
        excerptSim.jaccard >= 0.28
      ) {
        unite(i, j, `Multiple reports on same topic from identical domain (${a.domain})`);
      }
    }
  }

  // Group into clusters, choosing the highest-quality lead item per cluster
  const groups = new Map<number, number[]>();
  for (let i = 0; i < evidenceList.length; i++) {
    const root = find(i);
    const list = groups.get(root) ?? [];
    list.push(i);
    groups.set(root, list);
  }

  const tierRank = (ev: NormalizedEvidence): number => {
    let rank = 0;
    if (ev.verificationStatus === 'verified_metadata') rank += 4;
    if (ev.evidenceNature === 'official_dataset' || ev.evidenceNature === 'primary_evidence') rank += 3;
    if (ev.contentAccessLevel === 'Full Text Reviewed') rank += 3;
    else if (ev.contentAccessLevel === 'Abstract Reviewed') rank += 2;
    if (ev.authors.length > 0) rank += 1;
    if (ev.isRetracted) rank -= 10;
    return rank;
  };

  const clusters: IndependenceCluster[] = [];
  for (const [root, indices] of groups.entries()) {
    indices.sort((a, b) => tierRank(evidenceList[b]) - tierRank(evidenceList[a]));
    const lead = evidenceList[indices[0]];
    clusters.push({
      clusterId: generateUuidV7(),
      leadEvidenceId: lead.id,
      memberEvidenceIds: indices.map((idx) => evidenceList[idx].id),
      memberSourceRefIds: indices.map((idx) => evidenceList[idx].sourceRefId),
      reason:
        indices.length > 1
          ? reasons.get(String(root)) ?? 'Likely shared underlying source or syndicated story'
          : 'Independent source',
    });
  }

  return clusters;
}

function assessDateConsistency(
  claim: ExtractedClaim,
  ev: NormalizedEvidence
): EvidenceRelevanceMatch['dateConsistency'] {
  const claimYears = claim.temporalContext.years;
  const evTemporal = extractTemporalContext(normalizeClaimText(`${ev.publicationDate ?? ''} ${ev.excerpt}`));
  const evYears = evTemporal.years;

  if (evYears.length === 0) return 'undated';
  if (claimYears.length === 0) return 'consistent';

  const exactShared = claimYears.some((y) => evYears.includes(y));
  if (exactShared) return 'consistent';

  const minDiff = Math.min(
    ...claimYears.flatMap((cy) => evYears.map((ey) => Math.abs(cy - ey)))
  );
  if (minDiff <= 2) return 'partial_overlap';
  return 'divergent';
}

function assessGeographicConsistency(
  claim: ExtractedClaim,
  ev: NormalizedEvidence
): EvidenceRelevanceMatch['geographicConsistency'] {
  const claimGeo = claim.geographicContext;
  const evGeo = extractGeographicContext(normalizeClaimText(`${ev.title} ${ev.excerpt}`));

  const claimHasPlace = claimGeo.countries.length > 0 || claimGeo.regions.length > 0 || claimGeo.isGlobalScope;
  const evHasPlace = evGeo.countries.length > 0 || evGeo.regions.length > 0 || evGeo.isGlobalScope;

  if (!claimHasPlace || !evHasPlace) return 'unspecified';

  const countryMatch = claimGeo.countries.some((c) => evGeo.countries.includes(c));
  const regionMatch = claimGeo.regions.some((r) => evGeo.regions.includes(r));
  if (countryMatch || regionMatch || (claimGeo.isGlobalScope && evGeo.isGlobalScope)) {
    return 'consistent';
  }
  if (claimGeo.isGlobalScope || evGeo.isGlobalScope) {
    return 'global_vs_local';
  }
  return 'different_region';
}

function checkNumericAgreement(
  claimNums: Array<{ raw: string; value: number; isPercent: boolean }>,
  evNums: Array<{ raw: string; value: number; isPercent: boolean }>
): { matched: string[]; conflicting: boolean; reason?: string } {
  if (claimNums.length === 0 || evNums.length === 0) {
    return { matched: [], conflicting: false };
  }
  const matched: string[] = [];
  let conflicting = false;
  let reason = '';

  for (const cn of claimNums) {
    const comparable = evNums.filter((en) => en.isPercent === cn.isPercent);
    if (comparable.length === 0) continue;

    const close = comparable.find((en) => {
      const denom = Math.max(Math.abs(cn.value), Math.abs(en.value), 1);
      return Math.abs(cn.value - en.value) / denom <= 0.12; // within 12% relative tolerance
    });
    if (close) {
      matched.push(cn.raw);
    } else {
      const far = comparable[0];
      const denom = Math.max(Math.abs(cn.value), Math.abs(far.value), 1);
      if (Math.abs(cn.value - far.value) / denom >= 0.3) {
        conflicting = true;
        reason = `Numeric discrepancy: claim cites ${cn.raw}, evidence cites ${far.raw}.`;
      }
    }
  }
  return { matched, conflicting, reason: reason || undefined };
}

/**
 * Matches each normalized evidence item against the extracted claim across:
 * - Semantic/lexical overlap (bilingual Bangla-English concept bridge)
 * - Entity matching
 * - Date consistency
 * - Geographic consistency
 * - Claim alignment (supports / refutes / partial_support / neutral_context / insufficient_overlap)
 * - Independence cluster membership
 */
export function matchEvidenceToClaim(
  claim: ExtractedClaim,
  evidenceList: NormalizedEvidence[]
): {
  matches: EvidenceRelevanceMatch[];
  clusters: IndependenceCluster[];
} {
  const clusters = buildIndependenceClusters(evidenceList);
  const clusterByEvidence = new Map<string, IndependenceCluster>();
  for (const cluster of clusters) {
    for (const id of cluster.memberEvidenceIds) {
      clusterByEvidence.set(id, cluster);
    }
  }

  const claimTokens = tokenizeSemantic(claim.normalizedText);
  const claimEntities = extractEntityTokens(claim.originalText);
  const claimNums = extractNumericValues(claim.normalizedText);
  const claimHasNegation = NEGATION_CUES_RE.test(claim.normalizedText);
  const claimHasIncrease = INCREASE_RE.test(claim.normalizedText);
  const claimHasDecrease = DECREASE_RE.test(claim.normalizedText);

  const matches: EvidenceRelevanceMatch[] = evidenceList.map((ev) => {
    const evText = `${ev.title} ${ev.excerpt}`;
    const evTokens = tokenizeSemantic(evText);
    const { jaccard, overlap } = jaccardAndOverlap(claimTokens, evTokens);
    const semanticSimilarity = Number(Math.min(1, Math.max(jaccard, overlap * 0.72)).toFixed(3));

    const evEntities = extractEntityTokens(evText);
    const sharedEntities = Array.from(claimEntities).filter((e) => evEntities.has(e));
    const entityOverlap =
      claimEntities.size > 0
        ? Number((sharedEntities.length / claimEntities.size).toFixed(3))
        : 0;

    const evNums = extractNumericValues(evText);
    const numCheck = checkNumericAgreement(claimNums, evNums);

    const dateConsistency = assessDateConsistency(claim, ev);
    const geographicConsistency = assessGeographicConsistency(claim, ev);

    const evHasNegation = NEGATION_CUES_RE.test(evText);
    const evHasAffirmation = AFFIRMATION_CUES_RE.test(evText);
    const evHasIncrease = INCREASE_RE.test(evText);
    const evHasDecrease = DECREASE_RE.test(evText);

    const cluster = clusterByEvidence.get(ev.id)!;
    const isIndependentLead = cluster.leadEvidenceId === ev.id;
    const duplicateOfEvidenceId = isIndependentLead ? null : cluster.leadEvidenceId;

    let claimAlignment: ClaimAlignment = 'insufficient_overlap';
    let alignmentReason = 'Insufficient topical overlap with the claim.';

    if (ev.isRetracted) {
      claimAlignment = 'neutral_context';
      alignmentReason = 'Evidence is retracted; cannot serve as valid confirmation or refutation.';
    } else if (semanticSimilarity < 0.16 && sharedEntities.length === 0) {
      claimAlignment = 'insufficient_overlap';
      alignmentReason = `Low semantic/entity overlap (${semanticSimilarity}) with extracted claim.`;
    } else if (ev.contentAccessLevel === 'Metadata Only' || ev.contentAccessLevel === 'Source Unavailable') {
      claimAlignment = 'neutral_context';
      alignmentReason = `Only ${ev.contentAccessLevel} available; insufficient body text to judge claim direction.`;
    } else {
      const STRONG_EXPLICIT_NEG_RE =
        /\b(no evidence|no causal link|no link|not supported|does not support|did not support|do not support|refutes?|refuted|contradicts?|contrary to|disproves?|debunked|false)\b|(কোনো প্রমাণ নেই|প্রমাণিত নয়|প্রমাণিত নয়|খণ্ডন|অস্বীকার)/i;
      const directionConflict =
        (claimHasIncrease && evHasDecrease && !evHasIncrease) ||
        (claimHasDecrease && evHasIncrease && !evHasDecrease);
      const polarityConflict =
        (!claimHasNegation && (STRONG_EXPLICIT_NEG_RE.test(evText) || (evHasNegation && !evHasAffirmation))) ||
        (claimHasNegation && evHasAffirmation && !evHasNegation);

      if (directionConflict || polarityConflict || numCheck.conflicting) {
        if (geographicConsistency === 'different_region' || dateConsistency === 'divergent') {
          claimAlignment = 'neutral_context';
          alignmentReason =
            geographicConsistency === 'different_region'
              ? 'Opposing signal refers to a different geographic scope (context difference, not direct contradiction).'
              : 'Opposing signal refers to a different time period (temporal scope difference).';
        } else if (semanticSimilarity >= 0.28 || sharedEntities.length >= 1) {
          claimAlignment = 'refutes';
          alignmentReason =
            numCheck.reason ||
            (directionConflict
              ? 'Evidence reports an opposite directional trend on the same subject/scope.'
              : 'Evidence explicitly negates or finds no support for the claim.');
        } else {
          claimAlignment = 'neutral_context';
          alignmentReason = 'Divergent cues detected, but overlap is too low to confirm direct refutation.';
        }
      } else if (
        (semanticSimilarity >= 0.42 || (semanticSimilarity >= 0.28 && sharedEntities.length >= 1)) &&
        dateConsistency !== 'divergent' &&
        geographicConsistency !== 'different_region' &&
        (evHasAffirmation || numCheck.matched.length > 0 || overlap >= 0.5)
      ) {
        if (evHasNegation && evHasAffirmation) {
          claimAlignment = 'partial_support';
          alignmentReason = 'Evidence contains mixed/qualified findings on aspects of the claim.';
        } else if (claimNums.length > 0 && numCheck.matched.length === 0) {
          claimAlignment = 'partial_support';
          alignmentReason = 'Topically aligned evidence, though specific numeric figures from the claim are not directly confirmed.';
        } else {
          claimAlignment = 'supports';
          alignmentReason =
            numCheck.matched.length > 0
              ? `Evidence aligns with claim including matching figure(s): ${numCheck.matched.join(', ')}.`
              : 'Strong semantic/entity alignment with affirmative findings on matching scope.';
        }
      } else if (semanticSimilarity >= 0.24) {
        claimAlignment =
          dateConsistency === 'divergent' || geographicConsistency === 'different_region'
            ? 'neutral_context'
            : 'partial_support';
        alignmentReason =
          dateConsistency === 'divergent'
            ? 'Topically relevant, but covers a different timeframe.'
            : geographicConsistency === 'different_region'
              ? 'Topically relevant, but covers a different geographic scope.'
              : 'Partially overlaps with the claim; provides relevant supporting or qualifying context.';
      } else {
        claimAlignment = 'neutral_context';
        alignmentReason = 'Background/contextual reference related to entities in the claim.';
      }
    }

    return {
      evidenceId: ev.id,
      sourceRefId: ev.sourceRefId,
      semanticSimilarity,
      entityOverlap,
      sharedEntities,
      sharedNumbers: numCheck.matched,
      dateConsistency,
      geographicConsistency,
      claimAlignment,
      alignmentReason,
      clusterId: cluster.clusterId,
      isIndependentLead,
      duplicateOfEvidenceId,
    };
  });

  return { matches, clusters };
}

/**
 * Detects genuine contradictions vs scope/context differences, temporal disagreements,
 * geographic disagreements, unsupported assertions, and missing evidence.
 */
export function detectContradictions(
  claim: ExtractedClaim,
  evidenceList: NormalizedEvidence[],
  matches: EvidenceRelevanceMatch[]
): ContradictionFinding[] {
  const findings: ContradictionFinding[] = [];
  const byId = new Map(evidenceList.map((e) => [e.id, e]));

  const relevantMatches = matches.filter((m) => m.claimAlignment !== 'insufficient_overlap');
  if (relevantMatches.length === 0) {
    findings.push({
      id: generateUuidV7(),
      kind: 'missing_evidence',
      severity: 'high',
      isScopeDifference: false,
      evidenceIds: [],
      sourceRefIds: [],
      explanation: 'No sufficiently relevant evidence documents were retrieved to evaluate the claim.',
    });
    return findings;
  }

  const supporting = relevantMatches.filter(
    (m) => m.isIndependentLead && m.claimAlignment === 'supports'
  );
  const partial = relevantMatches.filter(
    (m) => m.isIndependentLead && m.claimAlignment === 'partial_support'
  );
  const refuting = relevantMatches.filter(
    (m) => m.isIndependentLead && m.claimAlignment === 'refutes'
  );

  // 1. Direct contradiction: independent sources on same scope directly oppose each other
  if (supporting.length > 0 && refuting.length > 0) {
    const involved = [...supporting, ...refuting];
    findings.push({
      id: generateUuidV7(),
      kind: 'direct_contradiction',
      severity: 'high',
      isScopeDifference: false,
      evidenceIds: involved.map((m) => m.evidenceId),
      sourceRefIds: involved.map((m) => m.sourceRefId),
      explanation: `Independent sources disagree directly on the same scope: [${supporting
        .map((m) => m.sourceRefId)
        .join(', ')}] support the claim while [${refuting
        .map((m) => m.sourceRefId)
        .join(', ')}] contradict it.`,
    });
  } else if (partial.length > 0 && refuting.length > 0) {
    // 2. Partial contradiction
    const involved = [...partial, ...refuting];
    findings.push({
      id: generateUuidV7(),
      kind: 'partial_contradiction',
      severity: 'moderate',
      isScopeDifference: false,
      evidenceIds: involved.map((m) => m.evidenceId),
      sourceRefIds: involved.map((m) => m.sourceRefId),
      explanation: `Partial disagreement: [${partial
        .map((m) => m.sourceRefId)
        .join(', ')}] partially align while [${refuting
        .map((m) => m.sourceRefId)
        .join(', ')}] raise contradicting findings.`,
    });
  }

  // 3. Temporal disagreements (explicitly distinguished as scope/timeframe differences!)
  const temporalDivergent = relevantMatches.filter((m) => m.dateConsistency === 'divergent');
  if (temporalDivergent.length > 0) {
    findings.push({
      id: generateUuidV7(),
      kind: 'temporal_disagreement',
      severity: 'low',
      isScopeDifference: true,
      evidenceIds: temporalDivergent.map((m) => m.evidenceId),
      sourceRefIds: temporalDivergent.map((m) => m.sourceRefId),
      explanation: `Temporal scope difference detected in [${temporalDivergent
        .map((m) => m.sourceRefId)
        .join(', ')}]: dates diverge from the claim's timeframe (${claim.temporalContext.years.join(', ') || 'unspecified'}). Treat as context difference rather than a direct contradiction.`,
    });
  }

  // 4. Geographic disagreements (explicitly distinguished as scope differences!)
  const geoDivergent = relevantMatches.filter(
    (m) => m.geographicConsistency === 'different_region' || m.geographicConsistency === 'global_vs_local'
  );
  if (geoDivergent.length > 0) {
    findings.push({
      id: generateUuidV7(),
      kind: 'geographic_disagreement',
      severity: 'low',
      isScopeDifference: true,
      evidenceIds: geoDivergent.map((m) => m.evidenceId),
      sourceRefIds: geoDivergent.map((m) => m.sourceRefId),
      explanation: `Geographic scope difference detected in [${geoDivergent
        .map((m) => m.sourceRefId)
        .join(', ')}]: evidence covers a different country/region or global vs. local scope.`,
    });
  }

  // 5. Unsupported specific numeric assertions
  if (claim.numericMentions.length > 0) {
    const anyNumericMatch = relevantMatches.some((m) => m.sharedNumbers.length > 0);
    if (!anyNumericMatch && refuting.length === 0) {
      findings.push({
        id: generateUuidV7(),
        kind: 'unsupported_assertion',
        severity: 'moderate',
        isScopeDifference: false,
        evidenceIds: relevantMatches.map((m) => m.evidenceId),
        sourceRefIds: relevantMatches.map((m) => m.sourceRefId),
        explanation: `Claim specifies numeric figure(s) (${claim.numericMentions.join(', ')}) that were not directly corroborated in the retrieved evidence excerpts.`,
      });
    }
  }

  // 6. Missing substantive text access warning
  const allSnippetOrMeta = relevantMatches.every((m) => {
    const ev = byId.get(m.evidenceId);
    return (
      !ev ||
      ev.contentAccessLevel === 'Metadata Only' ||
      ev.contentAccessLevel === 'Snippet Only' ||
      ev.contentAccessLevel === 'Source Unavailable'
    );
  });
  if (allSnippetOrMeta) {
    findings.push({
      id: generateUuidV7(),
      kind: 'missing_evidence',
      severity: 'moderate',
      isScopeDifference: false,
      evidenceIds: relevantMatches.map((m) => m.evidenceId),
      sourceRefIds: relevantMatches.map((m) => m.sourceRefId),
      explanation: 'All relevant evidence sources provided only snippets or metadata; full-text verification is missing.',
    });
  }

  return findings;
}
