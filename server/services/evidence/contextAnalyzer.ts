import {
  convertBanglaDigits,
  extractGeographicContext,
  extractTemporalContext,
  normalizeClaimText,
} from './claimExtractor.js';
import type {
  ClaimEvidenceContextAnalysis,
  ExtractedClaim,
  NormalizedEvidence,
  NumericValueWithUnit,
  ScopeDifferenceDimension,
} from './types.js';

const UNIT_PATTERNS: Array<{ canonical: string; re: RegExp }> = [
  { canonical: '%', re: /(?:%|percent(?:age)?|শতাংশ|শতকরা)/i },
  { canonical: 'GW', re: /\b(?:gw|gigawatts?)\b|গিগাওয়াট|গিগাওয়াট/i },
  { canonical: 'MW', re: /\b(?:mw|megawatts?)\b|মেগাওয়াট|মেগাওয়াট/i },
  { canonical: 'kW', re: /\b(?:kw|kilowatts?)\b|কিলোওয়াট|কিলোওয়াট/i },
  { canonical: 'trillion', re: /\btrillions?\b|ট্রিলিয়ন|ট্রিলিয়ন/i },
  { canonical: 'billion', re: /\bbillions?\b|বিলিয়ন|বিলিয়ন/i },
  { canonical: 'million', re: /\bmillions?\b|মিলিয়ন|মিলিয়ন/i },
  { canonical: 'crore', re: /\bcrores?\b|কোটি/i },
  { canonical: 'lakh', re: /\blakhs?\b|লাখ|লক্ষ/i },
  { canonical: 'USD', re: /\$|\b(?:usd|dollars?)\b|ডলার/i },
  { canonical: 'BDT', re: /৳|\b(?:bdt|taka)\b|টাকা/i },
  { canonical: 'EUR', re: /€|\b(?:eur|euros?)\b|ইউরো/i },
  { canonical: 'GBP', re: /£|\b(?:gbp|pounds?)\b|পাউন্ড/i },
  { canonical: 'kg', re: /\b(?:kg|kilograms?)\b|কেজি/i },
  { canonical: 'tonnes', re: /\b(?:tonnes?|tons?)\b|টন/i },
  { canonical: 'km', re: /\b(?:km|kilometers?|kilometres?)\b|কিলোমিটার/i },
  { canonical: 'people', re: /\b(?:people|persons|citizens|patients|residents)\b|মানুষ|জন|নাগরিক|রোগী/i },
];

const COMPARATIVE_RE =
  /\b(more than|less than|greater than|lower than|higher than|exceeds?|over|under|at least|at most|compared to|relative to|twice|double|half|fastest|largest|smallest|highest|lowest)\b|(চেয়ে বেশি|চেয়ে বেশি|চেয়ে কম|চেয়ে কম|অধিক|কমপক্ষে|সর্বোচ্চ|সর্বনিম্ন|তুলনায়|তুলনায়|দ্বিগুণ|অর্ধেক)/gi;

const QUALIFICATION_RE =
  /\b(may|might|could|suggests?|appears?|seems?|estimated?|approximately|about|roughly|around|preliminary|potential(?:ly)?|likely|unlikely|possibly|projected|forecast|expected|uncertain|limited data|tentative|partially)\b|(সম্ভবত|সম্ভাব্য|প্রায়|প্রায়|আনুমানিক|ইঙ্গিত দেয়|ইঙ্গিত দেয়|প্রাথমিক|আশঙ্কা|পূর্বাভাস|ধারণা|আংশিক)/gi;

const NEGATION_RE =
  /\b(no evidence|not supported|does not|did not|do not|is not|are not|was not|were not|cannot|can't|never|none|neither|nor|no link|no causal|no significant|failed to|fails to|false|contradicts?|contrary to|refutes?|refuted|disproved|debunked|denied|denies|rejected|unlikely|without)\b|(কোনো প্রমাণ নেই|প্রমাণিত নয়|প্রমাণিত নয়|নয়|নয়|নেই|করে না|করেনি|হয়নি|হয়নি|পাওয়া যায়নি|পাওয়া যায়নি|খণ্ডন|বিরোধী|অস্বীকার|বাতিল|ভুল|মিথ্যা)/gi;

const ATTRIBUTION_RE =
  /\b(according to|reported by|said|stated|claimed|alleged|announced|cited|officials? said|ministry said|survey found|study found|researchers? noted|spokesperson)\b|(অনুযায়ী|অনুযায়ী|মতে|জানিয়েছে|জানিয়েছে|বলেছে|দাবি করেছে|প্রতিবেদনে|ঘোষণা করেছে|গবেষকরা|মন্ত্রণালয় জানিয়েছে|মন্ত্রণালয় জানিয়েছে)/gi;

const POPULATION_PATTERNS: Array<{ canonical: string; re: RegExp }> = [
  { canonical: 'children', re: /\b(children|child|infants?|pediatric|under-?5)\b|(শিশু|নবজাতক)/i },
  { canonical: 'adults', re: /\b(adults?|elderly|seniors?)\b|(প্রাপ্তবয়স্ক|প্রাপ্তবয়স্ক|বয়স্ক|বয়স্ক)/i },
  { canonical: 'women', re: /\b(women|female|pregnant|maternal)\b|(নারী|মহিলা|গর্ভবতী)/i },
  { canonical: 'men', re: /\b(men|male)\b|(পুরুষ)/i },
  { canonical: 'rural', re: /\b(rural|village|agricultural)\b|(গ্রামীণ|গ্রাম|কৃষক)/i },
  { canonical: 'urban', re: /\b(urban|city|metropolitan)\b|(শহুরে|শহর|নগর)/i },
  { canonical: 'patients', re: /\b(patients?|hospitalized|clinical cohort)\b|(রোগী|হাসপাতালে)/i },
  { canonical: 'students', re: /\b(students?|youth|adolescents?)\b|(শিক্ষার্থী|তরুণ|কিশোর)/i },
];

const DEFINITION_PATTERNS: Array<{ canonical: string; re: RegExp }> = [
  { canonical: 'nominal_vs_real', re: /\b(nominal|real|inflation-adjusted|constant prices|current prices)\b|(প্রকৃত|মুদ্রাস্ফীতি-সমন্বিত|নামমাত্র)/i },
  { canonical: 'gross_vs_net', re: /\b(gross|net|total|per capita|average|median)\b|(মোট|নিট|মাথাপিছু|গড়|গড়)/i },
  { canonical: 'installed_vs_generated', re: /\b(installed capacity|generation|output|production|consumption)\b|(স্থাপিত ক্ষমতা|উৎপাদন|ব্যবহার|চাহিদা)/i },
  { canonical: 'headline_vs_core', re: /\b(headline|core|year-on-year|yoy|month-on-month|mom|annualized)\b|(বার্ষিক|মাসিক|গড় মূল্যস্ফীতি|মূল মূল্যস্ফীতি)/i },
  { canonical: 'relative_vs_absolute', re: /\b(relative risk|absolute risk|percentage point|bps|basis points)\b|(শতাংশ পয়েন্ট|শতাংশ পয়েন্ট)/i },
];

const BILINGUAL_ENTITY_ALIASES: Array<[RegExp, string]> = [
  [/বাংলাদেশ/g, 'bangladesh'],
  [/ভারত/g, 'india'],
  [/পাকিস্তান/g, 'pakistan'],
  [/চীন/g, 'china'],
  [/যুক্তরাষ্ট্র|আমেরিকা|মার্কিন/g, 'usa'],
  [/যুক্তরাজ্য|ব্রিটেন/g, 'uk'],
  [/বিশ্বব্যাংক|বিশ্ব ব্যাংক/g, 'world bank'],
  [/জাতিসংঘ/g, 'united nations'],
  [/বিশ্ব স্বাস্থ্য সংস্থা/g, 'who'],
  [/বাংলাদেশ ব্যাংক/g, 'bangladesh bank'],
  [/সৌর/g, 'solar'],
  [/নবায়নযোগ্য|নবায়নযোগ্য/g, 'renewable'],
  [/বিদ্যুৎ/g, 'electricity'],
  [/জিডিপি/g, 'gdp'],
  [/মুদ্রাস্ফীতি|মূল্যস্ফীতি/g, 'inflation'],
  [/রেমিট্যান্স/g, 'remittance'],
  [/টিকা/g, 'vaccine'],
  [/ক্যান্সার/g, 'cancer'],
];

function uniqueMatches(text: string, re: RegExp): string[] {
  const cloned = new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`);
  const out = new Set<string>();
  let match: RegExpExecArray | null;
  while ((match = cloned.exec(text)) !== null) {
    const val = match[0].trim().toLowerCase();
    if (val) out.add(val);
    if (out.size >= 10) break;
  }
  return Array.from(out);
}

function detectUnit(rawChunk: string): string | null {
  for (const entry of UNIT_PATTERNS) {
    if (entry.re.test(rawChunk)) {
      return entry.canonical;
    }
  }
  return null;
}

export function extractNumericValuesWithUnits(text: string): NumericValueWithUnit[] {
  const normalized = convertBanglaDigits(normalizeClaimText(text));
  const pattern =
    /(?:(?:\$|€|£|৳|USD|BDT|EUR|GBP)\s?)?\b\d+(?:,\d{3})*(?:\.\d+)?\b\s?(?:%|percent(?:age)?|percentage point|bps|trillions?|billions?|millions?|crores?|lakhs?|gw|mw|kw|kg|tonnes?|tons?|km|dollars?|taka|euros?|pounds?|people|patients|শতাংশ|শতকরা|কোটি|লাখ|লক্ষ|হাজার|মিলিয়ন|মিলিয়ন|বিলিয়ন|বিলিয়ন|মেগাওয়াট|মেগাওয়াট|গিগাওয়াট|গিগাওয়াট|কিলোওয়াট|ডলার|টাকা|টন)?/gi;

  const out: NumericValueWithUnit[] = [];
  const seen = new Set<string>();
  let m: RegExpExecArray | null;
  while ((m = pattern.exec(normalized)) !== null) {
    const raw = m[0].trim();
    if (!raw) continue;
    // Skip bare 4-digit years (handled in temporal context)
    if (/^(19\d{2}|20\d{2})$/.test(raw)) continue;
    const numMatch = raw.replace(/,/g, '').match(/\d+(?:\.\d+)?/);
    if (!numMatch) continue;
    const value = Number(numMatch[0]);
    if (!Number.isFinite(value)) continue;
    const unit = detectUnit(raw);
    const key = `${value}|${unit ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ raw, value, unit });
    if (out.length >= 16) break;
  }
  return out;
}

function extractCanonicalEntities(text: string): string[] {
  const entities = new Set<string>();
  const geo = extractGeographicContext(normalizeClaimText(text));
  for (const c of geo.countries) entities.add(c);
  for (const r of geo.regions) entities.add(r);

  const lowerNorm = convertBanglaDigits(text.normalize('NFC').toLowerCase());
  for (const [re, canonical] of BILINGUAL_ENTITY_ALIASES) {
    if (re.test(lowerNorm)) entities.add(canonical);
  }

  const acronyms = text.match(/\b[A-Z]{2,8}\b/g) ?? [];
  for (const acr of acronyms) {
    if (!['THE', 'AND', 'FOR', 'NOT', 'BUT', 'PDF', 'RSS', 'DOI', 'URL', 'HTTP'].includes(acr)) {
      entities.add(acr.toLowerCase());
    }
  }

  const proper = text.match(/\b[A-Z][a-z]{2,}(?:\s+[A-Z][a-z]{2,})?\b/g) ?? [];
  for (const p of proper) {
    const low = p.toLowerCase();
    if (!['this', 'that', 'with', 'from', 'study', 'report', 'abstract', 'official', 'peer'].includes(low)) {
      entities.add(low);
    }
  }
  return Array.from(entities).slice(0, 24);
}

function extractMarkersFromRules(
  text: string,
  rules: Array<{ canonical: string; re: RegExp }>
): string[] {
  const matched: string[] = [];
  for (const r of rules) {
    if (r.re.test(text)) matched.push(r.canonical);
  }
  return matched;
}

/**
 * Analyzes fine-grained contextual alignment between an extracted claim and a normalized
 * evidence record across temporal, geographic, entity, numeric, unit, comparative,
 * qualification/uncertainty, negation, attribution, population, and definition dimensions.
 *
 * Explicitly separates genuine factual contradictions from scope/definition/time/location differences.
 */
export function analyzeClaimEvidenceContext(
  claim: ExtractedClaim,
  evidence: NormalizedEvidence
): ClaimEvidenceContextAnalysis {
  const claimText = claim.normalizedText;
  const evText = normalizeClaimText(`${evidence.title} ${evidence.excerpt}`);
  const evDateText = normalizeClaimText(`${evidence.publicationDate ?? ''} ${evidence.excerpt}`);

  // 1. Temporal context
  const evTemporal = extractTemporalContext(evDateText);
  const claimYears = claim.temporalContext.years;
  const evYears = evTemporal.years;
  let temporalStatus: ClaimEvidenceContextAnalysis['temporal']['status'] = 'unspecified';
  let temporalDetail = 'No explicit temporal reference in claim or evidence.';
  if (claimYears.length > 0 && evYears.length > 0) {
    if (claimYears.some((y) => evYears.includes(y))) {
      temporalStatus = 'aligned';
      temporalDetail = `Timeframes overlap (${claimYears.filter((y) => evYears.includes(y)).join(', ')}).`;
    } else {
      const minDiff = Math.min(...claimYears.flatMap((cy) => evYears.map((ey) => Math.abs(cy - ey))));
      if (minDiff <= 2) {
        temporalStatus = 'partial_overlap';
        temporalDetail = `Nearby timeframes: claim references [${claimYears.join(', ')}], evidence references [${evYears.join(', ')}].`;
      } else {
        temporalStatus = 'different_timeframe';
        temporalDetail = `Different timeframe: claim references [${claimYears.join(', ')}], evidence references [${evYears.join(', ')}].`;
      }
    }
  } else if (claimYears.length > 0 || evYears.length > 0) {
    temporalStatus = 'unspecified';
    temporalDetail =
      claimYears.length > 0
        ? `Claim specifies [${claimYears.join(', ')}]; evidence carries no explicit matching year.`
        : `Evidence specifies [${evYears.join(', ')}]; claim carries no explicit year.`;
  }

  // 2. Geographic scope
  const evGeo = extractGeographicContext(evText);
  const claimCountries = claim.geographicContext.countries;
  const claimRegions = claim.geographicContext.regions;
  let geoStatus: ClaimEvidenceContextAnalysis['geographic']['status'] = 'unspecified';
  let geoDetail = 'Geographic scope not explicitly constrained on both sides.';
  const claimHasGeo = claimCountries.length > 0 || claimRegions.length > 0 || claim.geographicContext.isGlobalScope;
  const evHasGeo = evGeo.countries.length > 0 || evGeo.regions.length > 0 || evGeo.isGlobalScope;
  if (claimHasGeo && evHasGeo) {
    const sharedCountries = claimCountries.filter((c) => evGeo.countries.includes(c));
    const sharedRegions = claimRegions.filter((r) => evGeo.regions.includes(r));
    if (
      sharedCountries.length > 0 ||
      sharedRegions.length > 0 ||
      (claim.geographicContext.isGlobalScope && evGeo.isGlobalScope)
    ) {
      geoStatus = 'aligned';
      geoDetail = `Geographic scope aligns (${[...sharedCountries, ...sharedRegions].join(', ') || 'global'}).`;
    } else if (claim.geographicContext.isGlobalScope || evGeo.isGlobalScope) {
      geoStatus = 'global_vs_local';
      geoDetail = 'Global vs local/regional scope difference between claim and evidence.';
    } else {
      geoStatus = 'different_location';
      geoDetail = `Location mismatch: claim covers [${[...claimCountries, ...claimRegions].join(', ')}], evidence covers [${[...evGeo.countries, ...evGeo.regions].join(', ')}].`;
    }
  }

  // 3. Named entities
  const claimEntities = extractCanonicalEntities(claim.originalText);
  const evEntities = extractCanonicalEntities(`${evidence.title} ${evidence.excerpt}`);
  const sharedEntities = claimEntities.filter((e) => evEntities.includes(e));
  const overlapRatio =
    claimEntities.length > 0 ? Number((sharedEntities.length / claimEntities.length).toFixed(3)) : 0;

  // 4 & 5. Numerical values & units
  const claimNumbers = extractNumericValuesWithUnits(claimText);
  const evidenceNumbers = extractNumericValuesWithUnits(evText);
  const claimUnits = Array.from(new Set(claimNumbers.map((n) => n.unit).filter((u): u is string => Boolean(u))));
  const evidenceUnits = Array.from(new Set(evidenceNumbers.map((n) => n.unit).filter((u): u is string => Boolean(u))));

  const matchedNums: ClaimEvidenceContextAnalysis['numbers']['matched'] = [];
  const discrepancies: ClaimEvidenceContextAnalysis['numbers']['discrepancies'] = [];
  let hasUnitMismatch = false;

  for (const cn of claimNumbers) {
    const sameUnit = evidenceNumbers.filter((en) => en.unit === cn.unit);
    if (sameUnit.length > 0) {
      const close = sameUnit.find((en) => {
        const denom = Math.max(Math.abs(cn.value), Math.abs(en.value), 1);
        return Math.abs(cn.value - en.value) / denom <= 0.12;
      });
      if (close) {
        matchedNums.push({ claimRaw: cn.raw, evidenceRaw: close.raw, unit: cn.unit });
      } else {
        const far = sameUnit[0];
        const denom = Math.max(Math.abs(cn.value), Math.abs(far.value), 1);
        if (Math.abs(cn.value - far.value) / denom >= 0.25) {
          discrepancies.push({
            claimRaw: cn.raw,
            evidenceRaw: far.raw,
            reason: `Numeric discrepancy: claim states "${cn.raw}", evidence states "${far.raw}".`,
            isUnitMismatch: false,
          });
        }
      }
    } else if (cn.unit && evidenceNumbers.some((en) => en.unit && en.unit !== cn.unit)) {
      const other = evidenceNumbers.find((en) => en.unit && en.unit !== cn.unit)!;
      hasUnitMismatch = true;
      discrepancies.push({
        claimRaw: cn.raw,
        evidenceRaw: other.raw,
        reason: `Unit difference: claim uses "${cn.unit}" (${cn.raw}), evidence uses "${other.unit}" (${other.raw}).`,
        isUnitMismatch: true,
      });
    }
  }

  // 6. Comparisons
  const claimCompMarkers = uniqueMatches(claimText, COMPARATIVE_RE);
  const evCompMarkers = uniqueMatches(evText, COMPARATIVE_RE);
  const hasComparativeDifference =
    claimCompMarkers.length > 0 &&
    evCompMarkers.length > 0 &&
    claimCompMarkers.some((m) => !evCompMarkers.includes(m));

  // 7. Qualifications and uncertainty
  const claimQualifiers = uniqueMatches(claimText, QUALIFICATION_RE);
  const evidenceQualifiers = uniqueMatches(evText, QUALIFICATION_RE);
  const evidenceIsHedged = evidenceQualifiers.length > 0;

  // 8. Negation
  const claimNegMarkers = uniqueMatches(claimText, NEGATION_RE);
  const evNegMarkers = uniqueMatches(evText, NEGATION_RE);
  const claimNegated = claimNegMarkers.length > 0;
  const evidenceNegated = evNegMarkers.length > 0;
  const hasPolarityInversion = claimNegated !== evidenceNegated;

  // 9. Attribution
  const evAttributionMarkers = uniqueMatches(evText, ATTRIBUTION_RE);
  const evidenceHasAttribution = evAttributionMarkers.length > 0;

  // Population & Definition scope checks
  const claimPop = extractMarkersFromRules(claimText, POPULATION_PATTERNS);
  const evPop = extractMarkersFromRules(evText, POPULATION_PATTERNS);
  const hasPopulationMismatch =
    claimPop.length > 0 && evPop.length > 0 && !claimPop.some((p) => evPop.includes(p));

  const claimDef = extractMarkersFromRules(claimText, DEFINITION_PATTERNS);
  const evDef = extractMarkersFromRules(evText, DEFINITION_PATTERNS);
  const hasDefinitionDifference =
    (claimDef.length > 0 && evDef.length > 0 && claimDef.some((d) => evDef.includes(d)) && claimText.toLowerCase() !== evText.toLowerCase()) &&
    // Detect nominal vs real, gross vs net, installed vs generated explicitly
    ((/\bnominal\b/i.test(claimText) && /\breal\b/i.test(evText)) ||
      (/\breal\b/i.test(claimText) && /\bnominal\b/i.test(evText)) ||
      (/\bgross\b/i.test(claimText) && /\bnet\b/i.test(evText)) ||
      (/\bnet\b/i.test(claimText) && /\bgross\b/i.test(evText)) ||
      (/\binstalled capacity\b/i.test(claimText) && /\bgeneration\b/i.test(evText)) ||
      (/\bgeneration\b/i.test(claimText) && /\binstalled capacity\b/i.test(evText)) ||
      (/\bper capita\b/i.test(claimText) && !/\bper capita\b/i.test(evText) && /\btotal\b/i.test(evText)) ||
      (/\btotal\b/i.test(claimText) && !/\btotal\b/i.test(evText) && /\bper capita\b/i.test(evText)));

  const scopeDifferences: ClaimEvidenceContextAnalysis['scopeDifferences'] = [];
  if (temporalStatus === 'different_timeframe') {
    scopeDifferences.push({ dimension: 'time', explanation: temporalDetail });
  }
  if (geoStatus === 'different_location' || geoStatus === 'global_vs_local') {
    scopeDifferences.push({ dimension: 'location', explanation: geoDetail });
  }
  if (hasPopulationMismatch) {
    scopeDifferences.push({
      dimension: 'population',
      explanation: `Population scope differs: claim addresses [${claimPop.join(', ')}], evidence addresses [${evPop.join(', ')}].`,
    });
  }
  if (hasDefinitionDifference) {
    scopeDifferences.push({
      dimension: 'definition',
      explanation: 'Metric or terminology definition differs (e.g., nominal vs real, gross vs net, installed capacity vs generation, or total vs per capita).',
    });
  }
  if (hasUnitMismatch) {
    scopeDifferences.push({
      dimension: 'unit',
      explanation: `Measurement units differ: claim uses [${claimUnits.join(', ')}], evidence uses [${evidenceUnits.join(', ')}].`,
    });
  }
  if (hasComparativeDifference) {
    scopeDifferences.push({
      dimension: 'scope',
      explanation: 'Comparative framing differs between claim and evidence.',
    });
  }

  const hasNonUnitNumericDiscrepancy = discrepancies.some((d) => !d.isUnitMismatch);
  const isGenuineConflictLikely =
    scopeDifferences.length === 0 && (hasPolarityInversion || hasNonUnitNumericDiscrepancy);

  return {
    evidenceId: evidence.id,
    sourceRefId: evidence.sourceRefId,
    temporal: {
      claimYears,
      evidenceYears: evYears,
      claimRelativeCurrent: claim.temporalContext.isRelativeCurrent,
      evidenceRelativeCurrent: evTemporal.isRelativeCurrent,
      status: temporalStatus,
      detail: temporalDetail,
    },
    geographic: {
      claimCountries,
      evidenceCountries: evGeo.countries,
      claimRegions,
      evidenceRegions: evGeo.regions,
      status: geoStatus,
      detail: geoDetail,
    },
    entities: {
      claimEntities,
      evidenceEntities: evEntities,
      sharedEntities,
      overlapRatio,
    },
    numbers: {
      claimNumbers,
      evidenceNumbers,
      matched: matchedNums,
      discrepancies,
    },
    units: {
      claimUnits,
      evidenceUnits,
      hasUnitMismatch,
    },
    comparisons: {
      claimMarkers: claimCompMarkers,
      evidenceMarkers: evCompMarkers,
      hasComparativeDifference,
    },
    qualifications: {
      claimQualifiers,
      evidenceQualifiers,
      evidenceIsHedged,
    },
    negation: {
      claimNegated,
      evidenceNegated,
      claimNegationMarkers: claimNegMarkers,
      evidenceNegationMarkers: evNegMarkers,
      hasPolarityInversion,
    },
    attribution: {
      evidenceHasAttribution,
      markers: evAttributionMarkers,
      isSecondaryAttributedClaim: evidenceHasAttribution && evidence.evidenceNature === 'secondary_reporting',
    },
    population: {
      claimMarkers: claimPop,
      evidenceMarkers: evPop,
      hasPopulationMismatch,
    },
    definitions: {
      claimMarkers: claimDef,
      evidenceMarkers: evDef,
      hasDefinitionDifference,
    },
    scopeDifferences,
    isGenuineConflictLikely,
  };
}
