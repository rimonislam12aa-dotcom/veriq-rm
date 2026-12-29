import crypto from 'node:crypto';
import { detectLanguage } from '../../utils/language.js';
import type { Language } from '../../../src/types/veriq.js';
import { generateUuidV7 } from '../idGenerator.js';
import type {
  ClaimCategory,
  ExtractedClaim,
  GeographicContext,
  TemporalContext,
} from './types.js';

const CLAIM_EXTRACTOR_VERSION = '1.0.0';

const BANGLA_DIGIT_MAP: Record<string, string> = {
  '০': '0',
  '১': '1',
  '২': '2',
  '৩': '3',
  '৪': '4',
  '৫': '5',
  '৬': '6',
  '৭': '7',
  '৮': '8',
  '৯': '9',
};

const COUNTRY_RULES: Array<{ canonical: string; pattern: RegExp }> = [
  { canonical: 'bangladesh', pattern: /\b(bangladesh|bd|dhaka|chattogram|chittagong|sylhet|rajshahi|khulna)\b|(বাংলাদেশ|ঢাকা|চট্টগ্রাম|সিলেট|রাজশাহী|খুলনা)/i },
  { canonical: 'india', pattern: /\b(india|indian|delhi|kolkata|mumbai)\b|(ভারত|ভারতের|দিল্লি|কলকাতা)/i },
  { canonical: 'pakistan', pattern: /\b(pakistan|islamabad|karachi|lahore)\b|(পাকিস্তান|ইসলামাবাদ|করাচি)/i },
  { canonical: 'china', pattern: /\b(china|chinese|beijing|shanghai)\b|(চীন|চীনের|বেইজিং)/i },
  { canonical: 'usa', pattern: /\b(united states|usa|u\.s\.|u\.s\.a\.|america|american|washington)\b|(যুক্তরাষ্ট্র|আমেরিকা|মার্কিন)/i },
  { canonical: 'uk', pattern: /\b(united kingdom|uk|u\.k\.|britain|british|london)\b|(যুক্তরাজ্য|ব্রিটেন|লন্ডন)/i },
  { canonical: 'europe', pattern: /\b(europe|european union|eu|germany|france|italy|spain)\b|(ইউরোপ|জার্মানি|ফ্রান্স)/i },
  { canonical: 'japan', pattern: /\b(japan|japanese|tokyo)\b|(জাপান|টোকিও)/i },
  { canonical: 'brazil', pattern: /\b(brazil|brazilian)\b|(ব্রাজিল)/i },
  { canonical: 'indonesia', pattern: /\b(indonesia|indonesian|jakarta)\b|(ইন্দোনেশিয়া|ইন্দোনেশিয়া)/i },
  { canonical: 'kenya', pattern: /\b(kenya|nairobi)\b|(কেনিয়া|কেনিয়া)/i },
  { canonical: 'nigeria', pattern: /\b(nigeria|abuja|lagos)\b|(নাইজেরিয়া|নাইজেরিয়া)/i },
];

const REGION_RULES: Array<{ canonical: string; pattern: RegExp }> = [
  { canonical: 'south_asia', pattern: /\b(south asia|saarc|bengal delta)\b|(দক্ষিণ এশিয়া|দক্ষিণ এশিয়া)/i },
  { canonical: 'southeast_asia', pattern: /\b(southeast asia|asean)\b|(দক্ষিণ-পূর্ব এশিয়া)/i },
  { canonical: 'europe', pattern: /\b(europe|european union|eu)\b|(ইউরোপ)/i },
  { canonical: 'africa', pattern: /\b(africa|sub-saharan)\b|(আফ্রিকা)/i },
  { canonical: 'middle_east', pattern: /\b(middle east|mena)\b|(মধ্যপ্রাচ্য)/i },
];

const GLOBAL_PATTERN = /\b(worldwide|globally|global|world|planet|international)\b|(বিশ্বব্যাপী|বিশ্বে|আন্তর্জাতিক|পৃথিবী)/i;

const EN_PREDICATE_PATTERNS: RegExp[] = [
  /\b(is not|are not|was not|were not|did not|does not|do not|cannot|has not|have not|will not)\b/i,
  /\b(causes|caused|leads to|results in|increases|increased|decreases|decreased|reduces|reduced|improves|improved|prevents|prevented|cures|cured|doubles|doubled|reaches|reached|exceeds|exceeded|grew by|rose by|fell by|dropped by|contains|produces|banned|approved|launched|announced|achieved|reported|confirmed|denied)\b/i,
  /\b(is|are|was|were|has|have|had|will|can|may)\b/i,
];

const BN_PREDICATE_PATTERNS: RegExp[] = [
  /(হয় না|হয় না|হয়নি|হয়নি|করেনি|করে না|পাওয়া যায়নি|পাওয়া যায়নি|প্রমাণিত হয়নি|প্রমাণিত হয়নি|বাড়েনি|বাড়েনি|কমেনি|নেই|নয়|নয়)/,
  /(বৃদ্ধি পেয়েছে|বৃদ্ধি পেয়েছে|বেড়েছে|বেড়েছে|কমেছে|হ্রাস পেয়েছে|হ্রাস পেয়েছে|তৈরি করে|ঘটায়|ঘটায়|প্রতিরোধ করে|নিরাময় করে|নিরাময় করে|উৎপাদন করে|নিষিদ্ধ করেছে|অনুমোদন দিয়েছে|অনুমোদন দিয়েছে|ঘোষণা করেছে|অর্জন করেছে|পৌঁছেছে|প্রকাশ করেছে|নিশ্চিত করেছে|অস্বীকার করেছে)/,
  /(হয়|হয়|হয়েছে|হয়েছে|হবে|করে|করেছে|করবে|আছে)/,
];

export function convertBanglaDigits(text: string): string {
  return text.replace(/[০-৯]/g, (ch) => BANGLA_DIGIT_MAP[ch] ?? ch);
}

export function normalizeClaimText(raw: string): string {
  const nfc = raw.normalize('NFC');
  const asciiDigits = convertBanglaDigits(nfc);
  return asciiDigits
    .replace(/[\u200B-\u200D\uFEFF]/g, '') // remove zero-width chars
    .replace(/[“”„‟]/g, '"')
    .replace(/[‘’‚‛]/g, "'")
    .replace(/[–—]/g, '-')
    .replace(/।/g, '.')
    .replace(/\s+/g, ' ')
    .trim();
}

export function extractTemporalContext(normalizedText: string): TemporalContext {
  const yearMatches = normalizedText.match(/\b(19\d{2}|20\d{2})\b/g) ?? [];
  const years = Array.from(new Set(yearMatches.map(Number))).sort((a, b) => a - b);

  const rawExpressions: string[] = [];
  const rangeMatch = normalizedText.match(/\b(19\d{2}|20\d{2})\s*(?:-|to|থেকে|পর্যন্ত)\s*(19\d{2}|20\d{2})\b/i);
  if (rangeMatch) {
    rawExpressions.push(rangeMatch[0].trim());
  }
  const quarterMatches = normalizedText.match(/\bQ[1-4]\s*(?:19\d{2}|20\d{2})\b/gi) ?? [];
  rawExpressions.push(...quarterMatches);
  const monthMatches =
    normalizedText.match(
      /\b(?:January|February|March|April|May|June|July|August|September|October|November|December|Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)\s+(?:19\d{2}|20\d{2})\b/gi
    ) ?? [];
  rawExpressions.push(...monthMatches);
  for (const y of years) {
    if (!rawExpressions.some((expr) => expr.includes(String(y)))) {
      rawExpressions.push(String(y));
    }
  }

  const isRelativeCurrent =
    /\b(today|now|currently|this year|recent|recently|latest|ongoing)\b|(বর্তমানে|এখন|সাম্প্রতিক|এই বছর|সর্বশেষ|আজ)/i.test(
      normalizedText
    );
  if (isRelativeCurrent) {
    const rel = normalizedText.match(
      /\b(today|now|currently|this year|recent|recently|latest|ongoing)\b|(বর্তমানে|এখন|সাম্প্রতিক|এই বছর|সর্বশেষ|আজ)/i
    )?.[0];
    if (rel && !rawExpressions.includes(rel)) {
      rawExpressions.push(rel);
    }
  }

  const rangeStartYear = rangeMatch
    ? Math.min(Number(rangeMatch[1]), Number(rangeMatch[2]))
    : years.length > 0
      ? years[0]
      : null;
  const rangeEndYear = rangeMatch
    ? Math.max(Number(rangeMatch[1]), Number(rangeMatch[2]))
    : years.length > 0
      ? years[years.length - 1]
      : null;

  return {
    years,
    rawExpressions,
    isRelativeCurrent,
    rangeStartYear,
    rangeEndYear,
  };
}

export function extractGeographicContext(normalizedText: string): GeographicContext {
  const countries: string[] = [];
  for (const rule of COUNTRY_RULES) {
    if (rule.pattern.test(normalizedText)) {
      countries.push(rule.canonical);
    }
  }
  const regions: string[] = [];
  for (const rule of REGION_RULES) {
    if (rule.pattern.test(normalizedText)) {
      regions.push(rule.canonical);
    }
  }
  const isGlobalScope = GLOBAL_PATTERN.test(normalizedText);
  return {
    countries: Array.from(new Set(countries)),
    regions: Array.from(new Set(regions)),
    isGlobalScope,
  };
}

export function extractNumericMentions(normalizedText: string): string[] {
  const pattern =
    /(?:\$|USD|BDT|EUR|GBP|৳)?\s?\d+(?:[.,]\d+)?\s?(?:%|percent|percentage|million|billion|trillion|thousand|crore|lakh|GW|MW|kW|kg|tonnes|tons|km|কোটি|লাখ|শতাংশ|হাজার|মিলিয়ন|মিলিয়ন|বিলিয়ন|বিলিয়ন)?/gi;
  const raw = normalizedText.match(pattern) ?? [];
  const filtered = raw
    .map((m) => m.trim())
    .filter((m) => {
      if (!m) return false;
      // Skip bare 4-digit years when they stand alone (tracked in temporalContext)
      if (/^(19\d{2}|20\d{2})$/.test(m)) return false;
      return /\d/.test(m);
    });
  return Array.from(new Set(filtered)).slice(0, 12);
}

export function classifyClaimCategory(normalizedText: string): ClaimCategory {
  if (
    /\b(health|vaccine|disease|cancer|virus|covid|clinical|medical|drug|treatment|mortality|microplastic|hospital)\b|(স্বাস্থ্য|টিকা|রোগ|ক্যান্সার|ভাইরাস|চিকিৎসা|ওষুধ|মৃত্যুহার|মাইক্রোপ্লাস্টিক)/i.test(
      normalizedText
    )
  ) {
    return 'scientific_health';
  }
  if (
    /\b(solar|wind|renewable|climate|emissions?|carbon|electricity|energy|power grid|coal|fossil)\b|(সৌর|নবায়নযোগ্য|নবায়নযোগ্য|জলবায়ু|জলবায়ু|কার্বন|বিদ্যুৎ|জ্বালানি|কয়লা|কয়লা)/i.test(
      normalizedText
    )
  ) {
    return 'environmental_energy';
  }
  if (
    /\b(gdp|inflation|remittance|economy|economic|bank|tax|budget|export|import|debt|currency|trade|tariff)\b|(জিডিপি|মুদ্রাস্ফীতি|মূল্যস্ফীতি|রেমিট্যান্স|অর্থনীতি|ব্যাংক|কর|বাজেট|রপ্তানি|আমদানি|ঋণ|বাণিজ্য)/i.test(
      normalizedText
    )
  ) {
    return 'economic_financial';
  }
  if (
    /\b(government|policy|law|act|bill|ministry|parliament|election|court|ban|regulation|subsidy|treaty|target)\b|(সরকার|নীতি|আইন|মন্ত্রণালয়|মন্ত্রণালয়|সংসদ|নির্বাচন|আদালত|নিষেধাজ্ঞা|লক্ষ্যমাত্রা)/i.test(
      normalizedText
    )
  ) {
    return 'policy_governance';
  }
  if (
    /\b(causes?|caused|leads? to|results? in|drives?|because)\b|(কারণ|ঘটায়|ঘটায়|সৃষ্টি করে|ফলে)/i.test(
      normalizedText
    )
  ) {
    return 'causal_assertion';
  }
  if (/\b\d+(?:[.,]\d+)?\s?(?:%|percent|million|billion|crore|MW|GW)\b|(শতাংশ|কোটি|লাখ)/i.test(normalizedText)) {
    return 'statistical_numeric';
  }
  if (/\b(in 19\d{2}|in 20\d{2}|history|historical|founded|established|invented)\b|(প্রতিষ্ঠিত|আবিষ্কার|ইতিহাস)/i.test(normalizedText)) {
    return 'historical_event';
  }
  return 'general_factual';
}

export function extractSubjectPredicateObject(
  normalizedText: string,
  language: Language
): { subject: string | null; predicate: string | null; object: string | null } {
  const cleaned = normalizedText.replace(/[?!]+$/g, '').replace(/\.+$/g, '').trim();
  if (!cleaned) {
    return { subject: null, predicate: null, object: null };
  }

  const patterns = language === 'bn' ? BN_PREDICATE_PATTERNS : EN_PREDICATE_PATTERNS;
  for (const re of patterns) {
    const match = re.exec(cleaned);
    if (!match || match.index === undefined) continue;
    const predicate = match[0].trim();
    const before = cleaned.slice(0, match.index).replace(/[,;:\s]+$/g, '').trim();
    const after = cleaned
      .slice(match.index + match[0].length)
      .replace(/^[,;:\s]+/g, '')
      .trim();

    if (language === 'bn') {
      // Bangla is typically SOV: predicate often appears near end of clause
      if (before && after) {
        return { subject: before.slice(0, 160), predicate, object: after.slice(0, 200) };
      }
      if (before) {
        const tokens = before.split(/\s+/).filter(Boolean);
        if (tokens.length >= 2) {
          return {
            subject: tokens[0].slice(0, 120),
            predicate,
            object: tokens.slice(1).join(' ').slice(0, 200),
          };
        }
        return { subject: before.slice(0, 160), predicate, object: null };
      }
    } else if (before && after) {
      return {
        subject: before.slice(0, 160),
        predicate,
        object: after.slice(0, 200),
      };
    }
  }

  return { subject: null, predicate: null, object: null };
}

/**
 * Extracts a structured, provenance-tracked claim without inventing missing facts.
 * Preserves the exact original claim text verbatim alongside its normalized representation.
 */
export function extractStructuredClaim(
  originalClaimText: string,
  options?: {
    id?: string;
    language?: Language;
    nowIso?: string;
  }
): ExtractedClaim {
  if (typeof originalClaimText !== 'string' || !originalClaimText.trim()) {
    throw new Error('Claim text must be a non-empty string.');
  }
  const originalText = originalClaimText;
  const normalizedText = normalizeClaimText(originalText);
  const language: Language = options?.language ?? detectLanguage(originalText);
  const { subject, predicate, object } = extractSubjectPredicateObject(normalizedText, language);
  const temporalContext = extractTemporalContext(normalizedText);
  const geographicContext = extractGeographicContext(normalizedText);
  const numericMentions = extractNumericMentions(normalizedText);
  const category = classifyClaimCategory(normalizedText);
  const hash = crypto.createHash('sha256').update(originalText, 'utf8').digest('hex');

  return {
    id: options?.id ?? generateUuidV7(),
    originalText,
    normalizedText,
    language,
    category,
    subject,
    predicate,
    object,
    numericMentions,
    temporalContext,
    geographicContext,
    provenance: {
      method: 'deterministic_rule_based',
      extractorVersion: CLAIM_EXTRACTOR_VERSION,
      extractedAt: options?.nowIso ?? new Date().toISOString(),
      sourceInputHashSha256: hash,
      preservedVerbatim: true,
    },
  };
}
