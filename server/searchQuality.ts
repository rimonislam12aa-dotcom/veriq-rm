import type {
  ContentAccessLevel,
  EvidenceNature,
  Language,
  ReliabilityTier,
  SourceCategory,
  StudyType,
  VerificationStatus,
} from '../src/types/veriq.js';
import { evaluateSourceReliability } from './sourceReliability.js';

export type QueryIntent =
  | 'policy_governance'
  | 'health_biomed'
  | 'environment_energy'
  | 'economy_finance'
  | 'science_tech'
  | 'current_events';

export type RetrievalChannel =
  | 'OpenAlex'
  | 'CrossRef'
  | 'Google News RSS'
  | 'Wikipedia'
  | 'Google Search Grounding'
  | 'World Bank'
  | 'PubMed'
  | 'DOAJ'
  | 'BD Government RSS'
  | 'International Org RSS'
  | 'Crawler Corpus';

export interface CorpusSourceMetadata {
  documentId: string;
  contentDepth: 'full_text' | 'snippet';
  contentFormat: 'html_article' | 'pdf_document';
  fetchedAt: string | null;
  publicationDateSource: string | null;
  retrievalScore: number;
  contentSha256?: string | null;
  urlHash?: string | null;
  fetchedUrl?: string | null;
  authors?: string[];
  isInternalCorpus: true;
}

export interface RawRetrievedSource {
  id: string;
  originalTitle: string;
  url: string;
  domain: string;
  categoryHint: SourceCategory;
  publicationDate: string | null;
  publisher?: string;
  extractedText: string;
  doi?: string | null;
  authors?: string[];
  publicationType?: string;
  reliabilityTier?: ReliabilityTier;
  reliabilityScore?: number;
  verificationStatus?: VerificationStatus;
  verificationNote?: string;
  contentAccessLevel?: ContentAccessLevel;
  evidenceNature?: EvidenceNature;
  studyType?: StudyType;
  limitations?: string[];
  corpusMetadata?: CorpusSourceMetadata;
}

export interface RawRetrievedCandidate extends RawRetrievedSource {
  channel: RetrievalChannel;
  hasAbstract?: boolean;
  citationCount?: number;
  isRetracted?: boolean;
  workType?: string;
}

export interface QueryProfile {
  rawQuery: string;
  language: Language;
  primaryIntent: QueryIntent;
  secondaryIntents: QueryIntent[];
  regionHints: string[];
  targetCountries: string[];
  topicTerms: string[];
  broadTopicTerms: string[];
  genericTerms: string[];
  anchorAcronyms: string[];
  targetYears: number[];
}

export interface ScoredCandidate {
  candidate: RawRetrievedCandidate;
  relevanceScore: number;
  specificTopicMatches: number;
  broadTopicMatches: number;
  titleMatches: number;
  accepted: boolean;
  rejectionReason?: string;
}

export interface QualitySelectionResult {
  selected: RawRetrievedSource[];
  rejectedCount: number;
  duplicatesRemovedCount: number;
  queryProfile: QueryProfile;
  scoredBreakdown: ScoredCandidate[];
  contributingChannels: RetrievalChannel[];
}

const STOPWORDS = new Set([
  // English
  'a', 'about', 'above', 'after', 'again', 'against', 'all', 'also', 'am', 'an', 'and',
  'any', 'are', 'as', 'at', 'be', 'because', 'been', 'before', 'being', 'between',
  'both', 'but', 'by', 'can', 'could', 'did', 'do', 'does', 'doing', 'down', 'during',
  'each', 'few', 'for', 'from', 'further', 'had', 'has', 'have', 'having', 'he', 'her',
  'here', 'hers', 'herself', 'him', 'himself', 'his', 'how', 'if', 'in', 'into', 'is',
  'it', 'its', 'itself', 'just', 'may', 'me', 'more', 'most', 'my', 'myself', 'no',
  'nor', 'not', 'now', 'of', 'off', 'on', 'once', 'only', 'or', 'other', 'our', 'ours',
  'out', 'over', 'own', 'same', 'she', 'should', 'so', 'some', 'such', 'than', 'that',
  'the', 'their', 'theirs', 'them', 'themselves', 'then', 'there', 'these', 'they',
  'this', 'those', 'through', 'to', 'too', 'under', 'until', 'up', 'very', 'was', 'we',
  'were', 'what', 'when', 'where', 'which', 'while', 'who', 'whom', 'why', 'will',
  'with', 'would', 'you', 'your', 'yours', 'really', 'actually', 'ever', 'always',
  // Bangla common function words
  'এবং', 'ও', 'বা', 'কিন্তু', 'যদি', 'তবে', 'কারণ', 'যে', 'যা', 'যার', 'কি', 'কী',
  'কেন', 'কিভাবে', 'কীভাবে', 'কোথায়', 'কখন', 'কে', 'কারা', 'এই', 'সেই', 'ওই', 'এটি',
  'এটা', 'তা', 'তার', 'তাদের', 'হয়', 'হয়েছে', 'হচ্ছে', 'হবে', 'হলো', 'হল', 'করা',
  'করে', 'করেছে', 'করছে', 'করবে', 'করতে', 'পারে', 'পারবে', 'না', 'নয়', 'নেই', 'থেকে',
  'দিয়ে', 'নিয়ে', 'জন্য', 'সঙ্গে', 'সাথে', 'মধ্যে', 'ওপর', 'উপর', 'নিচে', 'পরে', 'আগে',
  'প্রতি', 'সব', 'কোনো', 'একটি', 'একটা', 'অনেক', 'কিছু', 'আর', 'আরও', 'বিষয়ে', 'সম্পর্কে',
]);

const GENERIC_SCAFFOLD_TERMS = new Set([
  'government', 'govt', 'target', 'targets', 'goal', 'goals', 'plan', 'plans', 'policy',
  'policies', 'strategy', 'national', 'public', 'state', 'country', 'countries', 'world',
  'global', 'international', 'regional', 'local', 'new', 'latest', 'current', 'future',
  'study', 'studies', 'research', 'report', 'reports', 'analysis', 'review', 'evidence',
  'data', 'impact', 'impacts', 'effect', 'effects', 'role', 'case', 'factor', 'factors',
  'challenge', 'challenges', 'issue', 'issues', 'problem', 'problems', 'solution',
  'system', 'systems', 'method', 'methods', 'model', 'models', 'approach', 'development',
  'growth', 'change', 'changes', 'use', 'using', 'used', 'based', 'high', 'low', 'large',
  'small', 'increase', 'reduce', 'reduction', 'improve', 'improvement', 'status',
  'সরকারি', 'সরকার', 'লক্ষ্য', 'লক্ষ্যমাত্রা', 'নীতি', 'পরিকল্পনা', 'গবেষণা', 'প্রতিবেদন',
  'বিশ্লেষণ', 'তথ্য', 'প্রভাব', 'কারণ', 'সমস্যা', 'সমাধান', 'উন্নয়ন', 'পরিস্থিতি', 'উপায়', 'ভবিষ্যৎ',
]);

const BROAD_DOMAIN_TERMS = new Set([
  'energy', 'power', 'health', 'medical', 'disease', 'climate', 'environment',
  'environmental', 'economy', 'economic', 'education', 'technology', 'science',
  'industry', 'agriculture', 'market', 'trade', 'water', 'food', 'transport',
  'জ্বালানি', 'বিদ্যুৎ', 'স্বাস্থ্য', 'রোগ', 'জলবায়ু', 'পরিবেশ', 'অর্থনীতি', 'শিক্ষা',
  'প্রযুক্তি', 'বিজ্ঞান', 'শিল্প', 'কৃষি', 'বাজার', 'বাণিজ্য', 'খাদ্য', 'পরিবহন',
]);

const COUNTRY_EQUIVALENTS: Record<string, string[]> = {
  bangladesh: ['bangladesh', 'bangladeshi', 'dhaka', 'bd', 'বাংলাদেশ', 'বাংলাদেশের', 'বাংলাদেশে', 'ঢাকা'],
  india: ['india', 'indian', 'delhi', 'ভারত', 'ভারতের', 'ভারতে'],
  pakistan: ['pakistan', 'pakistani', 'পাকিস্তান'],
  china: ['china', 'chinese', 'beijing', 'চীন', 'চীনের'],
  usa: ['united states', 'usa', 'u.s.', 'america', 'american', 'যুক্তরাষ্ট্র'],
  uk: ['united kingdom', 'britain', 'british', 'england', 'যুক্তরাজ্য'],
  france: ['france', 'french', 'paris', 'ফ্রান্স'],
  germany: ['germany', 'german', 'berlin', 'জার্মানি'],
  japan: ['japan', 'japanese', 'tokyo', 'জাপান'],
  brazil: ['brazil', 'brazilian', 'ব্রাজিল'],
  indonesia: ['indonesia', 'indonesian', 'ইন্দোনেশিয়া'],
  vietnam: ['vietnam', 'vietnamese', 'ভিয়েতনাম'],
  nigeria: ['nigeria', 'nigerian', 'নাইজেরিয়া'],
  kenya: ['kenya', 'kenyan', 'কেনিয়া'],
  australia: ['australia', 'australian', 'অস্ট্রেলিয়া'],
  canada: ['canada', 'canadian', 'কানাডা'],
  europe: ['europe', 'european', 'eu', 'ইউরোপ'],
};

const INTENT_RULES: Array<{ intent: QueryIntent; patterns: RegExp[] }> = [
  {
    intent: 'policy_governance',
    patterns: [
      /\b(government|govt|ministry|parliament|law|act|bill|regulation|policy|policies|target|roadmap|subsidy|budget|treaty|compliance|sreda|btrc|nbr|election|public sector)\b/i,
      /(সরকারি|সরকার|মন্ত্রণালয়|সংসদ|আইন|নীতিমালা|লক্ষ্যমাত্রা|বাজেট|ভর্তুকি|চুক্তি|স্রেডা|নির্বাচন)/,
    ],
  },
  {
    intent: 'health_biomed',
    patterns: [
      /\b(health|medical|medicine|clinical|trial|patient|patients|disease|diseases|cancer|diabetes|dengue|virus|viral|vaccine|vaccination|infection|mortality|toxicity|toxic|microplastics?|nanoplastics?|inflammation|vascular|cardiovascular|blood|nutrition|hospital|drug|drugs|therapy|mental health|epidemiology|public health)\b/i,
      /(স্বাস্থ্য|চিকিৎসা|ওষুধ|রোগ|ক্যান্সার|ডায়াবেটিস|ডেঙ্গু|ভাইরাস|টিকা|সংক্রমণ|পুষ্টি|হাসপাতাল|মাইক্রোপ্লাস্টিক)/,
    ],
  },
  {
    intent: 'environment_energy',
    patterns: [
      /\b(solar|renewable|photovoltaic|rooftop|wind|hydro|power plant|grid|electricity|energy|carbon|emission|emissions|climate|fossil|coal|lng|battery|electric vehicle|ev|pollution|warming|deforestation)\b/i,
      /(সৌর|সৌরবিদ্যুৎ|নবায়নযোগ্য|বিদ্যুৎ|জ্বালানি|কার্বন|নিঃসরণ|জলবায়ু|কয়লা|দূষণ|ব্যাটারি|ইলেকট্রিক গাড়ি)/,
    ],
  },
  {
    intent: 'economy_finance',
    patterns: [
      /\b(economy|economic|gdp|inflation|recession|bank|banking|central bank|debt|fiscal|export|import|remittance|fdi|tariff|tax|poverty|unemployment|stock|currency|imf|world bank)\b/i,
      /(অর্থনীতি|অর্থনৈতিক|জিডিপি|মুদ্রাস্ফীতি|ব্যাংক|ঋণ|রপ্তানি|আমদানি|রেমিট্যান্স|কর|দারিদ্র্য|বেকারত্ব)/,
    ],
  },
  {
    intent: 'science_tech',
    patterns: [
      /\b(artificial intelligence|\bai\b|machine learning|llm|quantum|semiconductor|algorithm|software|cybersecurity|space|satellite|physics|chemistry|biology|genetics|crispr|robotics)\b/i,
      /(কৃত্রিম বুদ্ধিমত্তা|মেশিন লার্নিং|অ্যালগরিদম|সফটওয়্যার|সাইবার|মহাকাশ|পদার্থবিজ্ঞান|রসায়ন|জীববিজ্ঞান|প্রযুক্তি)/,
    ],
  },
];

function isPrivateOrUnsafeIpV4(ip: string): boolean {
  const match = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!match) return false;
  const parts = match.slice(1).map(Number);
  if (parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 168) return true; // RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT RFC6598
  if (a >= 224) return true; // multicast / reserved
  return false;
}

export function isPrivateOrUnsafeHost(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!lower) return true;
  if (
    lower === 'localhost' ||
    lower === '0.0.0.0' ||
    lower === '::' ||
    lower === '::1' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower.endsWith('.arpa')
  ) {
    return true;
  }
  if (isPrivateOrUnsafeIpV4(lower)) {
    return true;
  }
  if (lower.startsWith('::ffff:')) {
    const mapped = lower.slice(7);
    if (isPrivateOrUnsafeIpV4(mapped)) return true;
    // URL parser normalizes [::ffff:127.0.0.1] -> [::ffff:7f00:1]
    const hexMapped = mapped.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hexMapped) {
      const hi = parseInt(hexMapped[1], 16);
      const lo = parseInt(hexMapped[2], 16);
      const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      if (isPrivateOrUnsafeIpV4(ipv4)) return true;
    }
  }
  if (lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) {
    return true;
  }
  return false;
}

export function isValidPublicHttpUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return false;
    }
    if (parsed.username || parsed.password) {
      return false;
    }
    if (isPrivateOrUnsafeHost(parsed.hostname)) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function extractDomain(rawUrl: string, fallback = 'web'): string {
  try {
    return new URL(rawUrl).hostname.replace(/^www\./, '').toLowerCase();
  } catch {
    return fallback;
  }
}

const OFFICIAL_GOV_DOMAINS = [
  '.gov.bd',
  '.gov',
  '.gov.uk',
  'sreda.gov.bd',
  'bb.org.bd',
  'dghs.gov.bd',
  'bbs.gov.bd',
];

const INTL_ORG_DOMAINS = [
  'worldbank.org',
  'who.int',
  'un.org',
  'undp.org',
  'unicef.org',
  'unep.org',
  'imf.org',
  'adb.org',
  'irena.org',
  'iea.org',
  'ipcc.ch',
  'fao.org',
  'wto.org',
  'oecd.org',
  'ilo.org',
];

const THINK_TANK_DOMAINS = [
  'cpd.org.bd',
  'bids.org.bd',
  'pri-bd.org',
  'brookings.edu',
  'chathamhouse.org',
  'odi.org',
  'wri.org',
  'iisd.org',
  'bruegel.org',
];

const LOW_CREDIBILITY_HOST_SUFFIXES = [
  'medium.com',
  'substack.com',
  'blogspot.com',
  'wordpress.com',
  'tumblr.com',
  'reddit.com',
  'quora.com',
  'facebook.com',
  'fb.com',
  'x.com',
  'twitter.com',
  'instagram.com',
  'tiktok.com',
  'youtube.com',
  'youtu.be',
];

export function inferSourceCategoryHint(
  domain: string,
  channel: RetrievalChannel,
  fallback: SourceCategory = 'Other Web Source'
): SourceCategory {
  const lower = domain.toLowerCase();
  if (
    LOW_CREDIBILITY_HOST_SUFFIXES.some((d) => lower === d || lower.endsWith(`.${d}`))
  ) {
    return 'Other Web Source';
  }
  if (
    channel === 'PubMed' ||
    channel === 'DOAJ' ||
    channel === 'OpenAlex' ||
    channel === 'CrossRef' ||
    lower === 'pubmed.ncbi.nlm.nih.gov'
  ) {
    return 'Academic & Scientific';
  }
  if (
    channel === 'BD Government RSS' ||
    OFFICIAL_GOV_DOMAINS.some((d) => lower === d.replace(/^\./, '') || lower.endsWith(d))
  ) {
    return 'Government & Official';
  }
  if (
    channel === 'World Bank' ||
    channel === 'International Org RSS' ||
    INTL_ORG_DOMAINS.some((d) => lower === d || lower.endsWith(`.${d}`))
  ) {
    return 'International Organization';
  }
  if (THINK_TANK_DOMAINS.some((d) => lower === d || lower.endsWith(`.${d}`))) {
    return 'Policy & Think Tank';
  }
  if (channel === 'Google News RSS') {
    return 'Reputable Journalism';
  }
  return fallback;
}

function tokenizeText(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/[^\p{L}\p{M}\p{N}\s-]/gu, ' ')
    .split(/[\s-]+/)
    .map((t) => t.trim())
    .filter((t) => t.length >= 2 && !STOPWORDS.has(t));
}

function stemBasic(token: string): string {
  if (/[\u0980-\u09FF]/.test(token)) {
    // Strip common Bangla inflectional suffixes conservatively for overlap matching
    return token.replace(/(ের|দের|তে|য়ে|গুলো|গুলি|সমূহ|কে|র|য়|ে)$/, '') || token;
  }
  if (token.length <= 4) return token;
  if (token.endsWith('ies') && token.length > 5) return token.slice(0, -3) + 'y';
  if (token.endsWith('ing') && token.length > 6) return token.slice(0, -3);
  if (token.endsWith('ed') && token.length > 5) return token.slice(0, -2);
  if (token.endsWith('es') && token.length > 5) return token.slice(0, -2);
  if (token.endsWith('s') && !token.endsWith('ss') && token.length > 4) return token.slice(0, -1);
  return token;
}

function detectTargetCountries(text: string): string[] {
  const lower = text.toLowerCase();
  const found: string[] = [];
  for (const [country, variants] of Object.entries(COUNTRY_EQUIVALENTS)) {
    for (const variant of variants) {
      const escaped = variant.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const isAscii = /^[a-z0-9.\s-]+$/i.test(variant);
      const regex = isAscii
        ? new RegExp(`\\b${escaped}\\b`, 'i')
        : new RegExp(escaped, 'i');
      if (regex.test(lower)) {
        found.push(country);
        break;
      }
    }
  }
  return Array.from(new Set(found));
}

export function classifyQueryIntent(
  query: string,
  extraEnglishKeywords = ''
): { primaryIntent: QueryIntent; secondaryIntents: QueryIntent[]; regionHints: string[] } {
  const combined = `${query} ${extraEnglishKeywords}`.trim();
  const scores = new Map<QueryIntent, number>();

  for (const rule of INTENT_RULES) {
    let score = 0;
    for (const pat of rule.patterns) {
      const matches = combined.match(new RegExp(pat.source, pat.flags.includes('g') ? pat.flags : `${pat.flags}g`));
      if (matches) score += matches.length;
    }
    if (score > 0) {
      scores.set(rule.intent, score);
    }
  }

  const ranked = Array.from(scores.entries()).sort((a, b) => b[1] - a[1]);
  const primaryIntent: QueryIntent = ranked[0]?.[0] ?? 'current_events';
  const secondaryIntents = ranked.slice(1).map(([intent]) => intent);

  const regionHints: string[] = [];
  if (
    /\b(bangladesh|bangladeshi|dhaka|sreda|idcol|btrc|chattogram|chittagong|bd)\b/i.test(combined) ||
    /(বাংলাদেশ|ঢাকা|স্রেডা)/.test(combined)
  ) {
    regionHints.push('BD');
  }

  return { primaryIntent, secondaryIntents, regionHints };
}

export function buildAdaptiveCounterQuery(
  shortKeywords: string,
  primaryIntent: QueryIntent,
  secondaryIntents: QueryIntent[] = []
): string {
  const clean = shortKeywords.trim();
  if (!clean) return 'limitations challenges evidence';

  if (primaryIntent === 'policy_governance') {
    if (secondaryIntents.includes('environment_energy')) {
      return `${clean} implementation gap delay grid financing challenges`;
    }
    return `${clean} implementation challenges delay audit criticism`;
  }
  if (primaryIntent === 'health_biomed') {
    return `${clean} adverse effects limitations conflicting evidence`;
  }
  if (primaryIntent === 'economy_finance') {
    return `${clean} risks fiscal burden inflation critique`;
  }
  if (primaryIntent === 'environment_energy') {
    return `${clean} limitations trade-offs cost grid barriers`;
  }
  if (primaryIntent === 'science_tech') {
    return `${clean} limitations bias uncertainty replication`;
  }
  return `${clean} challenges criticism counterargument`;
}

export function sanitizeCounterQueryForIntent(
  proposedCounterQuery: string | undefined,
  primaryAcademicQuery: string,
  primaryIntent: QueryIntent,
  secondaryIntents: QueryIntent[]
): string {
  const trimmed = (proposedCounterQuery ?? '').trim();
  const hasHardcodedLifeCycle = /\benvironmental life cycle\b/i.test(trimmed);
  const isEnvOrSci =
    primaryIntent === 'environment_energy' || secondaryIntents.includes('environment_energy');
  if (!trimmed || (hasHardcodedLifeCycle && !isEnvOrSci)) {
    const shortPrimary = primaryAcademicQuery.split(/\s+/).slice(0, 4).join(' ');
    return buildAdaptiveCounterQuery(shortPrimary, primaryIntent, secondaryIntents);
  }
  return trimmed;
}

export function buildQueryProfile(
  rawQuery: string,
  language: Language,
  supplementalQueries: string[] = []
): QueryProfile {
  const mergedText = [rawQuery, ...supplementalQueries].filter(Boolean).join(' ');
  const { primaryIntent, secondaryIntents, regionHints } = classifyQueryIntent(
    rawQuery,
    supplementalQueries.join(' ')
  );

  const targetCountries = detectTargetCountries(mergedText);
  const countryTokenSet = new Set<string>();
  for (const c of targetCountries) {
    for (const v of COUNTRY_EQUIVALENTS[c] ?? []) {
      for (const tok of tokenizeText(v)) {
        countryTokenSet.add(tok);
      }
    }
  }

  const rawTokens = Array.from(new Set(tokenizeText(mergedText)));
  const years = Array.from(
    new Set(
      (mergedText.match(/\b(19\d{2}|20\d{2})\b/g) ?? []).map((y) => Number(y))
    )
  );

  // Detect uppercase acronyms from the raw query & English supplemental queries (e.g. SREDA, IDCOL, WHO, GDP)
  const acronymMatches = mergedText.match(/\b[A-Z]{2,8}\b/g) ?? [];
  const anchorAcronyms = Array.from(
    new Set(
      acronymMatches
        .map((a) => a.toLowerCase())
        .filter((a) => !['us', 'uk', 'eu', 'un', 'ai', 'ev', 'bd'].includes(a))
    )
  );

  const topicTerms: string[] = [];
  const broadTopicTerms: string[] = [];
  const genericTerms: string[] = [];

  for (const tok of rawTokens) {
    if (/^\d{4}$/.test(tok)) {
      genericTerms.push(tok);
      continue;
    }
    if (countryTokenSet.has(tok)) {
      continue; // Geographic terms are tracked separately so country+year alone never passes topic gate
    }
    if (GENERIC_SCAFFOLD_TERMS.has(tok)) {
      genericTerms.push(tok);
      continue;
    }
    if (BROAD_DOMAIN_TERMS.has(tok)) {
      broadTopicTerms.push(tok);
      continue;
    }
    topicTerms.push(tok);
  }

  // Fallback promotion: when a query consists solely of broad/scaffold terms (e.g. "climate change",
  // "renewable energy", "economic growth"), promote broad domain terms so valid matches are not all rejected.
  if (topicTerms.length === 0 && anchorAcronyms.length === 0) {
    if (broadTopicTerms.length > 0) {
      topicTerms.push(...broadTopicTerms);
      broadTopicTerms.length = 0;
    } else {
      const nonYearGeneric = genericTerms.filter((t) => !/^\d{4}$/.test(t));
      if (nonYearGeneric.length > 0) {
        topicTerms.push(...nonYearGeneric);
        for (let i = genericTerms.length - 1; i >= 0; i--) {
          if (!/^\d{4}$/.test(genericTerms[i])) {
            genericTerms.splice(i, 1);
          }
        }
      }
    }
  }

  return {
    rawQuery,
    language,
    primaryIntent,
    secondaryIntents,
    regionHints,
    targetCountries,
    topicTerms,
    broadTopicTerms,
    genericTerms,
    anchorAcronyms,
    targetYears: years,
  };
}

export function extractCanonicalDoi(
  rawUrl?: string | null,
  explicitDoi?: string | null,
  text?: string | null
): string | null {
  const sources = [explicitDoi, rawUrl, text].filter(
    (s): s is string => typeof s === 'string' && s.trim().length > 0
  );
  const doiRegex = /\b(10\.\d{4,9}\/[^\s"'<>\]\)]+)/i;
  for (const src of sources) {
    const cleanedSrc = src.replace(/^https?:\/\/(dx\.)?doi\.org\//i, '');
    const m = cleanedSrc.match(doiRegex);
    if (m) {
      return m[1]
        .split('#')[0]
        .split('?')[0]
        .replace(/[.,;:#?/]+$/, '')
        .toLowerCase();
    }
  }
  return null;
}

export function normalizeComparableUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    u.hash = '';
    const dropParams = ['utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content', 'fbclid', 'gclid', 'ref'];
    for (const p of dropParams) {
      u.searchParams.delete(p);
    }
    const host = u.hostname.toLowerCase().replace(/^www\./, '');
    const path = u.pathname.replace(/\/+$/, '') || '';
    const qs = u.searchParams.toString();
    return `${host}${path}${qs ? `?${qs}` : ''}`.toLowerCase();
  } catch {
    return rawUrl.replace(/#.*$/, '').replace(/\/+$/, '').toLowerCase();
  }
}

export function normalizeTitleForCompare(title: string): string {
  return title
    .replace(/\s+[—–-]\s+Wikipedia\s*\((EN|BN)\)\s*$/i, '')
    .replace(/\s+[-|—–]\s+[A-Za-z0-9][^|\-—–]{1,45}$/i, '') // Strip trailing " - Publisher Name" in news headlines
    .toLowerCase()
    .replace(/\b(\d+)\s*(?:pc|percent|pct)\b/gi, '$1')
    .replace(/(\d+)%/g, '$1')
    .replace(/[^\p{L}\p{M}\p{N}\s]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export function computeTitleSimilarity(
  titleA: string,
  titleB: string
): { jaccard: number; overlap: number; exactNormalized: boolean } {
  const normA = normalizeTitleForCompare(titleA);
  const normB = normalizeTitleForCompare(titleB);
  if (!normA || !normB) {
    return { jaccard: 0, overlap: 0, exactNormalized: false };
  }
  if (normA === normB) {
    return { jaccard: 1, overlap: 1, exactNormalized: true };
  }
  const setA = new Set(tokenizeText(normA).map(stemBasic));
  const setB = new Set(tokenizeText(normB).map(stemBasic));
  if (setA.size === 0 || setB.size === 0) {
    return { jaccard: 0, overlap: 0, exactNormalized: false };
  }
  let intersection = 0;
  for (const t of setA) {
    if (setB.has(t)) intersection++;
  }
  const union = setA.size + setB.size - intersection;
  const jaccard = union > 0 ? intersection / union : 0;
  const minSize = Math.min(setA.size, setB.size);
  const overlap = minSize > 0 ? intersection / minSize : 0;
  return { jaccard, overlap, exactNormalized: false };
}

function candidateRichnessScore(c: RawRetrievedCandidate): number {
  let richness = 0;
  if (c.hasAbstract) richness += 25;
  if (c.extractedText.length > 220) richness += 15;
  else if (c.extractedText.length > 120) richness += 6;
  if (c.publicationDate) richness += 6;
  if (c.doi) richness += 5;
  if (c.channel === 'OpenAlex') richness += 4;
  if (c.channel !== 'Crawler Corpus') richness += 2;
  if (!c.url.includes('news.google.com/rss/articles')) richness += 3;
  return richness;
}

function areCandidatesDuplicates(a: RawRetrievedCandidate, b: RawRetrievedCandidate): boolean {
  const doiA = extractCanonicalDoi(a.url, a.doi, a.extractedText);
  const doiB = extractCanonicalDoi(b.url, b.doi, b.extractedText);
  if (doiA && doiB && doiA === doiB) {
    return true;
  }

  if (
    a.corpusMetadata?.contentSha256 &&
    b.corpusMetadata?.contentSha256 &&
    a.corpusMetadata.contentSha256 === b.corpusMetadata.contentSha256
  ) {
    return true;
  }

  if (
    a.corpusMetadata?.urlHash &&
    b.corpusMetadata?.urlHash &&
    a.corpusMetadata.urlHash === b.corpusMetadata.urlHash
  ) {
    return true;
  }

  if (normalizeComparableUrl(a.url) === normalizeComparableUrl(b.url)) {
    return true;
  }

  const sim = computeTitleSimilarity(a.originalTitle, b.originalTitle);
  if (sim.exactNormalized) return true;

  const tokensA = tokenizeText(normalizeTitleForCompare(a.originalTitle)).length;
  const tokensB = tokenizeText(normalizeTitleForCompare(b.originalTitle)).length;
  const minTokens = Math.min(tokensA, tokensB);

  if (minTokens >= 4 && (sim.jaccard >= 0.78 || (sim.overlap >= 0.88 && sim.jaccard >= 0.62))) {
    return true;
  }
  if (a.domain === b.domain && minTokens >= 3 && sim.jaccard >= 0.65) {
    return true;
  }

  return false;
}

function mergeCandidatePair(
  existing: RawRetrievedCandidate,
  incoming: RawRetrievedCandidate
): RawRetrievedCandidate {
  const keepIncoming = candidateRichnessScore(incoming) > candidateRichnessScore(existing);
  const primary = keepIncoming ? incoming : existing;
  const secondary = keepIncoming ? existing : incoming;

  return {
    ...primary,
    publicationDate: primary.publicationDate ?? secondary.publicationDate,
    publisher: primary.publisher || secondary.publisher,
    doi: primary.doi || secondary.doi || extractCanonicalDoi(secondary.url, secondary.doi),
    authors: primary.authors?.length ? primary.authors : secondary.authors,
    publicationType: primary.publicationType || secondary.publicationType,
    verificationStatus: primary.verificationStatus ?? secondary.verificationStatus,
    verificationNote: primary.verificationNote ?? secondary.verificationNote,
    reliabilityTier: primary.reliabilityTier ?? secondary.reliabilityTier,
    reliabilityScore: primary.reliabilityScore ?? secondary.reliabilityScore,
    contentAccessLevel: primary.contentAccessLevel ?? secondary.contentAccessLevel,
    evidenceNature: primary.evidenceNature ?? secondary.evidenceNature,
    studyType: primary.studyType ?? secondary.studyType,
    limitations: primary.limitations ?? secondary.limitations,
    hasAbstract: Boolean(primary.hasAbstract || secondary.hasAbstract),
    citationCount: primary.citationCount ?? secondary.citationCount,
    corpusMetadata: primary.channel === 'Crawler Corpus' ? primary.corpusMetadata : undefined,
  };
}

export function deduplicateCandidates(candidates: RawRetrievedCandidate[]): {
  unique: RawRetrievedCandidate[];
  duplicatesRemovedCount: number;
} {
  const unique: RawRetrievedCandidate[] = [];
  let duplicatesRemovedCount = 0;

  for (const candidate of candidates) {
    const dupIdx = unique.findIndex((existing) => areCandidatesDuplicates(existing, candidate));
    if (dupIdx === -1) {
      unique.push({
        ...candidate,
        doi: candidate.doi || extractCanonicalDoi(candidate.url, null, candidate.extractedText),
      });
    } else {
      duplicatesRemovedCount++;
      unique[dupIdx] = mergeCandidatePair(unique[dupIdx], candidate);
    }
  }

  return { unique, duplicatesRemovedCount };
}

function textTokenSet(text: string): Set<string> {
  const set = new Set<string>();
  for (const t of tokenizeText(text)) {
    set.add(t);
    set.add(stemBasic(t));
  }
  return set;
}

function extractPublicationYear(dateStr: string | null): number | null {
  if (!dateStr) return null;
  const m = dateStr.match(/\b(19\d{2}|20\d{2})\b/);
  return m ? Number(m[1]) : null;
}

function isLikelyGenericStub(candidate: RawRetrievedCandidate): boolean {
  const title = candidate.originalTitle.trim();
  if (/^(table|figure|fig\.|appendix|supplementary|erratum|correction|corrigendum)\s*\d*$/i.test(title)) {
    return true;
  }
  if (candidate.workType === 'component' && title.length < 40) {
    return true;
  }
  return false;
}

export function scoreCandidateRelevance(
  candidate: RawRetrievedCandidate,
  profile: QueryProfile
): ScoredCandidate {
  const reasons: string[] = [];

  if (!isValidPublicHttpUrl(candidate.url)) {
    return {
      candidate,
      relevanceScore: 0,
      specificTopicMatches: 0,
      broadTopicMatches: 0,
      titleMatches: 0,
      accepted: false,
      rejectionReason: 'invalid_or_unsafe_url',
    };
  }

  if (candidate.isRetracted) {
    return {
      candidate,
      relevanceScore: 0,
      specificTopicMatches: 0,
      broadTopicMatches: 0,
      titleMatches: 0,
      accepted: false,
      rejectionReason: 'retracted_work',
    };
  }

  if (isLikelyGenericStub(candidate)) {
    return {
      candidate,
      relevanceScore: 0,
      specificTopicMatches: 0,
      broadTopicMatches: 0,
      titleMatches: 0,
      accepted: false,
      rejectionReason: 'generic_component_stub',
    };
  }

  const titleLower = candidate.originalTitle.toLowerCase();
  const bodyLower = `${candidate.extractedText} ${candidate.publisher ?? ''} ${candidate.domain}`.toLowerCase();
  const titleTokens = textTokenSet(candidate.originalTitle);
  const bodyTokens = textTokenSet(`${candidate.extractedText} ${candidate.publisher ?? ''}`);
  const combinedTokens = new Set([...titleTokens, ...bodyTokens]);

  let score = 0;
  let specificTopicMatches = 0;
  let broadTopicMatches = 0;
  let titleMatches = 0;
  let acronymMatches = 0;

  // 1. Specific topic terms (highest signal)
  for (const term of profile.topicTerms) {
    const stemmed = stemBasic(term);
    const inTitle = titleTokens.has(term) || titleTokens.has(stemmed) || titleLower.includes(term);
    const inBody = bodyTokens.has(term) || bodyTokens.has(stemmed) || bodyLower.includes(term);
    if (inTitle || inBody) {
      specificTopicMatches++;
      if (inTitle) {
        titleMatches++;
        score += 18;
      } else {
        score += 9;
      }
    }
  }

  // 2. Anchor acronyms (e.g., SREDA, IDCOL, WHO, IPCC)
  for (const acr of profile.anchorAcronyms) {
    const pat = new RegExp(`\\b${acr}\\b`, 'i');
    if (pat.test(titleLower)) {
      acronymMatches++;
      score += 22;
    } else if (pat.test(bodyLower)) {
      acronymMatches++;
      score += 12;
    }
  }

  // 3. Broad domain terms (e.g., energy, health, economy)
  for (const term of profile.broadTopicTerms) {
    const stemmed = stemBasic(term);
    const inTitle = titleTokens.has(term) || titleTokens.has(stemmed);
    const inBody = bodyTokens.has(term) || bodyTokens.has(stemmed);
    if (inTitle || inBody) {
      broadTopicMatches++;
      if (inTitle) {
        titleMatches++;
        score += 8;
      } else {
        score += 4;
      }
    }
  }

  // 4. Generic scaffold terms (target, government, 2030, policy) — moderate support only
  let genericMatches = 0;
  for (const term of profile.genericTerms) {
    const stemmed = stemBasic(term);
    if (titleTokens.has(term) || titleTokens.has(stemmed)) {
      genericMatches++;
      score += 4;
    } else if (bodyTokens.has(term) || bodyTokens.has(stemmed)) {
      genericMatches++;
      score += 2;
    }
  }

  // 5. Target country alignment vs foreign-country mismatch penalty
  const sourceCountries = detectTargetCountries(`${candidate.originalTitle} ${candidate.extractedText}`);
  const titleCountries = detectTargetCountries(candidate.originalTitle);
  let targetCountryMatched = false;

  if (profile.targetCountries.length > 0) {
    for (const tc of profile.targetCountries) {
      if (sourceCountries.includes(tc)) {
        targetCountryMatched = true;
        if (titleCountries.includes(tc)) {
          score += 14;
          reasons.push(`target_country_in_title:${tc}`);
        } else {
          score += 7;
          reasons.push(`target_country_in_body:${tc}`);
        }
      }
    }

    if (!targetCountryMatched && titleCountries.length > 0) {
      // Source title explicitly focuses on a different country (e.g. "France fiscal consolidation")
      score -= 32;
      reasons.push(`foreign_country_mismatch:${titleCountries.join(',')}`);
    }
  }

  // 6. Topic coverage bonus when multiple distinct subject concepts align
  if (profile.topicTerms.length > 0) {
    const coverage = specificTopicMatches / Math.min(profile.topicTerms.length, 4);
    if (coverage >= 0.75) {
      score += 14;
      reasons.push('high_topic_coverage');
    } else if (coverage >= 0.5) {
      score += 7;
    }
  }

  // 7. Evidence quality & intent alignment adjustments
  if (
    candidate.channel === 'OpenAlex' ||
    candidate.channel === 'CrossRef' ||
    candidate.channel === 'PubMed' ||
    candidate.channel === 'DOAJ'
  ) {
    if (candidate.hasAbstract) {
      score += 8;
    } else if (candidate.extractedText.length < 115) {
      score -= 14;
      reasons.push('missing_abstract_stub');
    }
    if (typeof candidate.citationCount === 'number' && candidate.citationCount >= 20) {
      score += 4;
    }
  }

  // Institutional authority bonus ONLY after subject match is verified (never for unverified internal crawler corpus)
  if (candidate.channel !== 'Crawler Corpus' && specificTopicMatches + acronymMatches > 0) {
    if (candidate.channel === 'BD Government RSS' || candidate.categoryHint === 'Government & Official') {
      score += 8;
      reasons.push('official_gov_authority');
    } else if (
      candidate.channel === 'World Bank' ||
      candidate.channel === 'International Org RSS' ||
      candidate.categoryHint === 'International Organization'
    ) {
      score += 8;
      reasons.push('intl_institutional_authority');
    } else if (
      (candidate.channel === 'PubMed' || candidate.channel === 'DOAJ') &&
      (profile.primaryIntent === 'health_biomed' || profile.primaryIntent === 'science_tech')
    ) {
      score += 6;
      reasons.push('domain_peer_reviewed_authority');
    }
  }

  const reliability = evaluateSourceReliability({
    url: candidate.url,
    domain: candidate.domain,
    channel: candidate.channel,
    categoryHint: candidate.categoryHint,
    originalTitle: candidate.originalTitle,
    extractedText: candidate.extractedText,
    publisher: candidate.publisher,
    doi: candidate.doi,
    hasAbstract: candidate.hasAbstract,
    workType: candidate.workType ?? candidate.publicationType,
    isRetracted: candidate.isRetracted,
    verificationStatus: candidate.verificationStatus,
    verificationNote: candidate.verificationNote,
    isInternalCorpus: Boolean(candidate.corpusMetadata?.isInternalCorpus),
    corpusContentDepth: candidate.corpusMetadata?.contentDepth,
  });

  if (candidate.verificationStatus === 'verified_metadata') {
    score += 4;
    reasons.push('doi_metadata_verified');
  } else if (candidate.verificationStatus === 'metadata_mismatch') {
    score -= 12;
    reasons.push('doi_metadata_mismatch');
  } else if (candidate.verificationStatus === 'verification_failed') {
    score -= 16;
    reasons.push('doi_verification_failed');
  }

  if (reliability.hasPredatoryOrUnverifiableCue) {
    score -= 14;
    reasons.push('predatory_or_unverifiable_cue');
  }

  if (reliability.isLowCredibilityHost && candidate.domain !== 'youtu.be' && candidate.domain !== 'youtube.com') {
    score -= 12;
    reasons.push('low_credibility_host_penalty');
  }

  if (candidate.domain === 'youtu.be' || candidate.domain === 'youtube.com') {
    score -= 10;
    reasons.push('video_link_penalty');
  }

  // Outdated paper check for forward-looking policy/current queries
  const pubYear = extractPublicationYear(candidate.publicationDate);
  const hasFutureTarget = profile.targetYears.some((y) => y >= 2025);
  if (
    pubYear &&
    (profile.primaryIntent === 'policy_governance' || profile.primaryIntent === 'current_events' || hasFutureTarget)
  ) {
    if (pubYear >= 2022) {
      score += 6;
    } else if (pubYear <= 2012 && specificTopicMatches === 0) {
      score -= 22;
      reasons.push('stale_unrelated_work');
    } else if (pubYear <= 2014 && titleMatches === 0) {
      score -= 10;
      reasons.push('dated_low_title_match');
    }
  }

  // Wikipedia relevance guard: avoid unrelated biographies/places
  if (candidate.channel === 'Wikipedia') {
    if (specificTopicMatches === 0 && acronymMatches === 0) {
      score -= 24;
      reasons.push('wikipedia_off_topic');
    } else if (
      /\((প্রকৌশলী|politician|cricketer|actor|film|village|river)\)/i.test(candidate.originalTitle) &&
      specificTopicMatches === 0
    ) {
      score -= 25;
      reasons.push('wikipedia_unrelated_entity');
    }
  }

  // Intent alignment bonus
  const isExplanatoryQuestion =
    /^\s*(why|how|what\s+(?:is|are|causes)|কেন|কিভাবে|কীভাবে)\b/i.test(profile.rawQuery);
  if (isExplanatoryQuestion) {
    const combinedText = `${candidate.originalTitle} ${candidate.extractedText}`;
    const hasExplanatoryCue =
      /\b(because|caused by|causes|mechanism|phenomenon|scattering|radiation|wavelength|process|explain|explains|reason|theory|effect)\b/i.test(
        combinedText
      ) || /(কারণ|ব্যাখ্যা|প্রক্রিয়া|ফলে|ঘটে)/.test(combinedText);
    if (hasExplanatoryCue && (candidate.channel === 'Wikipedia' || candidate.hasAbstract)) {
      score += 14;
      reasons.push('explanatory_science_cue');
    } else if (
      candidate.channel === 'Google News RSS' &&
      !hasExplanatoryCue &&
      /\b(song|album|band|movie|film|ferrari|school|festival|studios|soccer|football|concert|christmas|tour)\b/i.test(
        candidate.originalTitle
      )
    ) {
      score -= 22;
      reasons.push('news_off_topic_entertainment');
    }
  }

  if (profile.primaryIntent === 'policy_governance' && candidate.channel === 'Google News RSS') {
    score += 5;
  } else if (
    (profile.primaryIntent === 'health_biomed' || profile.primaryIntent === 'science_tech') &&
    (candidate.channel === 'OpenAlex' ||
      candidate.channel === 'CrossRef' ||
      candidate.channel === 'PubMed' ||
      candidate.channel === 'DOAJ') &&
    candidate.hasAbstract
  ) {
    score += 6;
  }

  const clampedScore = Math.max(0, Math.min(100, Math.round(score)));

  // Hard subject relevance gates to reject noisy matches
  let accepted = true;
  let rejectionReason: string | undefined;

  const hasSpecificTerms = profile.topicTerms.length > 0;
  const hasAnySubjectMatch = specificTopicMatches + acronymMatches > 0;

  if (hasSpecificTerms && !hasAnySubjectMatch) {
    // Allow broad topic ONLY if >= 2 broad+generic matches appear directly in the title without foreign mismatch
    const onlyBroadInTitle = broadTopicMatches >= 1 && titleMatches >= 1 && genericMatches >= 1 && targetCountryMatched;
    if (!onlyBroadInTitle) {
      accepted = false;
      rejectionReason = 'no_specific_topic_match';
    }
  }

  if (accepted && clampedScore < 32) {
    accepted = false;
    rejectionReason = 'below_min_relevance_threshold';
  }

  // Even if score is borderline, reject thin abstractless CrossRef/OpenAlex stubs unless strong title match
  if (
    accepted &&
    (candidate.channel === 'OpenAlex' || candidate.channel === 'CrossRef') &&
    !candidate.hasAbstract &&
    candidate.extractedText.length < 115 &&
    titleMatches < 2 &&
    acronymMatches === 0
  ) {
    accepted = false;
    rejectionReason = 'thin_metadata_without_strong_title_match';
  }

  // Require target country presence or strong global topic match when query is explicitly country-scoped & channel is news/wiki
  if (
    accepted &&
    profile.targetCountries.length > 0 &&
    !targetCountryMatched &&
    titleCountries.length > 0
  ) {
    accepted = false;
    rejectionReason = 'foreign_country_focus';
  }

  // Suppress unused variable warning for combinedTokens when tree-shaken
  void combinedTokens.size;

  return {
    candidate,
    relevanceScore: clampedScore,
    specificTopicMatches,
    broadTopicMatches,
    titleMatches,
    accepted,
    rejectionReason,
  };
}

export function selectRelevantSources(
  rawCandidates: RawRetrievedCandidate[],
  queryProfile: QueryProfile,
  options?: { maxSources?: number }
): QualitySelectionResult {
  const maxSources = options?.maxSources ?? 10;

  // 1. Deduplicate across DOI, normalized URL, and fuzzy title matching (keeping richer source)
  const { unique, duplicatesRemovedCount } = deduplicateCandidates(rawCandidates);

  // 2. Deterministic relevance scoring & intent filtering
  const scoredBreakdown = unique.map((c) => scoreCandidateRelevance(c, queryProfile));
  const acceptedItems = scoredBreakdown
    .filter((s) => s.accepted)
    .sort((a, b) => {
      if (b.relevanceScore !== a.relevanceScore) {
        return b.relevanceScore - a.relevanceScore;
      }
      if (b.specificTopicMatches !== a.specificTopicMatches) {
        return b.specificTopicMatches - a.specificTopicMatches;
      }
      return b.candidate.extractedText.length - a.candidate.extractedText.length;
    });

  // 3. Select up to maxSources with cross-channel diversity across academic, institutional, and journalism
  const chosen: ScoredCandidate[] = [];
  const chosenUrls = new Set<string>();
  const channelCounts = new Map<RetrievalChannel, number>();

  const maxAcademicShare = Math.max(4, Math.ceil(maxSources * 0.5));
  const maxInstitutionalShare = Math.max(3, Math.ceil(maxSources * 0.4));
  const maxCorpusShare = Math.max(3, Math.floor(maxSources * 0.3));

  // Pass 1: Add highest-scoring items while balancing academic, institutional, corpus, and journalism diversity
  for (const item of acceptedItems) {
    if (chosen.length >= maxSources) break;
    const ch = item.candidate.channel;
    const isAcademic = ch === 'OpenAlex' || ch === 'CrossRef' || ch === 'PubMed' || ch === 'DOAJ';
    const isInstitutional =
      ch === 'World Bank' || ch === 'BD Government RSS' || ch === 'International Org RSS';
    const isCorpus = ch === 'Crawler Corpus';

    const currentAcademicCount =
      (channelCounts.get('OpenAlex') ?? 0) +
      (channelCounts.get('CrossRef') ?? 0) +
      (channelCounts.get('PubMed') ?? 0) +
      (channelCounts.get('DOAJ') ?? 0);
    const currentInstitutionalCount =
      (channelCounts.get('World Bank') ?? 0) +
      (channelCounts.get('BD Government RSS') ?? 0) +
      (channelCounts.get('International Org RSS') ?? 0);
    const currentCorpusCount = channelCounts.get('Crawler Corpus') ?? 0;

    if (isAcademic && currentAcademicCount >= maxAcademicShare) {
      continue;
    }
    if (isInstitutional && currentInstitutionalCount >= maxInstitutionalShare) {
      continue;
    }
    if (isCorpus && currentCorpusCount >= maxCorpusShare) {
      continue;
    }

    chosen.push(item);
    chosenUrls.add(item.candidate.url);
    channelCounts.set(ch, (channelCounts.get(ch) ?? 0) + 1);
  }

  // Pass 2: If slots remain (< maxSources), fill with remaining high-scoring accepted items
  if (chosen.length < maxSources) {
    for (const item of acceptedItems) {
      if (chosen.length >= maxSources) break;
      if (chosenUrls.has(item.candidate.url)) continue;
      chosen.push(item);
      chosenUrls.add(item.candidate.url);
    }
  }

  // Re-sort final chosen list by relevanceScore desc for clear ranking
  chosen.sort((a, b) => b.relevanceScore - a.relevanceScore);

  const contributingChannels = Array.from(new Set(chosen.map((c) => c.candidate.channel)));

  const selected: RawRetrievedSource[] = chosen.map((item, idx) => {
    const rel = evaluateSourceReliability({
      url: item.candidate.url,
      domain: item.candidate.domain,
      channel: item.candidate.channel,
      categoryHint: item.candidate.categoryHint,
      originalTitle: item.candidate.originalTitle,
      extractedText: item.candidate.extractedText,
      publisher: item.candidate.publisher,
      doi: item.candidate.doi,
      hasAbstract: item.candidate.hasAbstract,
      workType: item.candidate.workType ?? item.candidate.publicationType,
      isRetracted: item.candidate.isRetracted,
      verificationStatus: item.candidate.verificationStatus,
      verificationNote: item.candidate.verificationNote,
      isInternalCorpus: Boolean(item.candidate.corpusMetadata?.isInternalCorpus),
      corpusContentDepth: item.candidate.corpusMetadata?.contentDepth,
    });
    const authors = item.candidate.authors ?? item.candidate.corpusMetadata?.authors;
    return {
      id: `S${idx + 1}`,
      originalTitle: item.candidate.originalTitle,
      url: item.candidate.url,
      domain: item.candidate.domain,
      categoryHint: item.candidate.categoryHint,
      publicationDate: item.candidate.publicationDate,
      publisher: item.candidate.publisher,
      extractedText: item.candidate.extractedText,
      doi: item.candidate.doi ?? extractCanonicalDoi(item.candidate.url, null, item.candidate.extractedText),
      ...(authors?.length ? { authors } : {}),
      ...(item.candidate.publicationType || item.candidate.workType
        ? { publicationType: item.candidate.publicationType ?? item.candidate.workType }
        : {}),
      reliabilityTier: item.candidate.reliabilityTier ?? rel.reliabilityTier,
      reliabilityScore: item.candidate.reliabilityScore ?? rel.reliabilityScore,
      verificationStatus: item.candidate.verificationStatus ?? rel.verificationStatus,
      ...(item.candidate.verificationNote ? { verificationNote: item.candidate.verificationNote } : {}),
      contentAccessLevel: item.candidate.contentAccessLevel ?? rel.contentAccessLevel,
      evidenceNature: item.candidate.evidenceNature ?? rel.evidenceNature,
      studyType: item.candidate.studyType ?? rel.studyType,
      ...(rel.warnings.length > 0 ? { limitations: rel.warnings } : {}),
      ...(item.candidate.corpusMetadata ? { corpusMetadata: item.candidate.corpusMetadata } : {}),
    };
  });

  const rejectedCount = scoredBreakdown.filter((s) => !s.accepted).length;

  return {
    selected,
    rejectedCount,
    duplicatesRemovedCount,
    queryProfile,
    scoredBreakdown,
    contributingChannels,
  };
}

/**
 * Detects pairs of sources likely reporting the same underlying news story or press release
 * so investigation analysis does not mistake syndicated repetition for independent confirmation.
 */
export function detectLikelySyndicationClusters(
  sources: RawRetrievedSource[]
): Array<{ sourceIds: string[]; reason: string }> {
  const clusters: Array<{ sourceIds: string[]; reason: string }> = [];
  const visited = new Set<string>();

  for (let i = 0; i < sources.length; i++) {
    if (visited.has(sources[i].id)) continue;
    const group: string[] = [sources[i].id];
    let reason = '';

    for (let j = i + 1; j < sources.length; j++) {
      if (visited.has(sources[j].id)) continue;
      const sim = computeTitleSimilarity(sources[i].originalTitle, sources[j].originalTitle);
      if (sim.jaccard >= 0.42 || (sim.overlap >= 0.58 && sim.jaccard >= 0.34)) {
        group.push(sources[j].id);
        reason = 'Shared or highly similar story headline across outlets';
      } else if (
        sources[i].domain === sources[j].domain &&
        sources[i].categoryHint === 'Reputable Journalism'
      ) {
        group.push(sources[j].id);
        reason = `Multiple reports from the same domain (${sources[i].domain})`;
      }
    }

    if (group.length > 1) {
      for (const id of group) visited.add(id);
      clusters.push({ sourceIds: group, reason });
    }
  }

  return clusters;
}

/**
 * Prevents LLM post-processing from fabricating publication dates when metadata lacks one.
 * Accepts an inferred date ONLY if its 4-digit year appears verbatim in the source text/title.
 */
export function verifyPublicationDateAgainstSource(
  llmSuggestedDate: string | null | undefined,
  rawSource: Pick<RawRetrievedSource, 'publicationDate' | 'originalTitle' | 'extractedText'>
): string | null {
  if (rawSource.publicationDate) {
    return rawSource.publicationDate;
  }
  if (!llmSuggestedDate || typeof llmSuggestedDate !== 'string') {
    return null;
  }
  const clean = llmSuggestedDate.trim();
  const yearMatch = clean.match(/\b(19\d{2}|20\d{2})\b/);
  if (!yearMatch) return null;
  const year = yearMatch[1];
  const combinedText = `${rawSource.originalTitle} ${rawSource.extractedText}`;
  return combinedText.includes(year) ? clean : null;
}
