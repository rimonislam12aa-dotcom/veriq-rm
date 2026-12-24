import { SmartTtlCache } from './cache.js';
import { safeServerFetch } from './robotsCompliance.js';
import {
  extractDomain,
  inferSourceCategoryHint,
  isValidPublicHttpUrl,
  type QueryProfile,
  type RawRetrievedCandidate,
  type RetrievalChannel,
} from './searchQuality.js';

export type InstitutionalAvailability =
  | 'ok'
  | 'empty'
  | 'rate_limited'
  | 'unavailable'
  | 'auth_error'
  | 'skipped_by_intent';

export interface InstitutionalChannelStatus {
  channel: RetrievalChannel;
  status: InstitutionalAvailability;
  retrievedCount: number;
  note?: string;
}

export interface InstitutionalFetchResult {
  candidates: RawRetrievedCandidate[];
  status: InstitutionalChannelStatus;
}

export interface InstitutionalRoutingPlan {
  useWorldBankWds: boolean;
  useWorldBankIndicators: boolean;
  usePubMed: boolean;
  useDoaj: boolean;
  useBdGovRss: boolean;
  useIntlOrgRss: boolean;
  bdGovQuery: string;
  intlOrgQuery: string;
  matchedIndicatorCode: string | null;
  targetCountryIso3: string;
}

const USER_AGENT = 'VERIQ-Evidence-Platform/1.0';

// Cache slow-changing institutional API responses (World Bank Indicators, WDS, PubMed, DOAJ)
const institutionalCache = new SmartTtlCache<InstitutionalFetchResult>(120, 45 * 60 * 1000);

// Respect NCBI E-utilities public rate limit without key: max 3 req/s (~380ms spacing)
class PacedQueue {
  private chain: Promise<void> = Promise.resolve();
  private lastDoneAt = 0;

  enqueue<T>(minGapMs: number, task: () => Promise<T>): Promise<T> {
    const run = this.chain.then(async () => {
      const elapsed = Date.now() - this.lastDoneAt;
      if (elapsed < minGapMs) {
        await new Promise((r) => setTimeout(r, minGapMs - elapsed));
      }
      try {
        return await task();
      } finally {
        this.lastDoneAt = Date.now();
      }
    });
    this.chain = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }
}

const ncbiQueue = new PacedQueue();

const COUNTRY_TO_ISO3: Record<string, string> = {
  bangladesh: 'BGD',
  india: 'IND',
  pakistan: 'PAK',
  china: 'CHN',
  usa: 'USA',
  uk: 'GBR',
  france: 'FRA',
  germany: 'DEU',
  japan: 'JPN',
  brazil: 'BRA',
  indonesia: 'IDN',
  vietnam: 'VNM',
  nigeria: 'NGA',
  kenya: 'KEN',
  australia: 'AUS',
  canada: 'CAN',
};

const INDICATOR_RULES: Array<{ code: string; name: string; pattern: RegExp }> = [
  {
    code: 'EG.FEC.RNEW.ZS',
    name: 'Renewable energy consumption (% of total final energy consumption)',
    pattern: /\b(renewable|solar|wind|hydro|clean energy|green energy|sreda)\b|(সৌর|নবায়নযোগ্য|স্রেডা)/i,
  },
  {
    code: 'EG.ELC.ACCS.ZS',
    name: 'Access to electricity (% of population)',
    pattern: /\b(electricity|electrification|power grid|power access)\b|(বিদ্যুৎ)/i,
  },
  {
    code: 'FP.CPI.TOTL.ZG',
    name: 'Inflation, consumer prices (annual %)',
    pattern: /\b(inflation|cpi|consumer price|price hike|cost of living)\b|(মুদ্রাস্ফীতি|মূল্যস্ফীতি)/i,
  },
  {
    code: 'NY.GDP.MKTP.KD.ZG',
    name: 'GDP growth (annual %)',
    pattern: /\b(gdp|economic growth|macroeconomic|economy)\b|(জিডিপি|অর্থনীতি|প্রবৃদ্ধি)/i,
  },
  {
    code: 'BX.TRF.PWKR.DT.GD.ZS',
    name: 'Personal remittances, received (% of GDP)',
    pattern: /\b(remittance|remittances)\b|(রেমিট্যান্স|প্রবাসী আয়)/i,
  },
  {
    code: 'SH.XPD.CHEX.GD.ZS',
    name: 'Current health expenditure (% of GDP)',
    pattern: /\b(health expenditure|healthcare spending|health budget)\b|(স্বাস্থ্য ব্যয়|স্বাস্থ্য খাত)/i,
  },
];

export function matchWorldBankIndicator(combinedText: string): string | null {
  for (const rule of INDICATOR_RULES) {
    if (rule.pattern.test(combinedText)) {
      return rule.code;
    }
  }
  return null;
}

export function planInstitutionalRouting(
  profile: QueryProfile,
  englishKeywords: string
): InstitutionalRoutingPlan {
  const combined = `${profile.rawQuery} ${englishKeywords}`.trim();
  const hasIntent = (intent: QueryProfile['primaryIntent']) =>
    profile.primaryIntent === intent || profile.secondaryIntents.includes(intent);

  const isBdFocused = profile.regionHints.includes('BD') || profile.targetCountries.includes('bangladesh');
  const firstCountry = profile.targetCountries[0];
  const targetCountryIso3 = firstCountry ? COUNTRY_TO_ISO3[firstCountry] ?? 'WLD' : 'WLD';
  const matchedIndicatorCode = matchWorldBankIndicator(combined);

  const hasBioMedicalSignals =
    hasIntent('health_biomed') ||
    /\b(health|medical|clinical|bio\w*|gene\w*|disease|virus|vaccine|microplastic|toxic\w*)\b/i.test(combined);

  const hasAcademicOrSciSignals =
    hasIntent('science_tech') || hasIntent('health_biomed') || hasIntent('environment_energy');

  const useWorldBankWds =
    hasIntent('economy_finance') ||
    hasIntent('policy_governance') ||
    hasIntent('environment_energy') ||
    /\b(world bank|development|infrastructure|poverty|climate|energy|power|grid)\b/i.test(combined);

  const useWorldBankIndicators =
    Boolean(matchedIndicatorCode) &&
    (hasIntent('economy_finance') || hasIntent('environment_energy') || hasIntent('policy_governance'));

  const usePubMed = hasBioMedicalSignals;
  const useDoaj = hasAcademicOrSciSignals || hasIntent('economy_finance');
  const useBdGovRss = isBdFocused;
  const useIntlOrgRss =
    hasIntent('health_biomed') ||
    hasIntent('economy_finance') ||
    hasIntent('environment_energy') ||
    hasIntent('policy_governance');

  const shortTopic = englishKeywords.split(/\s+/).slice(0, 4).join(' ').trim() || profile.rawQuery;

  let bdGovQuery = `site:gov.bd ${shortTopic}`;
  if (/\bsreda\b|\bsolar\b|\brenewable\b/i.test(combined)) {
    bdGovQuery = `(site:sreda.gov.bd OR site:gov.bd) ${shortTopic}`;
  }

  let intlOrgQuery = `(site:worldbank.org OR site:un.org) ${shortTopic}`;
  if (profile.primaryIntent === 'health_biomed') {
    intlOrgQuery = `(site:who.int OR site:un.org OR site:unicef.org) ${shortTopic}`;
  } else if (profile.primaryIntent === 'economy_finance') {
    intlOrgQuery = `(site:worldbank.org OR site:imf.org OR site:adb.org) ${shortTopic}`;
  } else if (
    profile.primaryIntent === 'environment_energy' ||
    profile.secondaryIntents.includes('environment_energy')
  ) {
    intlOrgQuery = `(site:worldbank.org OR site:irena.org OR site:iea.org OR site:unep.org) ${shortTopic}`;
  }

  return {
    useWorldBankWds,
    useWorldBankIndicators,
    usePubMed,
    useDoaj,
    useBdGovRss,
    useIntlOrgRss,
    bdGovQuery,
    intlOrgQuery,
    matchedIndicatorCode,
    targetCountryIso3,
  };
}

async function safeFetch(
  url: string,
  timeoutMs = 7000
): Promise<{ bodyText: string | null; status: InstitutionalAvailability; httpStatus?: number }> {
  if (!isValidPublicHttpUrl(url)) {
    return { bodyText: null, status: 'unavailable' };
  }
  const res = await safeServerFetch(url, {
    timeoutMs,
    maxBytes: 2 * 1024 * 1024,
    enforceRobots: true,
    headers: { 'User-Agent': USER_AGENT },
  });
  if (res.blockedReason) {
    return { bodyText: null, status: 'unavailable', httpStatus: res.status || undefined };
  }
  if (res.status === 429) {
    return { bodyText: null, status: 'rate_limited', httpStatus: 429 };
  }
  if (res.status === 401 || res.status === 403) {
    return { bodyText: null, status: 'auth_error', httpStatus: res.status };
  }
  if (!res.ok) {
    return { bodyText: null, status: 'unavailable', httpStatus: res.status };
  }
  return { bodyText: res.bodyText, status: 'ok', httpStatus: res.status };
}

function decodeXmlEntities(text: string): string {
  return text
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * 1. World Bank Documents & Reports (WDS v3) + World Bank Indicators (v2)
 * Docs: https://documents.worldbank.org / https://datahelpdesk.worldbank.org
 * Auth: None required | License: CC BY 4.0
 */
export async function fetchWorldBankDocuments(
  query: string,
  countryName?: string
): Promise<InstitutionalFetchResult> {
  const cacheKey = `wb-wds:${countryName ?? ''}:${query.toLowerCase()}`;
  const cached = institutionalCache.get(cacheKey);
  if (cached) return cached;

  const qterm = countryName && !query.toLowerCase().includes(countryName.toLowerCase())
    ? `${countryName} ${query}`
    : query;
  const url = `https://search.worldbank.org/api/v3/wds?format=json&qterm=${encodeURIComponent(
    qterm
  )}&rows=5&fl=id,display_title,docdt,url,abstracts,docty,count`;

  const { bodyText, status } = await safeFetch(url, 7500);
  if (bodyText === null) {
    return {
      candidates: [],
      status: {
        channel: 'World Bank',
        status,
        retrievedCount: 0,
        note: `World Bank WDS returned ${status}`,
      },
    };
  }

  try {
    const json = JSON.parse(bodyText) as {
      documents?: Record<
        string,
        {
          id?: string;
          display_title?: string;
          docdt?: string;
          url?: string;
          docty?: string;
          count?: string;
          abstracts?: { 'cdata!'?: string } | string;
        }
      >;
    };

    const docs = Object.values(json.documents ?? {}).filter((d) => d && d.id && d.display_title);
    const candidates: RawRetrievedCandidate[] = [];

    for (const d of docs) {
      const rawUrl = d.url?.replace(/^http:\/\//i, 'https://') || '';
      if (!rawUrl || !isValidPublicHttpUrl(rawUrl) || !d.display_title) continue;
      const rawAbs =
        typeof d.abstracts === 'string'
          ? d.abstracts
          : d.abstracts?.['cdata!'] ?? '';
      const cleanAbs = rawAbs.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
      const pubDate = d.docdt ? d.docdt.slice(0, 10) : null;
      const docType = d.docty || 'World Bank Report';

      candidates.push({
        id: '',
        channel: 'World Bank',
        hasAbstract: cleanAbs.length >= 60,
        originalTitle: d.display_title.trim(),
        url: rawUrl,
        domain: extractDomain(rawUrl, 'documents.worldbank.org'),
        categoryHint: 'International Organization',
        publicationDate: pubDate,
        publisher: 'World Bank Documents & Reports (CC BY 4.0)',
        extractedText: [
          `Official ${docType} indexed by World Bank${d.count ? ` (${d.count})` : ''}${
            pubDate ? `, dated ${pubDate}` : ''
          }.`,
          cleanAbs ? `Abstract: ${cleanAbs.slice(0, 750)}` : '',
        ]
          .filter(Boolean)
          .join(' '),
      });
    }

    const result: InstitutionalFetchResult = {
      candidates,
      status: {
        channel: 'World Bank',
        status: candidates.length > 0 ? 'ok' : 'empty',
        retrievedCount: candidates.length,
      },
    };
    if (candidates.length > 0) institutionalCache.set(cacheKey, result);
    return result;
  } catch {
    return {
      candidates: [],
      status: {
        channel: 'World Bank',
        status: 'unavailable',
        retrievedCount: 0,
        note: 'Failed to parse World Bank WDS response',
      },
    };
  }
}

export async function fetchWorldBankIndicator(
  iso3: string,
  indicatorCode: string
): Promise<InstitutionalFetchResult> {
  const cacheKey = `wb-ind:${iso3}:${indicatorCode}`;
  const cached = institutionalCache.get(cacheKey);
  if (cached) return cached;

  const url = `https://api.worldbank.org/v2/country/${encodeURIComponent(
    iso3
  )}/indicator/${encodeURIComponent(indicatorCode)}?format=json&per_page=8`;

  const { bodyText, status } = await safeFetch(url, 9500);
  if (bodyText === null) {
    return {
      candidates: [],
      status: {
        channel: 'World Bank',
        status,
        retrievedCount: 0,
        note: `World Bank Indicators API returned ${status}`,
      },
    };
  }

  try {
    const json = JSON.parse(bodyText) as [
      unknown,
      Array<{
        indicator?: { id?: string; value?: string };
        country?: { id?: string; value?: string };
        date?: string;
        value?: number | null;
      }>?
    ];

    const series = (json?.[1] ?? []).filter(
      (pt) => pt && pt.date && typeof pt.value === 'number' && Number.isFinite(pt.value)
    );

    if (series.length === 0) {
      return {
        candidates: [],
        status: {
          channel: 'World Bank',
          status: 'empty',
          retrievedCount: 0,
        },
      };
    }

    const latest = series[0];
    const indicatorName = latest.indicator?.value || indicatorCode;
    const countryName = latest.country?.value || iso3;
    const recentPoints = series
      .slice(0, 5)
      .map((pt) => `${pt.date}: ${Number(pt.value).toFixed(2)}`)
      .join(', ');
    const portalUrl = `https://data.worldbank.org/indicator/${encodeURIComponent(
      indicatorCode
    )}?locations=${encodeURIComponent(iso3)}`;

    const candidate: RawRetrievedCandidate = {
      id: '',
      channel: 'World Bank',
      hasAbstract: true,
      originalTitle: `World Bank Open Data — ${indicatorName} (${countryName})`,
      url: portalUrl,
      domain: 'data.worldbank.org',
      categoryHint: 'International Organization',
      publicationDate: latest.date ?? null,
      publisher: 'World Bank Open Data (CC BY 4.0)',
      extractedText: `Official World Bank statistical indicator ${indicatorCode} (${indicatorName}) for ${countryName}. Verified annual values: ${recentPoints}. Source license: CC BY 4.0.`,
    };

    const result: InstitutionalFetchResult = {
      candidates: [candidate],
      status: {
        channel: 'World Bank',
        status: 'ok',
        retrievedCount: 1,
      },
    };
    institutionalCache.set(cacheKey, result, 60 * 60 * 1000);
    return result;
  } catch {
    return {
      candidates: [],
      status: {
        channel: 'World Bank',
        status: 'unavailable',
        retrievedCount: 0,
        note: 'Failed to parse World Bank Indicator payload',
      },
    };
  }
}

/**
 * 2. PubMed / NCBI E-utilities (ESearch + batched EFetch XML)
 * Docs: https://www.ncbi.nlm.nih.gov/books/NBK25497/
 * Rate limit: <= 3 req/s (public keyless mode)
 */
export async function fetchPubMedArticles(query: string): Promise<InstitutionalFetchResult> {
  const cacheKey = `pubmed:${query.toLowerCase()}`;
  const cached = institutionalCache.get(cacheKey);
  if (cached) return cached;

  const contactEmail = process.env.NCBI_CONTACT_EMAIL?.trim();
  const ncbiApiKey = process.env.NCBI_API_KEY?.trim();
  const minGapMs = ncbiApiKey ? 120 : 380;

  const extraParams = [
    'tool=VERIQ',
    contactEmail ? `email=${encodeURIComponent(contactEmail)}` : '',
    ncbiApiKey ? `api_key=${encodeURIComponent(ncbiApiKey)}` : '',
  ]
    .filter(Boolean)
    .join('&');

  const esearchUrl = `https://eutils.ncbi.nlm.nih.gov/entrez/eutils/esearch.fcgi?db=pubmed&term=${encodeURIComponent(
    query
  )}&retmax=5&sort=relevance&retmode=json&${extraParams}`;

  const searchRes = await ncbiQueue.enqueue(minGapMs, () => safeFetch(esearchUrl, 6500));
  if (searchRes.bodyText === null) {
    return {
      candidates: [],
      status: {
        channel: 'PubMed',
        status: searchRes.status,
        retrievedCount: 0,
        note: `NCBI ESearch returned ${searchRes.status}`,
      },
    };
  }

  let pmids: string[] = [];
  try {
    const searchJson = JSON.parse(searchRes.bodyText) as {
      esearchresult?: { idlist?: string[] };
    };
    pmids = (searchJson.esearchresult?.idlist ?? []).filter((id) => /^\d+$/.test(id));
  } catch {
    return {
      candidates: [],
      status: {
        channel: 'PubMed',
        status: 'unavailable',
        retrievedCount: 0,
        note: 'Invalid PubMed ESearch JSON response',
      },
    };
  }

  if (pmids.length === 0) {
    return {
      candidates: [],
      status: { channel: 'PubMed', status: 'empty', retrievedCount: 0 },
    };
  }

  const efetchUrl = `https://eutils.ncbi.nlm.nih.gov/entrez/eutils/efetch.fcgi?db=pubmed&id=${pmids.join(
    ','
  )}&retmode=xml&${extraParams}`;

  const fetchRes = await ncbiQueue.enqueue(minGapMs, () => safeFetch(efetchUrl, 7500));
  if (fetchRes.bodyText === null) {
    return {
      candidates: [],
      status: {
        channel: 'PubMed',
        status: fetchRes.status,
        retrievedCount: 0,
        note: `NCBI EFetch returned ${fetchRes.status}`,
      },
    };
  }

  try {
    const xml = fetchRes.bodyText;
    const articleBlocks = xml.match(/<PubmedArticle>[\s\S]*?<\/PubmedArticle>/g) ?? [];
    const candidates: RawRetrievedCandidate[] = [];

    for (const block of articleBlocks) {
      const pmid = block.match(/<PMID[^>]*>(\d+)<\/PMID>/)?.[1];
      const titleRaw = block.match(/<ArticleTitle>([\s\S]*?)<\/ArticleTitle>/)?.[1];
      if (!pmid || !titleRaw) continue;

      const title = decodeXmlEntities(titleRaw);
      const journal = decodeXmlEntities(
        block.match(/<Journal>[\s\S]*?<Title>([\s\S]*?)<\/Title>/)?.[1] ?? 'PubMed Indexed Journal'
      );
      const pubYear = block.match(/<PubDate>[\s\S]*?<Year>(\d{4})<\/Year>/)?.[1] ?? null;
      const doi = block.match(/<ArticleId IdType="doi">([^<]+)<\/ArticleId>/i)?.[1]?.trim() ?? null;
      const pubTypes = Array.from(
        block.matchAll(/<PublicationType[^>]*>([\s\S]*?)<\/PublicationType>/g)
      )
        .map((m) => decodeXmlEntities(m[1]))
        .filter(Boolean);
      const authors = Array.from(
        block.matchAll(/<Author[^>]*>([\s\S]*?)<\/Author>/g)
      )
        .map((m) => {
          const fore = decodeXmlEntities(m[1].match(/<ForeName>([\s\S]*?)<\/ForeName>/)?.[1] ?? '');
          const last = decodeXmlEntities(m[1].match(/<LastName>([\s\S]*?)<\/LastName>/)?.[1] ?? '');
          const coll = decodeXmlEntities(m[1].match(/<CollectiveName>([\s\S]*?)<\/CollectiveName>/)?.[1] ?? '');
          return [fore, last].filter(Boolean).join(' ').trim() || coll;
        })
        .filter(Boolean)
        .slice(0, 8);

      const abstractParts = Array.from(
        block.matchAll(/<AbstractText[^>]*>([\s\S]*?)<\/AbstractText>/g)
      ).map((m) => decodeXmlEntities(m[1]));
      const abstractText = abstractParts.join(' ').trim().slice(0, 850);

      const url = `https://pubmed.ncbi.nlm.nih.gov/${pmid}/`;
      if (!isValidPublicHttpUrl(url)) continue;

      candidates.push({
        id: '',
        channel: 'PubMed',
        doi,
        ...(authors.length > 0 ? { authors } : {}),
        ...(pubTypes.length > 0 ? { publicationType: pubTypes.join(', '), workType: pubTypes[0] } : {}),
        hasAbstract: abstractText.length >= 60,
        originalTitle: title,
        url,
        domain: 'pubmed.ncbi.nlm.nih.gov',
        categoryHint: 'Academic & Scientific',
        publicationDate: pubYear,
        publisher: `${journal} (PubMed PMID:${pmid})`,
        extractedText: [
          `Peer-reviewed biomedical publication in ${journal}${pubYear ? ` (${pubYear})` : ''}, PubMed PMID ${pmid}.`,
          abstractText ? `Abstract: ${abstractText}` : '',
        ]
          .filter(Boolean)
          .join(' '),
      });
    }

    const result: InstitutionalFetchResult = {
      candidates,
      status: {
        channel: 'PubMed',
        status: candidates.length > 0 ? 'ok' : 'empty',
        retrievedCount: candidates.length,
      },
    };
    if (candidates.length > 0) institutionalCache.set(cacheKey, result);
    return result;
  } catch {
    return {
      candidates: [],
      status: {
        channel: 'PubMed',
        status: 'unavailable',
        retrievedCount: 0,
        note: 'Failed to parse PubMed XML',
      },
    };
  }
}

/**
 * 3. DOAJ Open-Access Articles API
 * Docs: https://doaj.org/api/docs
 * Auth: None required | Metadata License: CC0 1.0
 */
export async function fetchDoajArticles(query: string): Promise<InstitutionalFetchResult> {
  const cacheKey = `doaj:${query.toLowerCase()}`;
  const cached = institutionalCache.get(cacheKey);
  if (cached) return cached;

  const url = `https://doaj.org/api/search/articles/${encodeURIComponent(query)}?pageSize=5`;
  const { bodyText, status } = await safeFetch(url, 6500);
  if (bodyText === null) {
    return {
      candidates: [],
      status: {
        channel: 'DOAJ',
        status,
        retrievedCount: 0,
        note: `DOAJ API returned ${status}`,
      },
    };
  }

  try {
    const json = JSON.parse(bodyText) as {
      results?: Array<{
        id?: string;
        bibjson?: {
          title?: string;
          year?: string;
          abstract?: string;
          journal?: { title?: string };
          identifier?: Array<{ type?: string; id?: string }>;
          link?: Array<{ type?: string; url?: string }>;
        };
      }>;
    };

    const candidates: RawRetrievedCandidate[] = [];
    for (const item of json.results ?? []) {
      const bib = item.bibjson;
      if (!bib?.title) continue;
      const doiObj = bib.identifier?.find((id) => id.type?.toLowerCase() === 'doi');
      const doi = doiObj?.id?.trim() ?? null;
      const fulltextUrl = bib.link?.find((l) => l.url && isValidPublicHttpUrl(l.url))?.url;
      const targetUrl =
        (doi ? `https://doi.org/${doi.replace(/^https?:\/\/(dx\.)?doi\.org\//i, '')}` : '') ||
        fulltextUrl ||
        (item.id ? `https://doaj.org/article/${item.id}` : '');

      if (!targetUrl || !isValidPublicHttpUrl(targetUrl)) continue;

      const cleanAbs = (bib.abstract ?? '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
      const journal = bib.journal?.title || 'DOAJ Open Access Journal';
      const pubYear = bib.year && /^\d{4}$/.test(bib.year) ? bib.year : null;

      candidates.push({
        id: '',
        channel: 'DOAJ',
        doi,
        hasAbstract: cleanAbs.length >= 60,
        originalTitle: bib.title.trim(),
        url: targetUrl,
        domain: extractDomain(targetUrl, 'doaj.org'),
        categoryHint: 'Academic & Scientific',
        publicationDate: pubYear,
        publisher: `${journal} (DOAJ Open Access)`,
        extractedText: [
          `Open-access peer-reviewed article in ${journal}${pubYear ? ` (${pubYear})` : ''}.`,
          cleanAbs ? `Abstract: ${cleanAbs.slice(0, 750)}` : '',
        ]
          .filter(Boolean)
          .join(' '),
      });
    }

    const result: InstitutionalFetchResult = {
      candidates,
      status: {
        channel: 'DOAJ',
        status: candidates.length > 0 ? 'ok' : 'empty',
        retrievedCount: candidates.length,
      },
    };
    if (candidates.length > 0) institutionalCache.set(cacheKey, result);
    return result;
  } catch {
    return {
      candidates: [],
      status: {
        channel: 'DOAJ',
        status: 'unavailable',
        retrievedCount: 0,
        note: 'Failed to parse DOAJ API response',
      },
    };
  }
}

/**
 * 4. Targeted Institutional RSS (Bangladesh .gov.bd & International Agencies)
 * Uses public Google News RSS site-scoped queries without scraping arbitrary/untrusted hosts directly.
 */
export async function fetchScopedInstitutionalRss(
  rssQuery: string,
  channel: 'BD Government RSS' | 'International Org RSS',
  domainValidator: (domain: string) => boolean
): Promise<InstitutionalFetchResult> {
  const cacheKey = `${channel}:${rssQuery.toLowerCase()}`;
  const cached = institutionalCache.get(cacheKey);
  if (cached) return cached;

  const url = `https://news.google.com/rss/search?q=${encodeURIComponent(
    rssQuery
  )}&hl=en-US&gl=BD&ceid=BD:en`;

  const { bodyText, status } = await safeFetch(url, 5500);
  if (bodyText === null) {
    return {
      candidates: [],
      status: {
        channel,
        status,
        retrievedCount: 0,
        note: `${channel} feed returned ${status}`,
      },
    };
  }

  try {
    const xml = bodyText;
    const itemMatches = xml.match(/<item>[\s\S]*?<\/item>/g) ?? [];
    const candidates: RawRetrievedCandidate[] = [];

    for (const block of itemMatches.slice(0, 8)) {
      const titleMatch = block.match(/<title>([\s\S]*?)<\/title>/);
      const linkMatch = block.match(/<link>([\s\S]*?)<\/link>/);
      const pubDateMatch = block.match(/<pubDate>([\s\S]*?)<\/pubDate>/);
      const sourceMatch = block.match(/<source[^>]*url="([^"]*)"[^>]*>([\s\S]*?)<\/source>/);
      const descMatch = block.match(/<description>([\s\S]*?)<\/description>/);

      const rawTitle = titleMatch ? decodeXmlEntities(titleMatch[1]) : '';
      const rawLink = linkMatch ? linkMatch[1].trim() : '';
      if (!rawTitle || !rawLink || !isValidPublicHttpUrl(rawLink)) continue;

      const publisherUrl = sourceMatch?.[1] || rawLink;
      const publisherDomain = extractDomain(publisherUrl, 'news.google.com');
      if (!domainValidator(publisherDomain)) continue;

      const publisherName = sourceMatch ? decodeXmlEntities(sourceMatch[2]) : publisherDomain;
      const pubDateRaw = pubDateMatch ? pubDateMatch[1].trim() : null;
      let formattedDate: string | null = null;
      if (pubDateRaw) {
        const parsedDate = new Date(pubDateRaw);
        if (!Number.isNaN(parsedDate.getTime())) {
          formattedDate = parsedDate.toISOString().slice(0, 10);
        }
      }
      const desc = descMatch ? decodeXmlEntities(descMatch[1]).slice(0, 420) : '';

      candidates.push({
        id: '',
        channel,
        hasAbstract: desc.length >= 60,
        originalTitle: rawTitle,
        url: rawLink,
        domain: publisherDomain,
        categoryHint: inferSourceCategoryHint(publisherDomain, channel),
        publicationDate: formattedDate,
        publisher: publisherName,
        extractedText: `Institutional publication/update from ${publisherName} (${publisherDomain})${
          formattedDate ? ` on ${formattedDate}` : ''
        }. ${desc}`,
      });
    }

    const result: InstitutionalFetchResult = {
      candidates,
      status: {
        channel,
        status: candidates.length > 0 ? 'ok' : 'empty',
        retrievedCount: candidates.length,
      },
    };
    if (candidates.length > 0) institutionalCache.set(cacheKey, result);
    return result;
  } catch {
    return {
      candidates: [],
      status: {
        channel,
        status: 'unavailable',
        retrievedCount: 0,
        note: `Failed to parse ${channel} XML`,
      },
    };
  }
}

export async function runRoutedInstitutionalRetrieval(
  profile: QueryProfile,
  englishKeywords: string
): Promise<{
  candidates: RawRetrievedCandidate[];
  channelStatuses: InstitutionalChannelStatus[];
  routingPlan: InstitutionalRoutingPlan;
}> {
  const routingPlan = planInstitutionalRouting(profile, englishKeywords);
  const queryText = englishKeywords.trim() || profile.rawQuery;

  const tasks: Array<Promise<InstitutionalFetchResult>> = [];
  const skippedStatuses: InstitutionalChannelStatus[] = [];

  if (routingPlan.useWorldBankWds) {
    const countryHint =
      routingPlan.targetCountryIso3 === 'BGD' ? 'Bangladesh' : undefined;
    tasks.push(fetchWorldBankDocuments(queryText, countryHint));
  } else {
    skippedStatuses.push({
      channel: 'World Bank',
      status: 'skipped_by_intent',
      retrievedCount: 0,
    });
  }

  if (routingPlan.useWorldBankIndicators && routingPlan.matchedIndicatorCode) {
    tasks.push(
      fetchWorldBankIndicator(
        routingPlan.targetCountryIso3,
        routingPlan.matchedIndicatorCode
      )
    );
  }

  if (routingPlan.usePubMed) {
    tasks.push(fetchPubMedArticles(queryText));
  } else {
    skippedStatuses.push({
      channel: 'PubMed',
      status: 'skipped_by_intent',
      retrievedCount: 0,
    });
  }

  if (routingPlan.useDoaj) {
    tasks.push(fetchDoajArticles(queryText));
  } else {
    skippedStatuses.push({
      channel: 'DOAJ',
      status: 'skipped_by_intent',
      retrievedCount: 0,
    });
  }

  if (routingPlan.useBdGovRss) {
    tasks.push(
      fetchScopedInstitutionalRss(
        routingPlan.bdGovQuery,
        'BD Government RSS',
        (d) => d.endsWith('.gov.bd') || d === 'bb.org.bd' || d.endsWith('.bb.org.bd')
      )
    );
  } else {
    skippedStatuses.push({
      channel: 'BD Government RSS',
      status: 'skipped_by_intent',
      retrievedCount: 0,
    });
  }

  if (routingPlan.useIntlOrgRss) {
    tasks.push(
      fetchScopedInstitutionalRss(
        routingPlan.intlOrgQuery,
        'International Org RSS',
        (d) =>
          ['worldbank.org', 'who.int', 'un.org', 'unicef.org', 'unep.org', 'imf.org', 'adb.org', 'irena.org', 'iea.org', 'oecd.org']
            .some((org) => d === org || d.endsWith(`.${org}`))
      )
    );
  } else {
    skippedStatuses.push({
      channel: 'International Org RSS',
      status: 'skipped_by_intent',
      retrievedCount: 0,
    });
  }

  const settled = await Promise.all(tasks);
  const candidates = settled.flatMap((s) => s.candidates);
  const channelStatuses = [...settled.map((s) => s.status), ...skippedStatuses];

  return {
    candidates,
    channelStatuses,
    routingPlan,
  };
}
