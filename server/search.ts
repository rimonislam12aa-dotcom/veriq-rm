import { Type } from '@google/genai';
import {
  coalesceInFlight,
  normalizeQueryKey,
  SmartTtlCache,
} from './cache.js';
import {
  detectLanguage,
  GEMINI_SEARCH_MODEL,
  generateContentWithRetry,
  generateContentWithRetryMeta,
  getGeminiClient,
  parseGeminiJson,
} from './gemini.js';
import {
  runRoutedInstitutionalRetrieval,
  type InstitutionalChannelStatus,
} from './institutionalSources.js';
import {
  retrieveCorpusCandidates,
  type CorpusRetrievalOptions,
  type CorpusRetrievalStatus,
} from './corpusRetrieval.js';
import {
  buildAdaptiveCounterQuery,
  buildQueryProfile,
  classifyQueryIntent,
  deduplicateCandidates,
  extractDomain,
  inferSourceCategoryHint,
  isValidPublicHttpUrl,
  sanitizeCounterQueryForIntent,
  scoreCandidateRelevance,
  selectRelevantSources,
  verifyPublicationDateAgainstSource,
  type QueryIntent,
  type RawRetrievedCandidate,
  type RawRetrievedSource,
} from './searchQuality.js';
import { verifySourcesMetadataBatch } from './doiVerifier.js';
import { safeServerFetch, VERIQ_CRAWLER_USER_AGENT } from './robotsCompliance.js';
import { generateUuidV7 } from './services/idGenerator.js';
import {
  buildConversationContextBlock,
  hashConversationContext,
  resolveContextualRetrievalQuery,
} from './services/conversationContext.js';
import type {
  ConversationTurnContext,
  Language,
  SearchSourceItem,
  SourceCategory,
  WebSearchResponse,
} from '../src/types/veriq.js';

export type { RawRetrievedSource } from './searchQuality.js';
export { isValidPublicHttpUrl } from './searchQuality.js';

export interface GroundedSearchBundle {
  searchQueriesExecuted: string[];
  retrievalChannelsUsed: string[];
  sources: RawRetrievedSource[];
  institutionalStatus?: InstitutionalChannelStatus[];
  corpusStatus?: CorpusRetrievalStatus;
  qualitySummary?: {
    primaryIntent: QueryIntent;
    rawCandidatesCount: number;
    duplicatesRemovedCount: number;
    rejectedCount: number;
  };
}

interface SearchQueryPlan {
  primaryAcademicQuery: string;
  counterAcademicQuery: string;
  newsQueryEn: string;
  newsQueryBn: string;
  wikiQueryEn: string;
  wikiQueryBn: string;
}

const queryPlanCache = new SmartTtlCache<SearchQueryPlan>(120, 60 * 60 * 1000);
const searchBundleCache = new SmartTtlCache<GroundedSearchBundle>(100, 30 * 60 * 1000);
const searchResponseCache = new SmartTtlCache<WebSearchResponse>(80, 20 * 60 * 1000);

const USER_AGENT = 'VERIQ-Evidence-Platform/1.0';

const ENGLISH_STOPWORDS = new Set([
  'a', 'an', 'and', 'are', 'as', 'at', 'be', 'been', 'by', 'can', 'could',
  'did', 'do', 'does', 'for', 'from', 'had', 'has', 'have', 'how', 'in',
  'into', 'is', 'it', 'its', 'may', 'more', 'most', 'not', 'of', 'on', 'or',
  'our', 'she', 'should', 'so', 'some', 'such', 'than', 'that', 'the',
  'their', 'them', 'then', 'there', 'these', 'they', 'this', 'those', 'to',
  'was', 'we', 'were', 'what', 'when', 'where', 'which', 'who', 'why', 'will',
  'with', 'would', 'always', 'ever', 'really', 'actually',
]);

function extractLocalEnglishKeywords(query: string, maxTerms = 7): string {
  const cleaned = query
    .replace(/[^\p{L}\p{N}\s-]/gu, ' ')
    .split(/\s+/)
    .map((w) => w.trim())
    .filter((w) => w.length > 1 && !ENGLISH_STOPWORDS.has(w.toLowerCase()));
  if (cleaned.length === 0) return query.trim();
  return cleaned.slice(0, maxTerms).join(' ');
}

async function safeFetchText(url: string, timeoutMs = 4500): Promise<string | null> {
  const res = await safeServerFetch(url, {
    timeoutMs,
    maxBytes: 2 * 1024 * 1024,
    enforceRobots: true,
    headers: { 'User-Agent': VERIQ_CRAWLER_USER_AGENT || USER_AGENT },
  });
  if (!res.ok || res.blockedReason) return null;
  return res.bodyText;
}

function reconstructOpenAlexAbstract(inverted?: Record<string, number[]> | null): string {
  if (!inverted || typeof inverted !== 'object') return '';
  const words: Array<{ pos: number; word: string }> = [];
  for (const [word, positions] of Object.entries(inverted)) {
    if (!Array.isArray(positions)) continue;
    for (const pos of positions) {
      if (typeof pos === 'number') {
        words.push({ pos, word });
      }
    }
  }
  words.sort((a, b) => a.pos - b.pos);
  return words
    .map((w) => w.word)
    .join(' ')
    .slice(0, 900);
}

export async function searchOpenAlex(query: string, limit = 6): Promise<RawRetrievedCandidate[]> {
  const url = `https://api.openalex.org/works?search=${encodeURIComponent(
    query
  )}&per-page=${limit}&sort=relevance_score:desc`;
  const bodyText = await safeFetchText(url, 5000);
  if (bodyText === null) return [];
  try {
    const data = JSON.parse(bodyText) as {
      results?: Array<{
        id?: string;
        doi?: string;
        title?: string;
        publication_year?: number;
        cited_by_count?: number;
        is_retracted?: boolean;
        type?: string;
        authorships?: Array<{ author?: { display_name?: string } }>;
        abstract_inverted_index?: Record<string, number[]>;
        primary_location?: {
          landing_page_url?: string;
          source?: { display_name?: string; type?: string };
        };
      }>;
    };

    const items: RawRetrievedCandidate[] = [];
    for (const work of data.results ?? []) {
      const targetUrl = work.doi || work.primary_location?.landing_page_url || work.id;
      if (!targetUrl || !isValidPublicHttpUrl(targetUrl) || !work.title) continue;
      const abstractText = reconstructOpenAlexAbstract(work.abstract_inverted_index);
      const journal = work.primary_location?.source?.display_name || 'Academic Journal';
      const authors = (work.authorships ?? [])
        .map((a) => a.author?.display_name?.trim() || '')
        .filter(Boolean)
        .slice(0, 8);
      const citations =
        typeof work.cited_by_count === 'number' ? `Cited by ${work.cited_by_count}` : '';
      items.push({
        id: '',
        channel: 'OpenAlex',
        doi: work.doi ?? null,
        ...(authors.length > 0 ? { authors } : {}),
        ...(work.type ? { publicationType: work.type } : {}),
        hasAbstract: Boolean(abstractText),
        citationCount: work.cited_by_count,
        isRetracted: Boolean(work.is_retracted),
        workType: work.type,
        originalTitle: work.title.trim(),
        url: targetUrl,
        domain: extractDomain(targetUrl, 'openalex.org'),
        categoryHint: 'Academic & Scientific',
        publicationDate: work.publication_year ? String(work.publication_year) : null,
        publisher: journal,
        extractedText: [
          `Peer-reviewed / academic work published in ${journal}${
            work.publication_year ? ` (${work.publication_year})` : ''
          }${citations ? `, ${citations}` : ''}.`,
          abstractText ? `Abstract: ${abstractText}` : '',
        ]
          .filter(Boolean)
          .join(' '),
      });
    }
    return items;
  } catch {
    return [];
  }
}

export async function searchCrossRef(query: string, limit = 5): Promise<RawRetrievedCandidate[]> {
  const url = `https://api.crossref.org/works?query=${encodeURIComponent(
    query
  )}&rows=${limit}&sort=relevance&order=desc`;
  const bodyText = await safeFetchText(url, 5000);
  if (bodyText === null) return [];
  try {
    const data = JSON.parse(bodyText) as {
      message?: {
        items?: Array<{
          DOI?: string;
          URL?: string;
          type?: string;
          title?: string[];
          publisher?: string;
          'container-title'?: string[];
          author?: Array<{ given?: string; family?: string; name?: string }>;
          published?: { 'date-parts'?: number[][] };
          abstract?: string;
        }>;
      };
    };

    const items: RawRetrievedCandidate[] = [];
    for (const work of data.message?.items ?? []) {
      const targetUrl = work.URL || (work.DOI ? `https://doi.org/${work.DOI}` : '');
      const title = work.title?.[0];
      if (!targetUrl || !isValidPublicHttpUrl(targetUrl) || !title) continue;
      const dateParts = work.published?.['date-parts']?.[0];
      const pubDate = dateParts ? dateParts.join('-') : null;
      const venue = work['container-title']?.[0] || work.publisher || 'CrossRef Scholarly Index';
      const authors = (work.author ?? [])
        .map((a) => [a.given, a.family].filter(Boolean).join(' ').trim() || a.name?.trim() || '')
        .filter(Boolean)
        .slice(0, 8);
      const cleanAbstract = (work.abstract || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
      items.push({
        id: '',
        channel: 'CrossRef',
        doi: work.DOI ?? null,
        ...(authors.length > 0 ? { authors } : {}),
        ...(work.type ? { publicationType: work.type } : {}),
        hasAbstract: Boolean(cleanAbstract),
        workType: work.type,
        originalTitle: title.trim(),
        url: targetUrl,
        domain: extractDomain(targetUrl, 'doi.org'),
        categoryHint: 'Academic & Scientific',
        publicationDate: pubDate,
        publisher: venue,
        extractedText: [
          `Scholarly publication in ${venue}${pubDate ? ` (${pubDate})` : ''}.`,
          cleanAbstract ? `Summary: ${cleanAbstract.slice(0, 650)}` : '',
        ]
          .filter(Boolean)
          .join(' '),
      });
    }
    return items;
  } catch {
    return [];
  }
}

function decodeXmlEntities(text: string): string {
  return text
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export async function searchGoogleNewsRss(
  query: string,
  lang: 'en' | 'bn',
  limit = 6,
  region: 'BD' | 'US' = lang === 'bn' ? 'BD' : 'US'
): Promise<RawRetrievedCandidate[]> {
  let params: string;
  if (lang === 'bn') {
    params = `q=${encodeURIComponent(query)}&hl=bn&gl=BD&ceid=BD:bn`;
  } else if (region === 'BD') {
    params = `q=${encodeURIComponent(query)}&hl=en-US&gl=BD&ceid=BD:en`;
  } else {
    params = `q=${encodeURIComponent(query)}&hl=en-US&gl=US&ceid=US:en`;
  }

  const url = `https://news.google.com/rss/search?${params}`;
  const xml = await safeFetchText(url, 5000);
  if (xml === null) return [];

  try {
    const itemMatches = xml.match(/<item>[\s\S]*?<\/item>/g) ?? [];
    const results: RawRetrievedCandidate[] = [];

    for (const block of itemMatches.slice(0, limit)) {
      const titleMatch = block.match(/<title>([\s\S]*?)<\/title>/);
      const linkMatch = block.match(/<link>([\s\S]*?)<\/link>/);
      const pubDateMatch = block.match(/<pubDate>([\s\S]*?)<\/pubDate>/);
      const sourceMatch = block.match(/<source[^>]*url="([^"]*)"[^>]*>([\s\S]*?)<\/source>/);
      const descMatch = block.match(/<description>([\s\S]*?)<\/description>/);

      const rawTitle = titleMatch ? decodeXmlEntities(titleMatch[1]) : '';
      const rawLink = linkMatch ? linkMatch[1].trim() : '';
      if (!rawTitle || !rawLink || !isValidPublicHttpUrl(rawLink)) continue;

      const publisherName = sourceMatch ? decodeXmlEntities(sourceMatch[2]) : 'News Report';
      const publisherUrl = sourceMatch?.[1] || rawLink;
      const pubDateRaw = pubDateMatch ? pubDateMatch[1].trim() : null;
      let formattedDate: string | null = null;
      if (pubDateRaw) {
        const parsedDate = new Date(pubDateRaw);
        if (!Number.isNaN(parsedDate.getTime())) {
          formattedDate = parsedDate.toISOString().slice(0, 10);
        }
      }
      const desc = descMatch ? decodeXmlEntities(descMatch[1]).slice(0, 400) : '';

      const publisherDomain = extractDomain(publisherUrl, 'news.google.com');
      results.push({
        id: '',
        channel: 'Google News RSS',
        hasAbstract: desc.length >= 60,
        originalTitle: rawTitle,
        url: rawLink,
        domain: publisherDomain,
        categoryHint: inferSourceCategoryHint(publisherDomain, 'Google News RSS'),
        publicationDate: formattedDate,
        publisher: publisherName,
        extractedText: `Reported by ${publisherName}${
          formattedDate ? ` on ${formattedDate}` : ''
        }. ${desc}`,
      });
    }

    return results;
  } catch {
    return [];
  }
}

export async function searchWikipedia(
  query: string,
  lang: 'en' | 'bn',
  limit = 3
): Promise<RawRetrievedCandidate[]> {
  const host = lang === 'bn' ? 'bn.wikipedia.org' : 'en.wikipedia.org';
  const url = `https://${host}/w/api.php?action=query&generator=search&gsrsearch=${encodeURIComponent(
    query
  )}&gsrlimit=${limit}&prop=extracts|info&exintro=1&explaintext=1&exchars=750&inprop=url&format=json`;
  const bodyText = await safeFetchText(url, 4500);
  if (bodyText === null) return [];

  try {
    const data = JSON.parse(bodyText) as {
      query?: {
        pages?: Record<
          string,
          {
            title?: string;
            fullurl?: string;
            extract?: string;
            touched?: string;
          }
        >;
      };
    };

    const pages = Object.values(data.query?.pages ?? {});
    const results: RawRetrievedCandidate[] = [];
    for (const p of pages) {
      if (!p.title || !p.fullurl || !isValidPublicHttpUrl(p.fullurl)) continue;
      const extract = p.extract ? p.extract.trim() : p.title;
      results.push({
        id: '',
        channel: 'Wikipedia',
        hasAbstract: extract.length >= 80,
        originalTitle: `${p.title} — Wikipedia (${lang.toUpperCase()})`,
        url: p.fullurl,
        domain: host,
        categoryHint: 'Other Web Source',
        publicationDate: p.touched ? p.touched.slice(0, 10) : null,
        publisher: `Wikipedia (${lang.toUpperCase()})`,
        extractedText: extract,
      });
    }
    return results;
  } catch {
    return [];
  }
}

async function planSearchQueries(
  query: string,
  language: Language
): Promise<SearchQueryPlan> {
  const cacheKey = `${language}:${normalizeQueryKey(query)}`;
  const cached = queryPlanCache.get(cacheKey);
  if (cached) return cached;

  // Optimization: For English queries, build targeted & intent-adaptive keywords locally with 0 Gemini API calls
  if (language === 'en') {
    const baseKeywords = extractLocalEnglishKeywords(query, 7);
    const shortKeywords = extractLocalEnglishKeywords(query, 4);
    const intentInfo = classifyQueryIntent(query, baseKeywords);
    const isNaturalQuestion =
      /^\s*(why|how|what|who|when|where|which)\b/i.test(query) || /\?\s*$/.test(query);
    const cleanQuestion = query.replace(/[?!.]+$/g, '').trim();
    const wikiQueryEn =
      isNaturalQuestion && cleanQuestion.length > 0 && cleanQuestion.length <= 90
        ? cleanQuestion
        : shortKeywords;
    const plan: SearchQueryPlan = {
      primaryAcademicQuery: baseKeywords,
      counterAcademicQuery: buildAdaptiveCounterQuery(
        shortKeywords,
        intentInfo.primaryIntent,
        intentInfo.secondaryIntents
      ),
      newsQueryEn: baseKeywords,
      newsQueryBn: shortKeywords,
      wikiQueryEn,
      wikiQueryBn: shortKeywords,
    };
    queryPlanCache.set(cacheKey, plan);
    return plan;
  }

  // For Bangla queries, use the lighter high-RPM search model once & cache for 60 minutes
  const res = await generateContentWithRetry({
    model: GEMINI_SEARCH_MODEL,
    contents: `Given this Bangla question/claim: "${query}"
Generate concise keyword strings (no full sentences) for academic & news databases:
1. primaryAcademicQuery: English academic keywords for OpenAlex/CrossRef.
2. counterAcademicQuery: English keywords for relevant counter-evidence, challenges, limitations, risks, or implementation gaps suited to the topic.
3. newsQueryEn: English keywords for news search.
4. newsQueryBn: concise Bangla keywords for BD news search.
5. wikiQueryEn: 2-4 English keywords for Wikipedia.
6. wikiQueryBn: 2-4 Bangla keywords for Bangla Wikipedia.`,
    config: {
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          primaryAcademicQuery: { type: Type.STRING },
          counterAcademicQuery: { type: Type.STRING },
          newsQueryEn: { type: Type.STRING },
          newsQueryBn: { type: Type.STRING },
          wikiQueryEn: { type: Type.STRING },
          wikiQueryBn: { type: Type.STRING },
        },
        required: [
          'primaryAcademicQuery',
          'counterAcademicQuery',
          'newsQueryEn',
          'newsQueryBn',
          'wikiQueryEn',
          'wikiQueryBn',
        ],
      },
    },
  });

  const parsed = parseGeminiJson<Partial<SearchQueryPlan>>(res.text);
  const primaryAcademic = parsed.primaryAcademicQuery || query;
  const intentInfo = classifyQueryIntent(query, primaryAcademic);
  const adaptiveCounter = sanitizeCounterQueryForIntent(
    parsed.counterAcademicQuery,
    primaryAcademic,
    intentInfo.primaryIntent,
    intentInfo.secondaryIntents
  );

  const plan: SearchQueryPlan = {
    primaryAcademicQuery: primaryAcademic,
    counterAcademicQuery: adaptiveCounter,
    newsQueryEn: parsed.newsQueryEn || primaryAcademic,
    newsQueryBn: parsed.newsQueryBn || query,
    wikiQueryEn: parsed.wikiQueryEn || primaryAcademic,
    wikiQueryBn: parsed.wikiQueryBn || query,
  };
  queryPlanCache.set(cacheKey, plan);
  return plan;
}

async function tryGeminiGoogleSearchIfEnabled(
  query: string
): Promise<{ queries: string[]; sources: RawRetrievedCandidate[]; text: string } | null> {
  // Only invoke Gemini Google Search Grounding when explicitly enabled via env flag,
  // avoiding unnecessary 429 quota consumption on standard free-tier keys.
  if (process.env.ENABLE_GEMINI_GROUNDING !== 'true') {
    return null;
  }
  try {
    const ai = getGeminiClient();
    const res = await ai.models.generateContent({
      model: GEMINI_SEARCH_MODEL,
      contents: `Search the web for authoritative sources on: "${query}". Summarize key findings.`,
      config: {
        tools: [{ googleSearch: {} }],
      },
    });
    const metadata = (
      res as { candidates?: Array<{ groundingMetadata?: Record<string, unknown> }> }
    )?.candidates?.[0]?.groundingMetadata;
    const rawChunks = Array.isArray(metadata?.groundingChunks)
      ? (metadata.groundingChunks as Array<{ web?: { uri?: string; title?: string } }>)
      : [];
    const queries = Array.isArray(metadata?.webSearchQueries)
      ? (metadata.webSearchQueries as string[])
      : [];

    const sources: RawRetrievedCandidate[] = [];
    for (const ch of rawChunks) {
      const uri = ch?.web?.uri;
      const title = ch?.web?.title;
      if (typeof uri === 'string' && isValidPublicHttpUrl(uri)) {
        sources.push({
          id: '',
          channel: 'Google Search Grounding',
          hasAbstract: Boolean(res.text && res.text.length > 60),
          originalTitle: title || extractDomain(uri),
          url: uri,
          domain: extractDomain(uri, title),
          categoryHint: 'Other Web Source',
          publicationDate: null,
          extractedText: res.text?.slice(0, 600) || '',
        });
      }
    }
    return { queries, sources, text: res.text ?? '' };
  } catch {
    return null;
  }
}

export async function runDualGroundedSearch(
  query: string,
  language: Language,
  options?: {
    forceRefresh?: boolean;
    corpusOptions?: CorpusRetrievalOptions;
  }
): Promise<GroundedSearchBundle> {
  const hasCustomCorpusOptions = Boolean(
    options?.corpusOptions?.sqlitePath ||
      options?.corpusOptions?.postgresAdapter ||
      options?.corpusOptions?.backend ||
      options?.corpusOptions?.env
  );
  const bundleKey = `${language}:${normalizeQueryKey(query)}`;
  if (!options?.forceRefresh && !hasCustomCorpusOptions) {
    const cachedBundle = searchBundleCache.get(bundleKey);
    if (cachedBundle) {
      return cachedBundle;
    }
  } else if (options?.forceRefresh) {
    searchBundleCache.delete(bundleKey);
  }

  const executeRetrieval = async (): Promise<GroundedSearchBundle> => {
    const plan = await planSearchQueries(query, language);
    const queryProfile = buildQueryProfile(query, language, [
      plan.primaryAcademicQuery,
      plan.newsQueryEn,
      plan.newsQueryBn,
      plan.wikiQueryEn,
      plan.wikiQueryBn,
    ]);
    const enNewsRegion: 'BD' | 'US' = queryProfile.regionHints.includes('BD') ? 'BD' : 'US';

    const corpusSupplemental = [
      plan.primaryAcademicQuery,
      plan.newsQueryEn,
      plan.newsQueryBn,
    ].filter(Boolean);

    const [
      openAlexPrimary,
      openAlexCounter,
      crossRefPrimary,
      newsEn,
      newsBn,
      wikiEn,
      wikiBn,
      institutionalRes,
      geminiGrounded,
      corpusRes,
    ] = await Promise.all([
      searchOpenAlex(plan.primaryAcademicQuery, 6),
      searchOpenAlex(plan.counterAcademicQuery, 4),
      searchCrossRef(plan.primaryAcademicQuery, 5),
      searchGoogleNewsRss(plan.newsQueryEn, 'en', 6, enNewsRegion),
      searchGoogleNewsRss(plan.newsQueryBn, 'bn', language === 'bn' ? 6 : 3, 'BD'),
      searchWikipedia(plan.wikiQueryEn, 'en', 3),
      searchWikipedia(plan.wikiQueryBn, 'bn', language === 'bn' ? 3 : 2),
      runRoutedInstitutionalRetrieval(queryProfile, plan.primaryAcademicQuery),
      tryGeminiGoogleSearchIfEnabled(query),
      retrieveCorpusCandidates(query, {
        ...options?.corpusOptions,
        limit: options?.corpusOptions?.limit ?? 6,
        supplementalQueries: options?.corpusOptions?.supplementalQueries ?? corpusSupplemental,
      }).catch(() => ({
        candidates: [] as RawRetrievedCandidate[],
        status: {
          backend: (options?.corpusOptions?.backend ?? 'postgres') as 'sqlite' | 'postgres',
          available: false,
          retrievedCount: 0,
          reason: 'corpus_retrieval_error',
        },
      })),
    ]);

    const rawCandidates: RawRetrievedCandidate[] = [
      ...(geminiGrounded?.sources ?? []),
      ...institutionalRes.candidates,
      ...openAlexPrimary,
      ...openAlexCounter,
      ...crossRefPrimary,
      ...newsBn,
      ...newsEn,
      ...wikiBn,
      ...wikiEn,
      ...corpusRes.candidates,
    ];

    // Deduplicate first, identify accepted DOI-bearing candidates, verify against Crossref, then finalize selection
    const { unique: dedupedCandidates } = deduplicateCandidates(rawCandidates);
    const relevantDoiUrls = new Set(
      dedupedCandidates
        .filter((c) => Boolean(c.doi) && scoreCandidateRelevance(c, queryProfile).accepted)
        .slice(0, 6)
        .map((c) => c.url)
    );
    const verifiedCandidates = await Promise.all(
      dedupedCandidates.map(async (c) => {
        if (!relevantDoiUrls.has(c.url)) return c;
        const [verified] = await verifySourcesMetadataBatch([c], { maxLookups: 1 });
        return verified;
      })
    );

    const selection = selectRelevantSources(verifiedCandidates, queryProfile, {
      maxSources: 10,
    });

    const queriesExecuted = Array.from(
      new Set([
        ...(geminiGrounded?.queries ?? []),
        plan.primaryAcademicQuery,
        plan.counterAcademicQuery,
        plan.newsQueryEn,
        plan.newsQueryBn,
        ...(institutionalRes.routingPlan.useBdGovRss ? [institutionalRes.routingPlan.bdGovQuery] : []),
        ...(institutionalRes.routingPlan.useIntlOrgRss ? [institutionalRes.routingPlan.intlOrgQuery] : []),
      ])
    ).filter(Boolean);

    const bundle: GroundedSearchBundle = {
      searchQueriesExecuted: queriesExecuted,
      retrievalChannelsUsed: selection.contributingChannels,
      sources: selection.selected,
      institutionalStatus: institutionalRes.channelStatuses,
      corpusStatus: corpusRes.status,
      qualitySummary: {
        primaryIntent: queryProfile.primaryIntent,
        rawCandidatesCount: rawCandidates.length,
        duplicatesRemovedCount: selection.duplicatesRemovedCount,
        rejectedCount: selection.rejectedCount,
      },
    };

    if (bundle.sources.length > 0 && !hasCustomCorpusOptions) {
      searchBundleCache.set(bundleKey, bundle);
    }
    return bundle;
  };

  if (hasCustomCorpusOptions) {
    return executeRetrieval();
  }
  return coalesceInFlight(`bundle:${bundleKey}`, executeRetrieval);
}

export interface SearchExecutionResult {
  data: WebSearchResponse;
  cacheHit: boolean;
  ageSeconds: number;
  ttlRemainingSeconds: number;
  modelUsed: string;
  usedFallback: boolean;
}

export async function runIntelligentWebSearchWithMeta(
  query: string,
  requestedLanguage?: Language,
  options?: { forceRefresh?: boolean; conversationContext?: ConversationTurnContext[] }
): Promise<SearchExecutionResult> {
  const detectedLanguage = detectLanguage(query);
  const responseLanguage = requestedLanguage ?? detectedLanguage;
  const contextHash = hashConversationContext(options?.conversationContext);
  const cacheKey = contextHash
    ? `${responseLanguage}:${normalizeQueryKey(query)}:ctx:${contextHash}`
    : `${responseLanguage}:${normalizeQueryKey(query)}`;

  if (!options?.forceRefresh) {
    const cachedMeta = searchResponseCache.getWithMeta(cacheKey);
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
  } else {
    searchResponseCache.delete(cacheKey);
  }

  return coalesceInFlight(`search:${cacheKey}`, async () => {
    const retrievalQuery = resolveContextualRetrievalQuery(
      query,
      options?.conversationContext
    );
    const contextBlock = buildConversationContextBlock(options?.conversationContext);
    const bundle = await runDualGroundedSearch(retrievalQuery, detectedLanguage, options);

    const sourceListText = bundle.sources
      .map((s) => {
        const originTag = s.corpusMetadata?.isInternalCorpus
          ? ` | Origin: Internal Crawler Corpus (Indexed Document${
              s.corpusMetadata.fetchedAt ? `, Crawled: ${s.corpusMetadata.fetchedAt}` : ''
            } — NOT a publication date)`
          : ' | Origin: Live External Search';
        return `[${s.id}] Title: "${s.originalTitle}" | Publisher: ${s.publisher ?? s.domain} | Domain: ${s.domain}${originTag} | Publication Date: ${
          s.publicationDate ?? 'Not specified'
        } | URL: ${s.url}\nExtracted Content: ${s.extractedText.slice(0, 360)}`;
      })
      .join('\n\n');

    const langLabel = responseLanguage === 'bn' ? 'Bangla (বাংলা)' : 'English';

    // Dedicated lighter search-synthesis model (separate quota bucket from investigation model)
    const execRes = await generateContentWithRetryMeta({
      model: GEMINI_SEARCH_MODEL,
      contents: `You are VERIQ, an independent AI Information & Search Platform.
User Query: "${query}"
Target Output Language: ${langLabel}
${contextBlock ? `\n${contextBlock}\n` : ''}
RETRIEVED SOURCES (Channels: ${bundle.retrievalChannelsUsed.join(', ') || 'None'}):
${sourceListText || 'NO SOURCES RETRIEVED.'}

Task:
1. Write a clear, concise, objective overview answering the query in ${langLabel}, grounded strictly in the retrieved sources above. Prioritize sources that directly address the user's question over tangential matches; if few or no relevant sources were retrieved, state that honestly. Distinguish internal indexed crawler-corpus documents from live external search results.
2. Provide 3-5 factual key takeaways in ${langLabel}.
3. For each verified source ID from [${bundle.sources.map((s) => s.id).join(', ')}], classify its category, preserve or refine publicationDate ONLY if explicitly stated in the source metadata/content (NEVER convert crawl/indexed timestamps into publication dates), write a concise snippet of what it reports in ${langLabel}, and a short relevanceNote in ${langLabel} (note if it is from the internal crawler corpus).
CRITICAL: Do NOT invent new source IDs or modify original titles/URLs.`,
      config: {
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            overview: { type: Type.STRING },
            keyTakeaways: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
            },
            sourceAnnotations: {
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
                  snippet: { type: Type.STRING },
                  relevanceNote: { type: Type.STRING },
                },
                required: ['sourceId', 'category', 'snippet', 'relevanceNote'],
              },
            },
          },
          required: ['overview', 'keyTakeaways', 'sourceAnnotations'],
        },
      },
    });

    const structuredRes = execRes.response;
    const parsed = parseGeminiJson<{
      overview?: string;
      keyTakeaways?: string[];
      sourceAnnotations?: Array<{
        sourceId: string;
        category: SourceCategory;
        publicationDate?: string | null;
        snippet: string;
        relevanceNote: string;
      }>;
    }>(structuredRes.text);

    const annotationMap = new Map(
      (parsed.sourceAnnotations ?? []).map((a) => [a.sourceId, a])
    );

    const sources: SearchSourceItem[] = bundle.sources.map((raw) => {
      const ann = annotationMap.get(raw.id);
      return {
        id: raw.id,
        originalTitle: raw.originalTitle,
        url: raw.url,
        domain: raw.domain,
        category: ann?.category ?? raw.categoryHint,
        publicationDate: verifyPublicationDateAgainstSource(ann?.publicationDate, raw),
        snippet: ann?.snippet ?? raw.extractedText.slice(0, 260),
        relevanceNote: ann?.relevanceNote ?? '',
        ...(raw.publisher ? { publisher: raw.publisher } : {}),
        ...(raw.doi ? { doi: raw.doi } : {}),
        ...(raw.reliabilityTier ? { reliabilityTier: raw.reliabilityTier } : {}),
        ...(raw.verificationStatus ? { verificationStatus: raw.verificationStatus } : {}),
        ...(raw.contentAccessLevel ? { contentAccessLevel: raw.contentAccessLevel } : {}),
      };
    });

    const result: WebSearchResponse = {
      id: generateUuidV7(),
      query,
      detectedLanguage,
      responseLanguage,
      createdAt: new Date().toISOString(),
      searchQueriesExecuted: bundle.searchQueriesExecuted,
      overview: parsed.overview ?? '',
      keyTakeaways: parsed.keyTakeaways ?? [],
      sources,
    };

    searchResponseCache.set(cacheKey, result);
    return {
      data: result,
      cacheHit: false,
      ageSeconds: 0,
      ttlRemainingSeconds: 20 * 60,
      modelUsed: execRes.modelUsed,
      usedFallback: execRes.usedFallback,
    };
  });
}

export async function runIntelligentWebSearch(
  query: string,
  requestedLanguage?: Language
): Promise<WebSearchResponse> {
  const res = await runIntelligentWebSearchWithMeta(query, requestedLanguage);
  return res.data;
}
