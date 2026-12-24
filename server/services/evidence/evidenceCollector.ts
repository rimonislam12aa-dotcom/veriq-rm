import { retrieveCorpusCandidates, type CorpusRetrievalOptions } from '../../corpusRetrieval.js';
import { verifySourcesMetadataBatch } from '../../doiVerifier.js';
import {
  fetchDoajArticles,
  fetchPubMedArticles,
  fetchScopedInstitutionalRss,
  fetchWorldBankDocuments,
  fetchWorldBankIndicator,
  matchWorldBankIndicator,
  type InstitutionalFetchResult,
} from '../../institutionalSources.js';
import { redactSensitiveText } from '../../redaction.js';
import {
  searchCrossRef,
  searchGoogleNewsRss,
  searchOpenAlex,
  searchWikipedia,
} from '../../search.js';
import {
  buildQueryProfile,
  deduplicateCandidates,
  type RawRetrievedCandidate,
  type RetrievalChannel,
} from '../../searchQuality.js';
import type { Language } from '../../../src/types/veriq.js';
import type { ExtractedClaim, EvidenceProviderId, ProviderCollectionStatus } from './types.js';

export interface EvidenceProviderAdapters {
  openalex?: (query: string, limit?: number) => Promise<RawRetrievedCandidate[]>;
  crossref?: (query: string, limit?: number) => Promise<RawRetrievedCandidate[]>;
  worldBankDocuments?: (query: string, countryName?: string) => Promise<InstitutionalFetchResult>;
  worldBankIndicator?: (iso3: string, indicatorCode: string) => Promise<InstitutionalFetchResult>;
  pubmed?: (query: string) => Promise<InstitutionalFetchResult>;
  doaj?: (query: string) => Promise<InstitutionalFetchResult>;
  governmentRss?: (
    rssQuery: string,
    channel: 'BD Government RSS' | 'International Org RSS',
    domainValidator: (domain: string) => boolean
  ) => Promise<InstitutionalFetchResult>;
  googleNews?: (
    query: string,
    lang: 'en' | 'bn',
    limit?: number,
    region?: 'BD' | 'US'
  ) => Promise<RawRetrievedCandidate[]>;
  wikipedia?: (query: string, lang: 'en' | 'bn', limit?: number) => Promise<RawRetrievedCandidate[]>;
  corpus?: (
    query: string,
    options?: CorpusRetrievalOptions
  ) => Promise<{ candidates: RawRetrievedCandidate[] }>;
  verifyDoiBatch?: typeof verifySourcesMetadataBatch;
}

export interface CollectEvidenceOptions {
  providers?: EvidenceProviderId[];
  language?: Language;
  englishKeywords?: string;
  banglaKeywords?: string;
  includeCorpus?: boolean;
  corpusOptions?: CorpusRetrievalOptions;
  verifyDois?: boolean;
  maxResultsPerProvider?: number;
  maxTotalCandidates?: number;
}

export interface CollectedEvidenceResult {
  candidates: RawRetrievedCandidate[];
  providerStatuses: ProviderCollectionStatus[];
  duplicatesRemovedCount: number;
  queryExecuted: string;
  retrievedAt: string;
}

const COUNTRY_ISO3: Record<string, string> = {
  bangladesh: 'BGD',
  india: 'IND',
  pakistan: 'PAK',
  china: 'CHN',
  usa: 'USA',
  uk: 'GBR',
  japan: 'JPN',
  brazil: 'BRA',
  indonesia: 'IDN',
  kenya: 'KEN',
  nigeria: 'NGA',
};

const ALL_DEFAULT_PROVIDERS: EvidenceProviderId[] = [
  'openalex',
  'crossref',
  'world_bank',
  'pubmed',
  'doaj',
  'government_rss',
  'google_news',
  'wikipedia',
];

function providerToChannel(provider: EvidenceProviderId): RetrievalChannel {
  switch (provider) {
    case 'openalex':
      return 'OpenAlex';
    case 'crossref':
      return 'CrossRef';
    case 'world_bank':
      return 'World Bank';
    case 'pubmed':
      return 'PubMed';
    case 'doaj':
      return 'DOAJ';
    case 'government_rss':
      return 'BD Government RSS';
    case 'google_news':
      return 'Google News RSS';
    case 'wikipedia':
      return 'Wikipedia';
    case 'crawler_corpus':
      return 'Crawler Corpus';
  }
}

/**
 * Centralized Evidence Collection Service.
 * Reuses all existing VERIQ provider integrations (OpenAlex, Crossref, World Bank,
 * PubMed, DOAJ, Government RSS, Google News, Wikipedia, and optional internal Crawler Corpus).
 * Provider failures are isolated so a single outage or rate limit never aborts collection.
 */
export class EvidenceCollectorService {
  private readonly adapters: Required<Omit<EvidenceProviderAdapters, 'verifyDoiBatch'>> & {
    verifyDoiBatch: typeof verifySourcesMetadataBatch;
  };

  constructor(adapters?: EvidenceProviderAdapters) {
    this.adapters = {
      openalex: adapters?.openalex ?? searchOpenAlex,
      crossref: adapters?.crossref ?? searchCrossRef,
      worldBankDocuments: adapters?.worldBankDocuments ?? fetchWorldBankDocuments,
      worldBankIndicator: adapters?.worldBankIndicator ?? fetchWorldBankIndicator,
      pubmed: adapters?.pubmed ?? fetchPubMedArticles,
      doaj: adapters?.doaj ?? fetchDoajArticles,
      governmentRss: adapters?.governmentRss ?? fetchScopedInstitutionalRss,
      googleNews: adapters?.googleNews ?? searchGoogleNewsRss,
      wikipedia: adapters?.wikipedia ?? searchWikipedia,
      corpus: adapters?.corpus ?? retrieveCorpusCandidates,
      verifyDoiBatch: adapters?.verifyDoiBatch ?? verifySourcesMetadataBatch,
    };
  }

  public async collect(
    claim: ExtractedClaim,
    options?: CollectEvidenceOptions
  ): Promise<CollectedEvidenceResult> {
    const retrievedAt = new Date().toISOString();
    const limit = Math.min(10, Math.max(1, options?.maxResultsPerProvider ?? 5));
    const maxTotal = Math.min(40, Math.max(1, options?.maxTotalCandidates ?? 24));
    const enabledProviders = new Set<EvidenceProviderId>(
      options?.providers && options.providers.length > 0
        ? options.providers
        : ALL_DEFAULT_PROVIDERS
    );
    if (options?.includeCorpus) {
      enabledProviders.add('crawler_corpus');
    }

    const queryText = (options?.englishKeywords?.trim() || claim.normalizedText).slice(0, 300);
    const bnQueryText = (options?.banglaKeywords?.trim() || claim.originalText).slice(0, 300);
    const profile = buildQueryProfile(claim.originalText, claim.language, [queryText]);

    const providerStatuses: ProviderCollectionStatus[] = [];
    const collectedCandidates: RawRetrievedCandidate[] = [];

    const runProvider = async (
      provider: EvidenceProviderId,
      channel: RetrievalChannel,
      task: () => Promise<{ candidates: RawRetrievedCandidate[]; status?: ProviderCollectionStatus['status']; note?: string }>
    ): Promise<void> => {
      const start = Date.now();
      if (!enabledProviders.has(provider)) {
        providerStatuses.push({
          provider,
          channel,
          status: 'skipped',
          retrievedCount: 0,
          durationMs: 0,
        });
        return;
      }

      try {
        const res = await task();
        collectedCandidates.push(...res.candidates);
        providerStatuses.push({
          provider,
          channel,
          status: res.status ?? (res.candidates.length > 0 ? 'ok' : 'empty'),
          retrievedCount: res.candidates.length,
          durationMs: Date.now() - start,
          ...(res.note ? { note: redactSensitiveText(res.note, { maxLength: 180 }) } : {}),
        });
      } catch (err) {
        const rawMsg = err instanceof Error ? err.message : String(err);
        providerStatuses.push({
          provider,
          channel,
          status: 'error',
          retrievedCount: 0,
          durationMs: Date.now() - start,
          note: redactSensitiveText(rawMsg, { maxLength: 180 }),
        });
      }
    };

    const isBdFocus =
      claim.geographicContext.countries.includes('bangladesh') ||
      profile.regionHints.includes('BD');
    const primaryCountry = claim.geographicContext.countries[0] ?? profile.targetCountries[0];
    const iso3 = primaryCountry ? COUNTRY_ISO3[primaryCountry] ?? 'WLD' : 'WLD';
    const indicatorCode = matchWorldBankIndicator(`${claim.originalText} ${queryText}`);

    await Promise.all([
      runProvider('openalex', 'OpenAlex', async () => ({
        candidates: await this.adapters.openalex(queryText, limit),
      })),
      runProvider('crossref', 'CrossRef', async () => ({
        candidates: await this.adapters.crossref(queryText, limit),
      })),
      runProvider('world_bank', 'World Bank', async () => {
        const countryHint = primaryCountry === 'bangladesh' ? 'Bangladesh' : undefined;
        const docsRes = await this.adapters.worldBankDocuments(queryText, countryHint);
        const candidates = [...docsRes.candidates];
        if (indicatorCode) {
          const indRes = await this.adapters.worldBankIndicator(iso3, indicatorCode);
          candidates.push(...indRes.candidates);
        }
        return {
          candidates,
          status:
            candidates.length > 0
              ? 'ok'
              : docsRes.status.status === 'skipped_by_intent'
                ? 'skipped'
                : docsRes.status.status,
          note: docsRes.status.note,
        };
      }),
      runProvider('pubmed', 'PubMed', async () => {
        const res = await this.adapters.pubmed(queryText);
        return {
          candidates: res.candidates,
          status: res.status.status === 'skipped_by_intent' ? 'skipped' : res.status.status,
          note: res.status.note,
        };
      }),
      runProvider('doaj', 'DOAJ', async () => {
        const res = await this.adapters.doaj(queryText);
        return {
          candidates: res.candidates,
          status: res.status.status === 'skipped_by_intent' ? 'skipped' : res.status.status,
          note: res.status.note,
        };
      }),
      runProvider('government_rss', isBdFocus ? 'BD Government RSS' : 'International Org RSS', async () => {
        const channel = isBdFocus ? 'BD Government RSS' : 'International Org RSS';
        const rssQuery = isBdFocus
          ? `site:gov.bd ${queryText.split(/\s+/).slice(0, 4).join(' ')}`
          : `(site:worldbank.org OR site:who.int OR site:un.org) ${queryText.split(/\s+/).slice(0, 4).join(' ')}`;
        const validator = isBdFocus
          ? (d: string) => d.endsWith('.gov.bd') || d === 'bb.org.bd' || d.endsWith('.bb.org.bd')
          : (d: string) =>
              ['worldbank.org', 'who.int', 'un.org', 'imf.org', 'adb.org', 'oecd.org', 'irena.org', 'iea.org'].some(
                (org) => d === org || d.endsWith(`.${org}`)
              );
        const res = await this.adapters.governmentRss(rssQuery, channel, validator);
        return {
          candidates: res.candidates,
          status: res.status.status === 'skipped_by_intent' ? 'skipped' : res.status.status,
          note: res.status.note,
        };
      }),
      runProvider('google_news', 'Google News RSS', async () => {
        const region: 'BD' | 'US' = isBdFocus ? 'BD' : 'US';
        const enItems = await this.adapters.googleNews(queryText, 'en', limit, region);
        const bnItems =
          claim.language === 'bn'
            ? await this.adapters.googleNews(bnQueryText, 'bn', Math.min(4, limit), 'BD')
            : [];
        return { candidates: [...bnItems, ...enItems] };
      }),
      runProvider('wikipedia', 'Wikipedia', async () => {
        const wikiLang: 'en' | 'bn' = claim.language === 'bn' ? 'bn' : 'en';
        const items = await this.adapters.wikipedia(
          wikiLang === 'bn' ? bnQueryText : queryText,
          wikiLang,
          Math.min(3, limit)
        );
        return { candidates: items };
      }),
      ...(enabledProviders.has('crawler_corpus')
        ? [
            runProvider('crawler_corpus', 'Crawler Corpus', async () => {
              const res = await this.adapters.corpus(claim.originalText, {
                ...options?.corpusOptions,
                limit,
              });
              return { candidates: res.candidates };
            }),
          ]
        : []),
    ]);

    const { unique, duplicatesRemovedCount } = deduplicateCandidates(collectedCandidates);
    let finalCandidates = unique.slice(0, maxTotal);

    if (options?.verifyDois !== false && finalCandidates.some((c) => Boolean(c.doi))) {
      try {
        finalCandidates = await this.adapters.verifyDoiBatch(finalCandidates, {
          maxLookups: 8,
        });
      } catch {
        // Keep unverified candidates if DOI registry check fails
      }
    }

    // Preserve deterministic status listing order
    for (const p of ALL_DEFAULT_PROVIDERS) {
      if (!providerStatuses.some((s) => s.provider === p)) {
        providerStatuses.push({
          provider: p,
          channel: providerToChannel(p),
          status: 'skipped',
          retrievedCount: 0,
          durationMs: 0,
        });
      }
    }

    return {
      candidates: finalCandidates,
      providerStatuses,
      duplicatesRemovedCount,
      queryExecuted: queryText,
      retrievedAt,
    };
  }
}

export function createEvidenceCollectorService(
  adapters?: EvidenceProviderAdapters
): EvidenceCollectorService {
  return new EvidenceCollectorService(adapters);
}
