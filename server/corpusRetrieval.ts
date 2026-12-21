import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  PostgresNodeAdapter,
  getPostgresAdapter,
  resolvePostgresConnectionString,
} from './postgresAdapter.js';
import {
  extractDomain,
  isValidPublicHttpUrl,
  type CorpusSourceMetadata,
  type RawRetrievedCandidate,
} from './searchQuality.js';
import type { Language, SourceCategory } from '../src/types/veriq.js';

export const MAX_CORPUS_QUERY_CHARS = 1000;
export const MAX_CORPUS_RESULTS = 20;
export const DEFAULT_CORPUS_RESULTS = 6;
export const MAX_CORPUS_TERMS = 8;
export const MAX_CORPUS_SNIPPET_CHARS = 900;

export type CorpusStorageBackend = 'sqlite' | 'postgres';

export interface CorpusRetrievalStatus {
  backend: CorpusStorageBackend;
  available: boolean;
  retrievedCount: number;
  reason?: string;
}

export interface CorpusRetrievalResult {
  candidates: RawRetrievedCandidate[];
  status: CorpusRetrievalStatus;
}

export interface CorpusPostgresExecutor {
  readOnlyQuery?: (
    text: string,
    params?: any[]
  ) => Promise<{ rows: Record<string, any>[] }>;
  query?: (
    text: string,
    params?: any[]
  ) => Promise<{ rows: Record<string, any>[] }>;
}

export interface CorpusRetrievalOptions {
  limit?: number;
  languageFilter?: 'bn' | 'en' | 'mixed';
  supplementalQueries?: string[];
  backend?: CorpusStorageBackend;
  sqlitePath?: string;
  postgresAdapter?: CorpusPostgresExecutor;
  env?: NodeJS.ProcessEnv;
}

interface CorpusDocumentRow {
  id: string;
  canonical_url: string;
  url_hash?: string | null;
  doi?: string | null;
  fetched_url?: string | null;
  title_original: string;
  publisher?: string | null;
  authors_json?: string | string[] | null;
  domain: string;
  category_hint: string;
  language: string;
  publication_date?: string | null;
  publication_date_source?: string | null;
  excerpt?: string | null;
  extracted_text?: string | null;
  content_depth?: string | null;
  content_format?: string | null;
  word_count?: number | null;
  content_sha256?: string | null;
  fetched_at?: string | null;
  rank_score?: number | null;
}

const BANGLA_DIGITS: Record<string, string> = {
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

const BANGLA_CHAR_RE = /[\u0980-\u09FF]/;
const TOKEN_SPLIT_RE = /[\s\-_/.,;:!?()[\]{}"'“”‘’।|]+/;
const BANGLA_SUFFIX_RE = /(গুলোর|গুলির|সমূহের|সমূহ|গুলো|গুলি|দের|ের|তে|য়ে|কে|র|য়|ে)$/;
const UNSAFE_TOKEN_CHARS_RE = /[^\p{L}\p{M}\p{N}]/gu;

const ALLOWED_SOURCE_CATEGORIES = new Set<SourceCategory>([
  'Government & Official',
  'Academic & Scientific',
  'International Organization',
  'Reputable Journalism',
  'Policy & Think Tank',
  'Other Web Source',
]);

const ALLOWED_PUBDATE_SOURCES = new Set([
  'meta_tag',
  'json_ld',
  'rss_feed',
  'html_time',
  'http_header',
  'doi_metadata',
]);

let globalReadOnlyPgAdapter: PostgresNodeAdapter | null = null;
let globalReadOnlyPgDsn: string | null = null;

export function normalizeUnicodeAndDigits(text: string): string {
  if (!text) return '';
  const nfc = text.normalize('NFC');
  const noZw = nfc.replace(/\u200c|\u200d/g, '');
  const asciiDigits = noZw.replace(/[০-৯]/g, (ch) => BANGLA_DIGITS[ch] ?? ch);
  return asciiDigits.replace(/\s+/g, ' ').trim();
}

export function stemBilingualToken(token: string): string {
  if (!token) return '';
  if (BANGLA_CHAR_RE.test(token)) {
    if (token.length <= 2) return token;
    const stemmed = token.replace(BANGLA_SUFFIX_RE, '');
    return stemmed.length >= 2 ? stemmed : token;
  }

  const low = token.toLowerCase();
  if (low.length <= 4) return low;
  if (low.endsWith('ies') && low.length > 5) return `${low.slice(0, -3)}y`;
  if (low.endsWith('ing') && low.length > 6) return low.slice(0, -3);
  if (low.endsWith('ed') && low.length > 5) return low.slice(0, -2);
  if (low.endsWith('es') && low.length > 5) return low.slice(0, -2);
  if (low.endsWith('s') && !low.endsWith('ss') && low.length > 4) return low.slice(0, -1);
  return low;
}

export function normalizeForCorpusSearch(text: string): string {
  const cleaned = normalizeUnicodeAndDigits(text).toLowerCase();
  if (!cleaned) return '';

  const rawTokens = cleaned
    .split(TOKEN_SPLIT_RE)
    .map((t) => t.trim().replace(UNSAFE_TOKEN_CHARS_RE, ''))
    .filter(Boolean);

  const normalizedTokens: string[] = [];
  for (const tok of rawTokens) {
    if (tok.length === 1 && !/^\d$/.test(tok)) {
      continue;
    }
    const stemmed = stemBilingualToken(tok);
    if (stemmed) {
      normalizedTokens.push(stemmed);
    }
  }
  return normalizedTokens.join(' ');
}

export function extractCorpusQueryTerms(
  query: string,
  supplementalQueries: string[] = []
): { rawTerms: string[]; normalizedTerms: string[] } {
  const boundedPrimary = typeof query === 'string' ? query.trim().slice(0, MAX_CORPUS_QUERY_CHARS) : '';
  const boundedSupplemental = supplementalQueries
    .filter((q): q is string => typeof q === 'string' && q.trim().length > 0)
    .map((q) => q.trim().slice(0, 300));

  const combinedInput = [boundedPrimary, ...boundedSupplemental].filter(Boolean).join(' ').slice(0, MAX_CORPUS_QUERY_CHARS);
  if (!combinedInput) {
    return { rawTerms: [], normalizedTerms: [] };
  }

  const cleaned = normalizeUnicodeAndDigits(combinedInput).toLowerCase();
  const splitTokens = cleaned
    .split(TOKEN_SPLIT_RE)
    .map((t) => t.trim().replace(UNSAFE_TOKEN_CHARS_RE, ''))
    .filter((t) => t.length >= 2);

  const rawSeen = new Set<string>();
  const rawTerms: string[] = [];
  for (const tok of splitTokens) {
    if (!rawSeen.has(tok)) {
      rawSeen.add(tok);
      rawTerms.push(tok);
      if (rawTerms.length >= MAX_CORPUS_TERMS) break;
    }
  }

  const normSeen = new Set<string>();
  const normalizedTerms: string[] = [];
  for (const tok of normalizeForCorpusSearch(combinedInput).split(/\s+/)) {
    if (tok.length < 2) continue;
    if (!normSeen.has(tok)) {
      normSeen.add(tok);
      normalizedTerms.push(tok);
      if (normalizedTerms.length >= MAX_CORPUS_TERMS) break;
    }
  }

  return { rawTerms, normalizedTerms };
}

function clampCorpusLimit(limit?: number): number {
  if (typeof limit !== 'number' || !Number.isFinite(limit)) {
    return DEFAULT_CORPUS_RESULTS;
  }
  return Math.max(1, Math.min(Math.floor(limit), MAX_CORPUS_RESULTS));
}

export function resolveCorpusBackendConfiguration(
  env: NodeJS.ProcessEnv = process.env
): { backend: CorpusStorageBackend; valid: boolean; reason?: string } {
  const explicit = (env.VERIQ_STORAGE_BACKEND ?? '').trim().toLowerCase();
  if (explicit === 'postgres' || explicit === 'postgresql' || explicit === 'pg') {
    return { backend: 'postgres', valid: true };
  }
  if (explicit === 'sqlite') {
    return { backend: 'sqlite', valid: true };
  }
  if (explicit !== '') {
    return {
      backend: 'postgres',
      valid: false,
      reason: `Invalid VERIQ_STORAGE_BACKEND configuration (${explicit}); expected postgres or sqlite`,
    };
  }
  return { backend: 'postgres', valid: true };
}

function resolveCorpusBackend(
  options: CorpusRetrievalOptions | undefined,
  env: NodeJS.ProcessEnv
): CorpusStorageBackend {
  if (options?.postgresAdapter) {
    return 'postgres';
  }
  if (options?.backend) {
    return options.backend;
  }
  return resolveCorpusBackendConfiguration(env).backend;
}

function resolveCorpusSqlitePath(
  explicitPath: string | undefined,
  env: NodeJS.ProcessEnv
): string {
  if (explicitPath && explicitPath.trim()) {
    return explicitPath.trim();
  }
  if (env.VERIQ_SQLITE_PATH && env.VERIQ_SQLITE_PATH.trim()) {
    return env.VERIQ_SQLITE_PATH.trim();
  }
  const dataDir = (env.CRAWLER_DATA_DIR || '').trim() || 'data';
  return path.join(dataDir, 'veriq_crawler_temp.sqlite3');
}

function buildSafeSnippet(excerpt?: string | null, extractedText?: string | null): string {
  const cleanExcerpt = (excerpt ?? '').replace(/\s+/g, ' ').trim();
  const cleanBody = (extractedText ?? '').replace(/\s+/g, ' ').trim();

  if (cleanExcerpt && cleanBody) {
    if (cleanExcerpt.length >= 240 || cleanBody.startsWith(cleanExcerpt)) {
      return (cleanBody.length > cleanExcerpt.length ? cleanBody : cleanExcerpt).slice(
        0,
        MAX_CORPUS_SNIPPET_CHARS
      );
    }
    return `${cleanExcerpt} ${cleanBody}`.slice(0, MAX_CORPUS_SNIPPET_CHARS).trim();
  }
  return (cleanExcerpt || cleanBody).slice(0, MAX_CORPUS_SNIPPET_CHARS);
}

function normalizeCategoryHint(rawCategory: string | null | undefined): SourceCategory {
  if (rawCategory && ALLOWED_SOURCE_CATEGORIES.has(rawCategory as SourceCategory)) {
    return rawCategory as SourceCategory;
  }
  return 'Other Web Source';
}

function normalizeReliablePublicationDate(
  pubDate: string | null | undefined,
  pubDateSource: string | null | undefined
): { publicationDate: string | null; publicationDateSource: string | null } {
  const cleanDate = typeof pubDate === 'string' ? pubDate.trim() : '';
  const cleanSource = typeof pubDateSource === 'string' ? pubDateSource.trim() : '';

  if (cleanDate && cleanSource && ALLOWED_PUBDATE_SOURCES.has(cleanSource)) {
    return {
      publicationDate: cleanDate.slice(0, 32),
      publicationDateSource: cleanSource,
    };
  }

  return {
    publicationDate: null,
    publicationDateSource: null,
  };
}

function parseAuthorsJson(raw: string | string[] | null | undefined): string[] | undefined {
  if (!raw) return undefined;
  let parsed: unknown = raw;
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed || trimmed === '[]') return undefined;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return undefined;
    }
  }
  if (!Array.isArray(parsed)) return undefined;
  const cleaned = parsed
    .filter((item): item is string => typeof item === 'string' && item.trim().length >= 2)
    .map((item) => item.trim())
    .slice(0, 10);
  return cleaned.length > 0 ? cleaned : undefined;
}

function mapCorpusRowToCandidate(row: CorpusDocumentRow): RawRetrievedCandidate | null {
  const url = typeof row.canonical_url === 'string' ? row.canonical_url.trim() : '';
  const title = typeof row.title_original === 'string' ? row.title_original.trim() : '';
  if (!url || !title || !isValidPublicHttpUrl(url)) {
    return null;
  }

  const snippet = buildSafeSnippet(row.excerpt, row.extracted_text);
  if (!snippet) {
    return null;
  }

  const { publicationDate, publicationDateSource } = normalizeReliablePublicationDate(
    row.publication_date,
    row.publication_date_source
  );

  const contentDepth: 'full_text' | 'snippet' =
    row.content_depth === 'snippet' ? 'snippet' : 'full_text';
  const contentFormat: 'html_article' | 'pdf_document' =
    row.content_format === 'pdf_document' ? 'pdf_document' : 'html_article';

  const retrievalScore =
    typeof row.rank_score === 'number' && Number.isFinite(row.rank_score)
      ? row.rank_score
      : Number(row.rank_score) || 0;

  const rawFetchedUrl = typeof row.fetched_url === 'string' ? row.fetched_url.trim() : '';
  const safeFetchedUrl = rawFetchedUrl && isValidPublicHttpUrl(rawFetchedUrl) ? rawFetchedUrl : undefined;
  const parsedAuthors = parseAuthorsJson(row.authors_json);

  const corpusMetadata: CorpusSourceMetadata = {
    documentId: String(row.id),
    contentDepth,
    contentFormat,
    fetchedAt: row.fetched_at ? String(row.fetched_at) : null,
    publicationDateSource,
    retrievalScore,
    contentSha256: row.content_sha256 ? String(row.content_sha256) : null,
    urlHash: row.url_hash ? String(row.url_hash) : null,
    ...(safeFetchedUrl ? { fetchedUrl: safeFetchedUrl } : {}),
    ...(parsedAuthors ? { authors: parsedAuthors } : {}),
    isInternalCorpus: true,
  };

  const domain = extractDomain(url, (row.domain || 'web').trim());
  const publisher =
    typeof row.publisher === 'string' && row.publisher.trim()
      ? row.publisher.trim()
      : domain;

  return {
    id: '',
    channel: 'Crawler Corpus',
    doi: typeof row.doi === 'string' && row.doi.trim() ? row.doi.trim() : null,
    hasAbstract: contentDepth === 'full_text' && snippet.length >= 120,
    originalTitle: title,
    url,
    domain,
    categoryHint: normalizeCategoryHint(row.category_hint),
    publicationDate,
    publisher,
    extractedText: snippet,
    corpusMetadata,
  };
}

function escapeSqliteLike(term: string): string {
  return term.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

function querySqliteCorpus(
  dbPath: string,
  normalizedTerms: string[],
  limit: number,
  languageFilter?: 'bn' | 'en' | 'mixed'
): CorpusRetrievalResult {
  if (!fs.existsSync(dbPath)) {
    return {
      candidates: [],
      status: {
        backend: 'sqlite',
        available: false,
        retrievedCount: 0,
        reason: 'corpus_store_absent',
      },
    };
  }

  let db: DatabaseSync | null = null;
  try {
    db = new DatabaseSync(dbPath, { readOnly: true, timeout: 2000 });
    const tables = db
      .prepare(
        "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') AND name IN ('documents', 'documents_fts')"
      )
      .all() as Array<{ name: string }>;

    const tableNames = new Set(tables.map((t) => t.name));
    if (!tableNames.has('documents')) {
      return {
        candidates: [],
        status: {
          backend: 'sqlite',
          available: false,
          retrievedCount: 0,
          reason: 'documents_table_missing',
        },
      };
    }

    const docColRows = db.prepare('PRAGMA table_info(documents)').all() as Array<{ name: string }>;
    const docColNames = new Set(docColRows.map((c) => c.name));
    const optionalColsSql = [
      docColNames.has('fetched_url') ? 'd.fetched_url' : null,
      docColNames.has('authors_json') ? 'd.authors_json' : null,
    ]
      .filter(Boolean)
      .join(', ');
    const optionalSelectFragment = optionalColsSql ? `, ${optionalColsSql}` : '';

    let rows: CorpusDocumentRow[] = [];
    let usedFts = false;

    if (tableNames.has('documents_fts')) {
      try {
        const ftsExpr = normalizedTerms
          .slice(0, MAX_CORPUS_TERMS)
          .map((t) => `"${t.replace(/"/g, '')}"`)
          .join(' OR ');

        let sql = `
          SELECT d.id, d.canonical_url, d.url_hash, d.doi, d.title_original,
                 d.publisher, d.domain, d.category_hint, d.language,
                 d.publication_date, d.publication_date_source,
                 d.excerpt, d.extracted_text, d.content_depth, d.content_format,
                 d.word_count, d.content_sha256, d.fetched_at${optionalSelectFragment},
                 (-bm25(documents_fts, 3.0, 2.0, 1.0)) AS rank_score
          FROM documents_fts
          JOIN documents d ON d.id = documents_fts.doc_id
          WHERE documents_fts MATCH ?
            AND d.is_indexable = 1
        `;
        const params: Array<string | number> = [ftsExpr];
        if (languageFilter === 'bn' || languageFilter === 'en' || languageFilter === 'mixed') {
          sql += ' AND d.language = ?';
          params.push(languageFilter);
        }
        sql += ' ORDER BY rank_score DESC, d.authority_tier DESC LIMIT ?';
        params.push(limit);

        rows = db.prepare(sql).all(...params) as unknown as CorpusDocumentRow[];
        usedFts = true;
      } catch {
        usedFts = false;
      }
    }

    if (!usedFts) {
      const fallbackTerms = normalizedTerms.slice(0, 6);
      const likeClauses = fallbackTerms
        .map(
          () =>
            "(d.title_normalized LIKE ? ESCAPE '\\' OR d.excerpt LIKE ? ESCAPE '\\' OR d.normalized_text LIKE ? ESCAPE '\\')"
        )
        .join(' OR ');
      const params: Array<string | number> = [];
      for (const term of fallbackTerms) {
        const pat = `%${escapeSqliteLike(term)}%`;
        params.push(pat, pat, pat);
      }

      let sql = `
        SELECT d.id, d.canonical_url, d.url_hash, d.doi, d.title_original,
               d.publisher, d.domain, d.category_hint, d.language,
               d.publication_date, d.publication_date_source,
               d.excerpt, d.extracted_text, d.content_depth, d.content_format,
               d.word_count, d.content_sha256, d.fetched_at${optionalSelectFragment},
               (CAST(d.authority_tier AS REAL) / 100.0) AS rank_score
        FROM documents d
        WHERE d.is_indexable = 1 AND (${likeClauses})
      `;
      if (languageFilter === 'bn' || languageFilter === 'en' || languageFilter === 'mixed') {
        sql += ' AND d.language = ?';
        params.push(languageFilter);
      }
      sql += ' ORDER BY d.authority_tier DESC LIMIT ?';
      params.push(limit);

      rows = db.prepare(sql).all(...params) as unknown as CorpusDocumentRow[];
    }

    const candidates = rows
      .map(mapCorpusRowToCandidate)
      .filter((c): c is RawRetrievedCandidate => c !== null);

    return {
      candidates,
      status: {
        backend: 'sqlite',
        available: true,
        retrievedCount: candidates.length,
      },
    };
  } catch {
    return {
      candidates: [],
      status: {
        backend: 'sqlite',
        available: false,
        retrievedCount: 0,
        reason: 'sqlite_read_error',
      },
    };
  } finally {
    try {
      db?.close();
    } catch {
      // Suppress SQLite close errors
    }
  }
}

async function resolvePostgresExecutor(
  options: CorpusRetrievalOptions | undefined,
  env: NodeJS.ProcessEnv
): Promise<{
  executor: CorpusPostgresExecutor | null;
  shouldClose: boolean;
  adapterToClose?: PostgresNodeAdapter;
  reason?: string;
}> {
  if (options?.postgresAdapter) {
    return { executor: options.postgresAdapter, shouldClose: false };
  }

  const roDsn = (env.DATABASE_URL_READONLY ?? '').trim();
  if (roDsn) {
    try {
      if (env === process.env && globalReadOnlyPgAdapter && globalReadOnlyPgDsn === roDsn) {
        return { executor: globalReadOnlyPgAdapter, shouldClose: false };
      }
      const adapter = new PostgresNodeAdapter({ connectionString: roDsn, env });
      if (env === process.env) {
        globalReadOnlyPgAdapter = adapter;
        globalReadOnlyPgDsn = roDsn;
        return { executor: adapter, shouldClose: false };
      }
      return { executor: adapter, shouldClose: true, adapterToClose: adapter };
    } catch {
      // Never silently fall back to DATABASE_URL when DATABASE_URL_READONLY is configured but invalid
      return { executor: null, shouldClose: false, reason: 'postgres_readonly_config_invalid' };
    }
  }

  let primaryDsn = '';
  try {
    primaryDsn = (resolvePostgresConnectionString(env) ?? '').trim();
  } catch {
    return { executor: null, shouldClose: false, reason: 'postgres_config_invalid' };
  }
  if (!primaryDsn) {
    return { executor: null, shouldClose: false, reason: 'postgres_not_configured' };
  }

  try {
    if (env === process.env && primaryDsn === process.env.DATABASE_URL) {
      return { executor: getPostgresAdapter(), shouldClose: false };
    }
    const adapter = new PostgresNodeAdapter({ connectionString: primaryDsn, env });
    return { executor: adapter, shouldClose: true, adapterToClose: adapter };
  } catch {
    return { executor: null, shouldClose: false, reason: 'postgres_config_invalid' };
  }
}

async function queryPostgresCorpus(
  rawTerms: string[],
  normalizedTerms: string[],
  limit: number,
  options: CorpusRetrievalOptions | undefined,
  env: NodeJS.ProcessEnv
): Promise<CorpusRetrievalResult> {
  const simpleQuery = normalizedTerms.slice(0, MAX_CORPUS_TERMS).join(' OR ');
  const enQuery =
    rawTerms.length > 0
      ? rawTerms.slice(0, MAX_CORPUS_TERMS).join(' OR ')
      : simpleQuery;

  const resolved = await resolvePostgresExecutor(options, env);
  if (!resolved.executor) {
    return {
      candidates: [],
      status: {
        backend: 'postgres',
        available: false,
        retrievedCount: 0,
        reason: resolved.reason ?? 'postgres_unavailable',
      },
    };
  }

  try {
    let sql = `
      SELECT id::text AS id, canonical_url, url_hash, doi, title_original,
             publisher, domain, category_hint, language,
             publication_date::text AS publication_date,
             publication_date_source,
             excerpt, extracted_text, content_depth, content_format,
             word_count, content_sha256, fetched_at::text AS fetched_at,
             GREATEST(
               ts_rank_cd(search_vector_en, websearch_to_tsquery('english', $1)),
               ts_rank_cd(search_vector_simple, websearch_to_tsquery('simple', $2))
             ) AS rank_score
      FROM public.documents
      WHERE (
          search_vector_en @@ websearch_to_tsquery('english', $1)
          OR search_vector_simple @@ websearch_to_tsquery('simple', $2)
        )
        AND is_indexable = TRUE
    `;
    const params: Array<string | number> = [enQuery, simpleQuery];
    const languageFilter = options?.languageFilter;
    if (languageFilter === 'bn' || languageFilter === 'en' || languageFilter === 'mixed') {
      sql += ` AND language = $${params.length + 1}`;
      params.push(languageFilter);
    }
    sql += ` ORDER BY rank_score DESC, authority_tier DESC LIMIT $${params.length + 1};`;
    params.push(limit);

    const execFn = resolved.executor.readOnlyQuery
      ? resolved.executor.readOnlyQuery.bind(resolved.executor)
      : resolved.executor.query?.bind(resolved.executor);

    if (!execFn) {
      return {
        candidates: [],
        status: {
          backend: 'postgres',
          available: false,
          retrievedCount: 0,
          reason: 'postgres_executor_invalid',
        },
      };
    }

    const result = await execFn(sql, params);
    const rows = (result.rows ?? []) as CorpusDocumentRow[];
    const candidates = rows
      .map(mapCorpusRowToCandidate)
      .filter((c): c is RawRetrievedCandidate => c !== null);

    return {
      candidates,
      status: {
        backend: 'postgres',
        available: true,
        retrievedCount: candidates.length,
      },
    };
  } catch {
    return {
      candidates: [],
      status: {
        backend: 'postgres',
        available: false,
        retrievedCount: 0,
        reason: 'postgres_query_error',
      },
    };
  } finally {
    if (resolved.shouldClose && resolved.adapterToClose) {
      await resolved.adapterToClose.close();
    }
  }
}

export async function retrieveCorpusCandidates(
  query: string,
  options?: CorpusRetrievalOptions
): Promise<CorpusRetrievalResult> {
  const env = options?.env ?? process.env;
  const backend = resolveCorpusBackend(options, env);
  const limit = clampCorpusLimit(options?.limit);

  const { rawTerms, normalizedTerms } = extractCorpusQueryTerms(
    query,
    options?.supplementalQueries
  );

  if (normalizedTerms.length === 0) {
    return {
      candidates: [],
      status: {
        backend,
        available: true,
        retrievedCount: 0,
        reason: 'empty_query',
      },
    };
  }

  if (backend === 'postgres') {
    return queryPostgresCorpus(rawTerms, normalizedTerms, limit, options, env);
  }

  const sqlitePath = resolveCorpusSqlitePath(options?.sqlitePath, env);
  return querySqliteCorpus(sqlitePath, normalizedTerms, limit, options?.languageFilter);
}

export function corpusLanguageHintFromVeriq(language: Language): 'bn' | 'en' {
  return language === 'bn' ? 'bn' : 'en';
}
