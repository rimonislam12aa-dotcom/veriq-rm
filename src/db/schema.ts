/**
 * VERIQ Drizzle ORM Schema Representation (PostgreSQL 18 / SQL-First)
 *
 * IMPORTANT:
 * - Authoritative source of truth: db/migrations/001..005_*.sql
 * - This file models four existing PostgreSQL tables for type-safe inspection and query authoring:
 *     1. public.crawl_domains
 *     2. public.crawl_urls      (includes additive columns/status/indexes from migration 004)
 *     3. public.documents       (includes FTS parity from migration 003 and enrichment from migration 005)
 *     4. public.crawler_workers (migration 004; no public.crawlers table exists in the repository)
 * - Do NOT run `drizzle-kit push` or `drizzle-kit migrate` against Neon or any database.
 * - Extensions (pgcrypto, pg_trgm), updated_at triggers (veriq_set_updated_at), role grants, and
 *   schema_migrations remain managed strictly by db/migrations/001..005 and db/roles/*.sql.
 */

import { sql, type SQL } from 'drizzle-orm';
import {
  bigint,
  bigserial,
  boolean,
  char,
  check,
  customType,
  date,
  index,
  integer,
  jsonb,
  pgTable,
  smallint,
  text,
  timestamp,
  uuid,
} from 'drizzle-orm/pg-core';

/**
 * Custom Drizzle column type for PostgreSQL TSVECTOR.
 */
export const tsvector = customType<{ data: string }>({
  dataType() {
    return 'tsvector';
  },
});

/**
 * 1. Curated domain allowlist & crawl governance metadata (db/migrations/001_init_hybrid_schema.sql)
 * Trigger: trg_crawl_domains_updated_at -> public.veriq_set_updated_at()
 */
export const crawlDomains = pgTable(
  'crawl_domains',
  {
    id: bigserial('id', { mode: 'bigint' }).primaryKey(),
    domain: text('domain').notNull().unique(),
    displayName: text('display_name').notNull(),
    baseUrl: text('base_url').notNull(),
    categoryHint: text('category_hint').notNull(),
    primaryLanguage: text('primary_language').notNull().default('en'),
    isEnabled: boolean('is_enabled').notNull().default(true),
    crawlDelayMs: integer('crawl_delay_ms').notNull().default(2000),
    maxPagesPerRun: integer('max_pages_per_run').notNull().default(100),
    robotsCheckedAt: timestamp('robots_checked_at', { withTimezone: true }),
    robotsAllowed: boolean('robots_allowed').notNull().default(true),
    copyrightPolicy: text('copyright_policy').notNull().default('excerpt_and_index_only'),
    authorityScore: smallint('authority_score').notNull().default(50),
    notes: text('notes'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    check('chk_crawl_domains_base_url_http', sql`${table.baseUrl} ~* '^https?://[^/]+'`),
    check(
      'chk_crawl_domains_category_hint',
      sql`${table.categoryHint} IN ('Government & Official', 'Academic & Scientific', 'International Organization', 'Reputable Journalism', 'Policy & Think Tank', 'Other Web Source')`
    ),
    check('chk_crawl_domains_primary_language', sql`${table.primaryLanguage} IN ('bn', 'en', 'bilingual')`),
    check('chk_crawl_domains_crawl_delay_ms', sql`${table.crawlDelayMs} >= 500`),
    check('chk_crawl_domains_max_pages_per_run', sql`${table.maxPagesPerRun} BETWEEN 1 AND 1000`),
    check('chk_crawl_domains_authority_score', sql`${table.authorityScore} BETWEEN 0 AND 100`),
  ]
);

/**
 * 2. Crawl frontier & URL fetch state (db/migrations/001 + 004_phase23a_persistent_frontier.sql)
 * Trigger: trg_crawl_urls_updated_at -> public.veriq_set_updated_at()
 * Note: job_id is an un-constrained nullable UUID column in migration 004 (no SQL FK declared).
 */
export const crawlUrls = pgTable(
  'crawl_urls',
  {
    id: bigserial('id', { mode: 'bigint' }).primaryKey(),
    domainId: bigint('domain_id', { mode: 'bigint' })
      .notNull()
      .references(() => crawlDomains.id, { onDelete: 'restrict' }),
    canonicalUrl: text('canonical_url').notNull().unique(),
    urlHash: char('url_hash', { length: 64 }).notNull().unique(),
    discoveredFromUrl: text('discovered_from_url'),
    depth: smallint('depth').notNull().default(0),
    status: text('status').notNull().default('pending'),
    httpStatus: smallint('http_status'),
    contentType: text('content_type'),
    etag: text('etag'),
    lastModifiedHeader: text('last_modified_header'),
    retryCount: smallint('retry_count').notNull().default(0),
    lastErrorCode: text('last_error_code'),
    lastCrawledAt: timestamp('last_crawled_at', { withTimezone: true }),
    nextCrawlAfter: timestamp('next_crawl_after', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
    // Additive persistent frontier & lease columns from migration 004
    attemptCount: smallint('attempt_count').notNull().default(0),
    lastAttemptAt: timestamp('last_attempt_at', { withTimezone: true }),
    nextRetryAt: timestamp('next_retry_at', { withTimezone: true }),
    errorCategory: text('error_category'),
    leaseOwner: text('lease_owner'),
    leaseExpiresAt: timestamp('lease_expires_at', { withTimezone: true }),
    lastHeartbeatAt: timestamp('last_heartbeat_at', { withTimezone: true }),
    jobId: uuid('job_id'),
    priority: smallint('priority').notNull().default(100),
  },
  (table) => [
    check('chk_crawl_urls_canonical_url_http', sql`${table.canonicalUrl} ~* '^https?://'`),
    check('chk_crawl_urls_url_hash_hex', sql`${table.urlHash} ~ '^[0-9a-f]{64}$'`),
    check('chk_crawl_urls_depth', sql`${table.depth} >= 0 AND ${table.depth} <= 10`),
    check(
      'chk_crawl_urls_status',
      sql`${table.status} IN ('pending', 'queued', 'processing', 'retry_scheduled', 'fetched', 'completed', 'skipped_robots', 'skipped_policy', 'failed', 'blocked_ssrf')`
    ),
    check('chk_crawl_urls_retry_count', sql`${table.retryCount} >= 0`),
    check('chk_crawl_urls_attempt_count', sql`${table.attemptCount} >= 0`),
    index('idx_crawl_urls_status_next').on(table.status, table.nextCrawlAfter),
    index('idx_crawl_urls_domain_status').on(table.domainId, table.status),
    index('idx_crawl_urls_frontier_eligible')
      .on(table.status, table.nextRetryAt, table.priority, table.createdAt)
      .where(sql`${table.status} IN ('pending', 'queued', 'retry_scheduled')`),
    index('idx_crawl_urls_processing_lease')
      .on(table.leaseExpiresAt, table.leaseOwner)
      .where(sql`${table.status} = 'processing'`),
    index('idx_crawl_urls_job_id')
      .on(table.jobId)
      .where(sql`${table.jobId} IS NOT NULL`),
  ]
);

/**
 * 3. Indexed documents (db/migrations/001 + 003_phase1b_hardening_and_fts + 005_phase23b_metadata_enrichment)
 * Trigger: trg_documents_updated_at -> public.veriq_set_updated_at()
 */
export const documents = pgTable(
  'documents',
  {
    id: uuid('id').primaryKey().defaultRandom(),
    domainId: bigint('domain_id', { mode: 'bigint' })
      .notNull()
      .references(() => crawlDomains.id, { onDelete: 'restrict' }),
    crawlUrlId: bigint('crawl_url_id', { mode: 'bigint' })
      .unique()
      .references(() => crawlUrls.id, { onDelete: 'set null' }),
    canonicalUrl: text('canonical_url').notNull().unique(),
    urlHash: char('url_hash', { length: 64 }).notNull().unique(),
    doi: text('doi'),
    titleOriginal: text('title_original').notNull(),
    titleNormalized: text('title_normalized').notNull(),
    publisher: text('publisher'),
    domain: text('domain').notNull(),
    categoryHint: text('category_hint').notNull(),
    language: text('language').notNull(),
    publicationDate: date('publication_date'),
    publicationDateRaw: text('publication_date_raw'),
    publicationDateSource: text('publication_date_source'),
    excerpt: text('excerpt').notNull().default(''),
    extractedText: text('extracted_text').notNull(),
    normalizedText: text('normalized_text').notNull(),
    contentDepth: text('content_depth').notNull().default('full_text'),
    contentFormat: text('content_format').notNull().default('html_article'),
    wordCount: integer('word_count').notNull().default(0),
    contentSha256: char('content_sha256', { length: 64 }).notNull().unique(),
    simhash64: bigint('simhash64', { mode: 'bigint' }),
    authorityTier: smallint('authority_tier').notNull().default(50),
    isIndexable: boolean('is_indexable').notNull().default(true),
    fetchedAt: timestamp('fetched_at', { withTimezone: true }).notNull().defaultNow(),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
    // Stored generated full-text vectors (Title A, Excerpt B, Body C; explicit regconfig for immutability)
    searchVectorEn: tsvector('search_vector_en').generatedAlwaysAs(
      (): SQL =>
        sql`setweight(to_tsvector('english'::regconfig, coalesce(${sql.identifier('title_original')}, '')), 'A') || setweight(to_tsvector('english'::regconfig, coalesce(${sql.identifier('excerpt')}, '')), 'B') || setweight(to_tsvector('english'::regconfig, coalesce(${sql.identifier('extracted_text')}, '')), 'C')`
    ),
    searchVectorSimple: tsvector('search_vector_simple').generatedAlwaysAs(
      (): SQL =>
        sql`setweight(to_tsvector('simple'::regconfig, coalesce(${sql.identifier('title_normalized')}, '')), 'A') || setweight(to_tsvector('simple'::regconfig, coalesce(${sql.identifier('excerpt')}, '')), 'B') || setweight(to_tsvector('simple'::regconfig, coalesce(${sql.identifier('normalized_text')}, '')), 'C')`
    ),
    // Additive metadata enrichment columns from migration 005
    fetchedUrl: text('fetched_url'),
    authorsJson: jsonb('authors_json')
      .$type<unknown[]>()
      .notNull()
      .default(sql`'[]'::jsonb`),
    metadataJson: jsonb('metadata_json').$type<Record<string, unknown>>(),
  },
  (table) => [
    check('chk_documents_canonical_url_http', sql`${table.canonicalUrl} ~* '^https?://'`),
    check('chk_documents_url_hash_hex', sql`${table.urlHash} ~ '^[0-9a-f]{64}$'`),
    check('chk_documents_title_original_nonempty', sql`char_length(btrim(${table.titleOriginal})) >= 1`),
    check('chk_documents_title_normalized_nonempty', sql`char_length(btrim(${table.titleNormalized})) >= 1`),
    check(
      'chk_documents_category_hint',
      sql`${table.categoryHint} IN ('Government & Official', 'Academic & Scientific', 'International Organization', 'Reputable Journalism', 'Policy & Think Tank', 'Other Web Source')`
    ),
    check('chk_documents_language', sql`${table.language} IN ('bn', 'en', 'mixed')`),
    check(
      'chk_documents_publication_date_source',
      sql`${table.publicationDateSource} IS NULL OR ${table.publicationDateSource} IN ('meta_tag', 'json_ld', 'rss_feed', 'html_time', 'http_header', 'doi_metadata')`
    ),
    check(
      'chk_documents_pubdate_requires_source',
      sql`${table.publicationDate} IS NULL OR ${table.publicationDateSource} IS NOT NULL`
    ),
    check('chk_documents_excerpt_len', sql`char_length(${table.excerpt}) <= 1000`),
    check('chk_documents_extracted_text_len', sql`char_length(${table.extractedText}) BETWEEN 1 AND 25000`),
    check('chk_documents_normalized_text_len', sql`char_length(${table.normalizedText}) BETWEEN 1 AND 25000`),
    check('chk_documents_content_depth', sql`${table.contentDepth} IN ('full_text', 'snippet')`),
    check('chk_documents_content_format', sql`${table.contentFormat} IN ('html_article', 'pdf_document')`),
    check('chk_documents_word_count', sql`${table.wordCount} >= 0`),
    check('chk_documents_content_sha256_hex', sql`${table.contentSha256} ~ '^[0-9a-f]{64}$'`),
    check('chk_documents_authority_tier', sql`${table.authorityTier} BETWEEN 0 AND 100`),
    check('chk_documents_fetched_url_http', sql`${table.fetchedUrl} IS NULL OR ${table.fetchedUrl} ~* '^https?://'`),
    check('chk_documents_authors_json_array', sql`jsonb_typeof(${table.authorsJson}) = 'array'`),
    check(
      'chk_documents_metadata_json_object',
      sql`${table.metadataJson} IS NULL OR jsonb_typeof(${table.metadataJson}) = 'object'`
    ),
    index('idx_documents_search_en').using('gin', table.searchVectorEn),
    index('idx_documents_search_simple').using('gin', table.searchVectorSimple),
    index('idx_documents_title_norm_trgm').using('gin', table.titleNormalized.op('gin_trgm_ops')),
    index('idx_documents_domain_id').on(table.domainId),
    index('idx_documents_language').on(table.language),
    index('idx_documents_publication_date').on(table.publicationDate.desc().nullsLast()),
    index('idx_documents_simhash64')
      .on(table.simhash64)
      .where(sql`${table.simhash64} IS NOT NULL`),
    index('idx_documents_doi')
      .on(sql`lower(${table.doi})`)
      .where(sql`${table.doi} IS NOT NULL`),
    index('idx_documents_indexable')
      .on(table.isIndexable)
      .where(sql`${table.isIndexable} = TRUE`),
  ]
);

/**
 * 4. Worker heartbeat registry (db/migrations/004_phase23a_persistent_frontier.sql)
 * Trigger: trg_crawler_workers_updated_at -> public.veriq_set_updated_at()
 */
export const crawlerWorkers = pgTable(
  'crawler_workers',
  {
    workerId: text('worker_id').primaryKey(),
    pid: integer('pid'),
    status: text('status').notNull().default('idle'),
    activeTasks: integer('active_tasks').notNull().default(0),
    maxConcurrency: integer('max_concurrency').notNull().default(1),
    lastHeartbeatAt: timestamp('last_heartbeat_at', { withTimezone: true }).notNull().defaultNow(),
    lastSuccessfulProcessingAt: timestamp('last_successful_processing_at', { withTimezone: true }),
    startedAt: timestamp('started_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    check(
      'chk_crawler_workers_status',
      sql`${table.status} IN ('starting', 'idle', 'running', 'stopping', 'stopped')`
    ),
    check('chk_crawler_workers_active_tasks', sql`${table.activeTasks} >= 0`),
    check('chk_crawler_workers_max_concurrency', sql`${table.maxConcurrency} >= 1`),
    index('idx_crawler_workers_heartbeat').on(table.status, table.lastHeartbeatAt.desc()),
  ]
);

export type CrawlDomain = typeof crawlDomains.$inferSelect;
export type NewCrawlDomain = typeof crawlDomains.$inferInsert;
export type CrawlUrl = typeof crawlUrls.$inferSelect;
export type NewCrawlUrl = typeof crawlUrls.$inferInsert;
export type DocumentRecord = typeof documents.$inferSelect;
export type NewDocumentRecord = typeof documents.$inferInsert;
export type CrawlerWorker = typeof crawlerWorkers.$inferSelect;
export type NewCrawlerWorker = typeof crawlerWorkers.$inferInsert;
