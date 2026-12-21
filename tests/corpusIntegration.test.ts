import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  normalizeForCorpusSearch,
  retrieveCorpusCandidates,
  type CorpusPostgresExecutor,
} from '../server/corpusRetrieval.js';
import {
  buildEvidenceIntegrityBrief,
  calibrateAssessmentLabel,
} from '../server/investigator.js';
import { runDualGroundedSearch, type GroundedSearchBundle } from '../server/search.js';
import {
  buildQueryProfile,
  deduplicateCandidates,
  scoreCandidateRelevance,
  selectRelevantSources,
  verifyPublicationDateAgainstSource,
  type RawRetrievedCandidate,
} from '../server/searchQuality.js';
import type { VerifiedSource } from '../src/types/veriq.js';

function createTempSqliteCorpusDb(options?: { withFts?: boolean }): {
  dir: string;
  dbPath: string;
} {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-corpus-test-'));
  const dbPath = path.join(dir, 'corpus.sqlite3');
  const db = new DatabaseSync(dbPath);
  const withFts = options?.withFts !== false;

  db.exec(`
    CREATE TABLE crawl_domains (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      domain TEXT NOT NULL UNIQUE,
      display_name TEXT NOT NULL,
      base_url TEXT NOT NULL,
      category_hint TEXT NOT NULL
    );

    CREATE TABLE documents (
      id TEXT PRIMARY KEY,
      domain_id INTEGER NOT NULL REFERENCES crawl_domains(id),
      crawl_url_id INTEGER,
      canonical_url TEXT NOT NULL UNIQUE,
      url_hash TEXT NOT NULL UNIQUE,
      doi TEXT,
      title_original TEXT NOT NULL,
      title_normalized TEXT NOT NULL,
      publisher TEXT,
      domain TEXT NOT NULL,
      category_hint TEXT NOT NULL,
      language TEXT NOT NULL CHECK (language IN ('bn', 'en', 'mixed')),
      publication_date TEXT,
      publication_date_raw TEXT,
      publication_date_source TEXT,
      excerpt TEXT NOT NULL DEFAULT '',
      extracted_text TEXT NOT NULL,
      normalized_text TEXT NOT NULL,
      content_depth TEXT NOT NULL DEFAULT 'full_text',
      content_format TEXT NOT NULL DEFAULT 'html_article',
      word_count INTEGER NOT NULL DEFAULT 0,
      content_sha256 TEXT NOT NULL UNIQUE,
      simhash64 INTEGER,
      authority_tier INTEGER NOT NULL DEFAULT 50,
      is_indexable INTEGER NOT NULL DEFAULT 1,
      fetched_at TEXT NOT NULL DEFAULT '2026-12-01T10:00:00Z',
      created_at TEXT NOT NULL DEFAULT '2026-12-01T10:00:00Z',
      updated_at TEXT NOT NULL DEFAULT '2026-12-01T10:00:00Z'
    );
  `);

  if (withFts) {
    db.exec(`
      CREATE VIRTUAL TABLE documents_fts USING fts5(
        doc_id UNINDEXED,
        title_normalized,
        excerpt_normalized,
        normalized_text,
        tokenize = 'unicode61'
      );
    `);
  }

  db.prepare(
    'INSERT INTO crawl_domains (domain, display_name, base_url, category_hint) VALUES (?, ?, ?, ?)'
  ).run('sreda.gov.bd', 'SREDA', 'https://sreda.gov.bd', 'Government & Official');

  const insertDoc = db.prepare(`
    INSERT INTO documents (
      id, domain_id, canonical_url, url_hash, doi, title_original, title_normalized,
      publisher, domain, category_hint, language, publication_date, publication_date_raw,
      publication_date_source, excerpt, extracted_text, normalized_text, content_depth,
      content_format, word_count, content_sha256, authority_tier, is_indexable, fetched_at
    ) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
  `);

  const insertFts = withFts
    ? db.prepare(
        'INSERT INTO documents_fts (doc_id, title_normalized, excerpt_normalized, normalized_text) VALUES (?, ?, ?, ?)'
      )
    : null;

  const docs = [
    {
      id: 'doc-en-solar',
      url: 'https://sreda.gov.bd/reports/rooftop-solar-roadmap-2030',
      doi: null,
      title: 'Bangladesh Rooftop Solar Expansion and SREDA 2030 Net Metering Roadmap',
      publisher: 'SREDA Energy Portal',
      domain: 'sreda.gov.bd',
      categoryHint: 'Government & Official',
      language: 'en',
      pubDate: '2025-02-14',
      pubDateSource: 'meta_tag',
      excerpt: 'Official SREDA technical brief detailing 2030 rooftop solar capacity targets and net metering guidelines in Bangladesh.',
      text: 'Official SREDA technical brief detailing 2030 rooftop solar capacity targets and net metering guidelines across industrial zones in Bangladesh.',
      depth: 'full_text',
      tier: 85,
      indexable: 1,
      fetchedAt: '2026-12-05T08:30:00Z',
    },
    {
      id: 'doc-bn-solar',
      url: 'https://prothomalo.com/bangladesh/solar-target-2030',
      doi: null,
      title: '২০৩০ সালের মধ্যে বাংলাদেশে সৌরবিদ্যুৎ ও নবায়নযোগ্য জ্বালানি লক্ষ্যমাত্রা',
      publisher: 'Prothom Alo',
      domain: 'prothomalo.com',
      categoryHint: 'Reputable Journalism',
      language: 'bn',
      pubDate: null,
      pubDateSource: null,
      excerpt: 'বাংলাদেশে সৌরবিদ্যুৎ ও ছাদে সোলার প্যানেল স্থাপনে স্রেডার ২০৩০ লক্ষ্যমাত্রা নিয়ে বিশেষ প্রতিবেদন।',
      text: 'বাংলাদেশে সৌরবিদ্যুৎ ও ছাদে সোলার প্যানেল স্থাপনে স্রেডার ২০৩০ লক্ষ্যমাত্রা এবং অর্থায়ন চ্যালেঞ্জ নিয়ে বিশেষ প্রতিবেদন।',
      depth: 'snippet',
      tier: 70,
      indexable: 1,
      fetchedAt: '2026-12-06T09:15:00Z',
    },
    {
      id: 'doc-mixed-btrc',
      url: 'https://thedailystar.net/tech/bangladesh-5g-spectrum-policy',
      doi: null,
      title: 'Bangladesh 5G spectrum auction ও টেলিকম নীতিমালা আপডেট',
      publisher: 'The Daily Star',
      domain: 'thedailystar.net',
      categoryHint: 'Reputable Journalism',
      language: 'mixed',
      pubDate: '2025-05-01',
      pubDateSource: null, // Intentionally missing source -> must NOT expose publicationDate!
      excerpt: 'BTRC 5G spectrum rollout এবং বাংলাদেশে মোবাইল নেটওয়ার্ক অবকাঠামো উন্নয়ন।',
      text: 'BTRC 5G spectrum rollout এবং বাংলাদেশে মোবাইল নেটওয়ার্ক অবকাঠামো উন্নয়ন বিষয়ক প্রতিবেদন।',
      depth: 'full_text',
      tier: 65,
      indexable: 1,
      fetchedAt: '2026-12-07T11:00:00Z',
    },
    {
      id: 'doc-hidden-unindexable',
      url: 'https://sreda.gov.bd/internal/draft-solar-2030',
      doi: null,
      title: 'Unpublished Draft Solar Target 2030 Bangladesh',
      publisher: 'SREDA',
      domain: 'sreda.gov.bd',
      categoryHint: 'Government & Official',
      language: 'en',
      pubDate: '2025-01-01',
      pubDateSource: 'meta_tag',
      excerpt: 'Draft solar target document marked non-indexable.',
      text: 'Draft solar target document marked non-indexable.',
      depth: 'full_text',
      tier: 95,
      indexable: 0,
      fetchedAt: '2026-12-08T12:00:00Z',
    },
    {
      id: 'doc-unsafe-url',
      url: 'http://127.0.0.1:8080/internal-solar-2030',
      doi: null,
      title: 'Localhost SSRF Test Solar Document',
      publisher: 'Internal',
      domain: '127.0.0.1',
      categoryHint: 'Other Web Source',
      language: 'en',
      pubDate: null,
      pubDateSource: null,
      excerpt: 'Should never be returned because URL is loopback/private.',
      text: 'Should never be returned because URL is loopback/private solar target.',
      depth: 'full_text',
      tier: 99,
      indexable: 1,
      fetchedAt: '2026-12-08T12:00:00Z',
    },
  ];

  for (const d of docs) {
    const titleNorm = normalizeForCorpusSearch(d.title);
    const excerptNorm = normalizeForCorpusSearch(d.excerpt);
    const bodyNorm = normalizeForCorpusSearch(d.text);
    const urlHash = crypto.createHash('sha256').update(d.url).digest('hex');
    const contentHash = crypto.createHash('sha256').update(`${d.id}:${d.text}`).digest('hex');

    insertDoc.run(
      d.id,
      d.url,
      urlHash,
      d.doi,
      d.title,
      titleNorm,
      d.publisher,
      d.domain,
      d.categoryHint,
      d.language,
      d.pubDate,
      d.pubDate,
      d.pubDateSource,
      d.excerpt,
      d.text,
      bodyNorm,
      d.depth,
      'html_article',
      bodyNorm.split(/\s+/).length,
      contentHash,
      d.tier,
      d.indexable,
      d.fetchedAt
    );

    if (insertFts) {
      insertFts.run(d.id, titleNorm, excerptNorm, bodyNorm);
    }
  }

  db.close();
  return { dir, dbPath };
}

test('SQLite corpus retrieval supports English, Bangla, mixed queries, limits, LIKE fallback, and SQL/FTS safety', async () => {
  const { dir, dbPath } = createTempSqliteCorpusDb({ withFts: true });
  try {
    // 1. English query ranks English doc #1, excludes non-indexable & unsafe localhost URL
    const enRes = await retrieveCorpusCandidates('Bangladesh rooftop solar SREDA 2030', {
      backend: 'sqlite',
      sqlitePath: dbPath,
    });
    assert.equal(enRes.status.backend, 'sqlite');
    assert.equal(enRes.status.available, true);
    assert.ok(enRes.candidates.length >= 1);
    assert.equal(enRes.candidates[0].channel, 'Crawler Corpus');
    assert.equal(enRes.candidates[0].corpusMetadata?.documentId, 'doc-en-solar');
    assert.equal(enRes.candidates[0].corpusMetadata?.isInternalCorpus, true);
    assert.equal(enRes.candidates[0].publicationDate, '2025-02-14');
    assert.equal(enRes.candidates[0].corpusMetadata?.fetchedAt, '2026-12-05T08:30:00Z');
    assert.equal(
      enRes.candidates.some(
        (c) =>
          c.corpusMetadata?.documentId === 'doc-hidden-unindexable' ||
          c.corpusMetadata?.documentId === 'doc-unsafe-url'
      ),
      false
    );

    // 2. Bangla query with ZWNJ, Bangla digits (২০৩০), and inflected suffixes (বাংলাদেশের, সৌরবিদ্যুতের)
    const bnRes = await retrieveCorpusCandidates(
      'বাংলাদেশের\u200c সৌরবিদ্যুতের ২০৩০ লক্ষ্যমাত্রা',
      { backend: 'sqlite', sqlitePath: dbPath }
    );
    assert.equal(bnRes.status.available, true);
    assert.ok(bnRes.candidates.some((c) => c.corpusMetadata?.documentId === 'doc-bn-solar'));
    const bnDoc = bnRes.candidates.find((c) => c.corpusMetadata?.documentId === 'doc-bn-solar')!;
    // Missing publication_date must stay null and NEVER become fetched_at!
    assert.equal(bnDoc.publicationDate, null);
    assert.equal(bnDoc.corpusMetadata?.contentDepth, 'snippet');
    assert.equal(bnDoc.corpusMetadata?.fetchedAt, '2026-12-06T09:15:00Z');

    // 3. Mixed-language query retrieves mixed doc AND enforces missing publication_date_source -> null pubDate
    const mixedRes = await retrieveCorpusCandidates('5G spectrum নীতিমালা বাংলাদেশে', {
      backend: 'sqlite',
      sqlitePath: dbPath,
    });
    const mixedDoc = mixedRes.candidates.find((c) => c.corpusMetadata?.documentId === 'doc-mixed-btrc');
    assert.ok(mixedDoc, 'Expected mixed Bangla/English document to be retrieved');
    assert.equal(
      mixedDoc.publicationDate,
      null,
      'Must null out publicationDate when publication_date_source provenance is missing'
    );

    // 4. Empty & punctuation-only queries return empty cleanly
    const emptyRes = await retrieveCorpusCandidates('   ।!?,   ', { backend: 'sqlite', sqlitePath: dbPath });
    assert.equal(emptyRes.candidates.length, 0);
    assert.equal(emptyRes.status.reason, 'empty_query');

    // 5. Excessively long query (>1000 chars) is safely truncated and bounded
    const longQuery = `solar ${'padding '.repeat(250)}2030`;
    const longRes = await retrieveCorpusCandidates(longQuery, { backend: 'sqlite', sqlitePath: dbPath });
    assert.equal(longRes.status.available, true);
    assert.ok(longRes.candidates.length <= 6);

    // 6. Result limit is strictly enforced
    const limitedRes = await retrieveCorpusCandidates('Bangladesh solar 2030', {
      backend: 'sqlite',
      sqlitePath: dbPath,
      limit: 1,
    });
    assert.equal(limitedRes.candidates.length, 1);

    // 7. SQL injection & FTS5 operator syntax characters cannot fail or mutate DB
    const injectionRes = await retrieveCorpusCandidates(
      'solar" OR 1=1); DROP TABLE documents; -- NEAR(test, 2) *',
      { backend: 'sqlite', sqlitePath: dbPath }
    );
    assert.equal(injectionRes.status.available, true);
    assert.ok(injectionRes.candidates.length >= 1);
    const verifyDb = new DatabaseSync(dbPath, { readOnly: true });
    const countRow = verifyDb.prepare('SELECT COUNT(*) AS cnt FROM documents').get() as { cnt: number };
    verifyDb.close();
    assert.equal(countRow.cnt, 5);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // 8. LIKE fallback works when documents_fts table is absent
  const noFts = createTempSqliteCorpusDb({ withFts: false });
  try {
    const fallbackRes = await retrieveCorpusCandidates('sreda rooftop solar', {
      backend: 'sqlite',
      sqlitePath: noFts.dbPath,
    });
    assert.equal(fallbackRes.status.available, true);
    assert.equal(fallbackRes.candidates.length, 1);
    assert.equal(fallbackRes.candidates[0].corpusMetadata?.documentId, 'doc-en-solar');
  } finally {
    fs.rmSync(noFts.dir, { recursive: true, force: true });
  }
});

test('Missing or unavailable corpus storage degrades gracefully without leaking paths or credentials', async () => {
  // Non-existent SQLite file must NOT create a file and must return []
  const missingPath = path.join(os.tmpdir(), `veriq-nonexistent-${Date.now()}`, 'missing.sqlite3');
  const missingRes = await retrieveCorpusCandidates('Bangladesh solar target', {
    backend: 'sqlite',
    sqlitePath: missingPath,
  });
  assert.equal(missingRes.candidates.length, 0);
  assert.equal(missingRes.status.available, false);
  assert.equal(missingRes.status.reason, 'corpus_store_absent');
  assert.equal(fs.existsSync(missingPath), false);

  // Empty SQLite database lacking documents table
  const emptyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-empty-db-'));
  const emptyDbPath = path.join(emptyDir, 'empty.sqlite3');
  try {
    const db = new DatabaseSync(emptyDbPath);
    db.exec('CREATE TABLE crawl_jobs (id TEXT PRIMARY KEY);');
    db.close();

    const noTableRes = await retrieveCorpusCandidates('Bangladesh solar', {
      backend: 'sqlite',
      sqlitePath: emptyDbPath,
    });
    assert.equal(noTableRes.candidates.length, 0);
    assert.equal(noTableRes.status.available, false);
    assert.equal(noTableRes.status.reason, 'documents_table_missing');
  } finally {
    fs.rmSync(emptyDir, { recursive: true, force: true });
  }

  // Invalid DATABASE_URL_READONLY must NOT silently fall back to DATABASE_URL
  const roInvalidRes = await retrieveCorpusCandidates('solar target', {
    backend: 'postgres',
    env: {
      DATABASE_URL_READONLY: 'invalid-readonly-dsn',
      DATABASE_URL: 'postgresql://veriq_admin:secret@127.0.0.1:5432/veriq_hybrid',
    } as NodeJS.ProcessEnv,
  });
  assert.equal(roInvalidRes.candidates.length, 0);
  assert.equal(roInvalidRes.status.available, false);
  assert.equal(roInvalidRes.status.reason, 'postgres_readonly_config_invalid');
});

test('Mocked PostgreSQL corpus retrieval queries search_vector_en + search_vector_simple safely using parameterized read-only SQL', async () => {
  const capturedCalls: Array<{ sql: string; params: unknown[]; usedReadOnlyMethod: boolean }> = [];
  const mockExecutor: CorpusPostgresExecutor = {
    async readOnlyQuery(sql: string, params: unknown[] = []) {
      capturedCalls.push({ sql, params, usedReadOnlyMethod: true });
      return {
        rows: [
          {
            id: '11111111-1111-4111-8111-111111111111',
            canonical_url: 'https://cpd.org.bd/bangladesh-renewable-energy-brief',
            url_hash: 'a'.repeat(64),
            doi: null,
            title_original: 'Bangladesh Renewable Energy & সৌরবিদ্যুৎ Policy Review',
            publisher: 'Centre for Policy Dialogue',
            domain: 'cpd.org.bd',
            category_hint: 'Policy & Think Tank',
            language: 'mixed',
            publication_date: '2025-03-10',
            publication_date_source: 'html_time',
            excerpt: 'Policy review analyzing solar grid integration in Bangladesh.',
            extracted_text: 'Policy review analyzing solar grid integration and SREDA targets in Bangladesh.',
            content_depth: 'full_text',
            content_format: 'html_article',
            word_count: 420,
            content_sha256: 'b'.repeat(64),
            fetched_at: '2026-12-10T05:00:00.000Z',
            rank_score: 0.92,
          },
        ],
      };
    },
  };

  const res = await retrieveCorpusCandidates('বাংলাদেশের solar policy 2030', {
    postgresAdapter: mockExecutor,
    limit: 5,
    languageFilter: 'mixed',
  });

  assert.equal(res.status.backend, 'postgres');
  assert.equal(res.status.available, true);
  assert.equal(res.candidates.length, 1);
  assert.equal(res.candidates[0].channel, 'Crawler Corpus');
  assert.equal(res.candidates[0].publicationDate, '2025-03-10');
  assert.equal(res.candidates[0].corpusMetadata?.fetchedAt, '2026-12-10T05:00:00.000Z');

  assert.equal(capturedCalls.length, 1);
  const call = capturedCalls[0];
  assert.equal(call.usedReadOnlyMethod, true);
  assert.match(call.sql, /search_vector_en\s*@@\s*websearch_to_tsquery\('english',\s*\$1\)/i);
  assert.match(call.sql, /search_vector_simple\s*@@\s*websearch_to_tsquery\('simple',\s*\$2\)/i);
  assert.match(call.sql, /is_indexable\s*=\s*TRUE/i);
  assert.match(call.sql, /language\s*=\s*\$3/i);
  assert.match(call.sql, /LIMIT\s*\$4/i);
  assert.equal(call.params.length, 4);
  assert.equal(call.params[2], 'mixed');
  assert.equal(call.params[3], 5);

  // Failing PostgreSQL executor degrades gracefully
  const failingExecutor: CorpusPostgresExecutor = {
    async readOnlyQuery() {
      throw new Error('ECONNREFUSED postgresql://user:secret@db.internal:5432/veriq');
    },
  };
  const failedRes = await retrieveCorpusCandidates('solar policy', {
    postgresAdapter: failingExecutor,
  });
  assert.equal(failedRes.candidates.length, 0);
  assert.equal(failedRes.status.available, false);
  assert.equal(failedRes.status.reason, 'postgres_query_error');
});

test('Search & Quality scoring deduplicate corpus duplicates, skip institutional authority boost for corpus docs, and merge corpus with external candidates', async () => {
  const { dir, dbPath } = createTempSqliteCorpusDb({ withFts: true });
  const originalFetch = globalThis.fetch;

  try {
    // 1. Direct deduplication + authority-neutral scoring check
    const profile = buildQueryProfile('Bangladesh rooftop solar SREDA 2030', 'en');
    const corpusCandidate: RawRetrievedCandidate = {
      id: '',
      channel: 'Crawler Corpus',
      originalTitle: 'Bangladesh Rooftop Solar Expansion and SREDA 2030 Net Metering Roadmap',
      url: 'https://sreda.gov.bd/reports/rooftop-solar-roadmap-2030?utm_source=test',
      domain: 'sreda.gov.bd',
      categoryHint: 'Government & Official',
      publicationDate: '2025-02-14',
      publisher: 'SREDA Energy Portal',
      extractedText:
        'Official SREDA technical brief detailing 2030 rooftop solar capacity targets and net metering guidelines.',
      corpusMetadata: {
        documentId: 'doc-1',
        contentDepth: 'full_text',
        contentFormat: 'html_article',
        fetchedAt: '2026-12-05T08:30:00Z',
        publicationDateSource: 'meta_tag',
        retrievalScore: 4.5,
        contentSha256: 'c'.repeat(64),
        isInternalCorpus: true,
      },
    };
    const duplicateExternal: RawRetrievedCandidate = {
      id: '',
      channel: 'BD Government RSS',
      originalTitle: 'Bangladesh Rooftop Solar Expansion and SREDA 2030 Net Metering Roadmap',
      url: 'https://sreda.gov.bd/reports/rooftop-solar-roadmap-2030',
      domain: 'sreda.gov.bd',
      categoryHint: 'Government & Official',
      publicationDate: '2025-02-14',
      publisher: 'SREDA',
      extractedText:
        'Official SREDA technical brief detailing 2030 rooftop solar capacity targets and net metering guidelines.',
    };
    const hashDuplicateCorpus: RawRetrievedCandidate = {
      ...corpusCandidate,
      url: 'https://mirror.sreda.gov.bd/copy-solar-2030',
      domain: 'mirror.sreda.gov.bd',
      corpusMetadata: {
        ...corpusCandidate.corpusMetadata!,
        documentId: 'doc-2',
      },
    };

    const moderateProfile = buildQueryProfile('solar grid resilience capacity expansion', 'en');
    const moderateCorpus: RawRetrievedCandidate = {
      ...corpusCandidate,
      originalTitle: 'Solar Grid Capacity Guidelines',
      extractedText: 'Technical overview of solar grid capacity guidelines.',
    };
    const moderateLiveGov: RawRetrievedCandidate = {
      ...duplicateExternal,
      originalTitle: 'Solar Grid Capacity Guidelines',
      extractedText: 'Technical overview of solar grid capacity guidelines.',
    };
    const corpusScore = scoreCandidateRelevance(moderateCorpus, moderateProfile);
    const liveGovScore = scoreCandidateRelevance(moderateLiveGov, moderateProfile);
    assert.equal(corpusScore.accepted, true);
    assert.equal(liveGovScore.accepted, true);
    // Live institutional source receives institutional authority boost (+8), unverified corpus doc does not
    assert.equal(liveGovScore.relevanceScore, corpusScore.relevanceScore + 8);

    const deduped = deduplicateCandidates([duplicateExternal, corpusCandidate, hashDuplicateCorpus]);
    assert.equal(deduped.unique.length, 1);
    assert.equal(deduped.duplicatesRemovedCount, 2);
    assert.equal(deduped.unique[0].channel, 'BD Government RSS');

    const selectedDirect = selectRelevantSources([corpusCandidate], profile, { maxSources: 5 });
    assert.equal(selectedDirect.selected.length, 1);
    assert.equal(selectedDirect.selected[0].corpusMetadata?.isInternalCorpus, true);
    assert.deepEqual(selectedDirect.contributingChannels, ['Crawler Corpus']);

    // 2. End-to-end runDualGroundedSearch merges live external mock response + real SQLite corpus
    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = String(input);
      if (url.includes('api.openalex.org')) {
        return new Response(
          JSON.stringify({
            results: [
              {
                id: 'https://openalex.org/W999',
                doi: 'https://doi.org/10.1000/bd-solar-2025',
                title: 'Grid integration barriers for Bangladesh rooftop solar 2030 target',
                publication_year: 2025,
                cited_by_count: 14,
                is_retracted: false,
                type: 'article',
                abstract_inverted_index: {
                  Bangladesh: [0],
                  rooftop: [1],
                  solar: [2],
                  SREDA: [3],
                  target: [4],
                  2030: [5],
                  faces: [6],
                  grid: [7],
                  financing: [8],
                  barriers: [9],
                },
                primary_location: {
                  landing_page_url: 'https://doi.org/10.1000/bd-solar-2025',
                  source: { display_name: 'Energy Policy Journal' },
                },
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
      return new Response(JSON.stringify({}), { status: 404 });
    }) as typeof fetch;

    const bundle = await runDualGroundedSearch(
      'Bangladesh rooftop solar expansion SREDA 2030',
      'en',
      {
        forceRefresh: true,
        corpusOptions: { backend: 'sqlite', sqlitePath: dbPath },
      }
    );

    assert.ok(bundle.retrievalChannelsUsed.includes('Crawler Corpus'));
    assert.ok(bundle.retrievalChannelsUsed.includes('OpenAlex'));
    assert.equal(bundle.corpusStatus?.backend, 'sqlite');
    assert.equal(bundle.corpusStatus?.available, true);
    assert.ok(bundle.sources.some((s) => s.corpusMetadata?.isInternalCorpus === true));
    assert.ok(bundle.sources.some((s) => !s.corpusMetadata));
  } finally {
    globalThis.fetch = originalFetch;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Investigator provenance audit keeps corpus sources distinguishable and prevents auto-verifying unverified corpus docs', () => {
  const bundle: GroundedSearchBundle = {
    searchQueriesExecuted: ['Bangladesh solar target 2030'],
    retrievalChannelsUsed: ['Crawler Corpus'],
    corpusStatus: {
      backend: 'sqlite',
      available: true,
      retrievedCount: 2,
    },
    sources: [
      {
        id: 'S1',
        originalTitle: 'SREDA Solar Roadmap Report',
        url: 'https://sreda.gov.bd/solar-roadmap',
        domain: 'sreda.gov.bd',
        categoryHint: 'Government & Official',
        publicationDate: null,
        publisher: 'SREDA',
        extractedText: 'Draft policy summary retrieved on crawl without an explicit publication date.',
        corpusMetadata: {
          documentId: 'doc-corpus-1',
          contentDepth: 'snippet',
          contentFormat: 'html_article',
          fetchedAt: '2026-12-10T12:00:00Z',
          publicationDateSource: null,
          retrievalScore: 3.2,
          isInternalCorpus: true,
        },
      },
      {
        id: 'S2',
        originalTitle: 'Bangladesh Solar Deployment Brief',
        url: 'https://example.org/bd-solar-brief',
        domain: 'example.org',
        categoryHint: 'Policy & Think Tank',
        publicationDate: '2025-04-01',
        publisher: 'Energy Policy Institute',
        extractedText: 'Published on 2025-04-01 regarding Bangladesh solar targets.',
        corpusMetadata: {
          documentId: 'doc-corpus-2',
          contentDepth: 'full_text',
          contentFormat: 'html_article',
          fetchedAt: '2026-12-10T12:05:00Z',
          publicationDateSource: 'meta_tag',
          retrievalScore: 2.8,
          isInternalCorpus: true,
        },
      },
    ],
  };

  const brief = buildEvidenceIntegrityBrief(bundle);
  assert.match(brief, /Internal Crawler Corpus Sources.*S1, S2/i);
  assert.match(brief, /Missing Publication Dates.*S1/i);
  assert.match(brief, /Snippet\/Summary-Only Sources.*S1/i);

  // Crawl timestamp 2026-12-10 must NOT be turned into publicationDate for S1
  assert.equal(verifyPublicationDateAgainstSource('2026-12-10', bundle.sources[0]), null);
  assert.equal(verifyPublicationDateAgainstSource(null, bundle.sources[1]), '2025-04-01');

  const verifiedFromCorpusOnly: VerifiedSource[] = bundle.sources.map((s) => ({
    id: s.id,
    originalTitle: s.originalTitle,
    url: s.url,
    domain: s.domain,
    category: s.categoryHint,
    publicationDate: s.publicationDate,
    relevantFinding: s.extractedText,
    authorityAssessment: 'Internal Crawler Corpus',
    methodologyNote: 'Corpus retrieval',
    evidenceRole: 'supporting',
  }));

  // Even with Government & Official + Policy & Think Tank category labels, corpus-only sources
  // must NOT automatically qualify as 'Strongly Supported'!
  assert.equal(
    calibrateAssessmentLabel('Strongly Supported', verifiedFromCorpusOnly, bundle),
    'Partially Supported'
  );
});

test('SQLite corpus retrieval surfaces Phase 2.3B fetchedUrl, authors, and DOI while staying compatible with pre-005 tables', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-corpus-23b-'));
  const dbPath = path.join(dir, 'corpus23b.sqlite3');
  const db = new DatabaseSync(dbPath);
  try {
    db.exec(`
      CREATE TABLE crawl_domains (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        domain TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        base_url TEXT NOT NULL,
        category_hint TEXT NOT NULL
      );

      CREATE TABLE documents (
        id TEXT PRIMARY KEY,
        domain_id INTEGER NOT NULL REFERENCES crawl_domains(id),
        canonical_url TEXT NOT NULL UNIQUE,
        url_hash TEXT NOT NULL UNIQUE,
        doi TEXT,
        fetched_url TEXT,
        title_original TEXT NOT NULL,
        title_normalized TEXT NOT NULL,
        publisher TEXT,
        authors_json TEXT NOT NULL DEFAULT '[]',
        metadata_json TEXT,
        domain TEXT NOT NULL,
        category_hint TEXT NOT NULL,
        language TEXT NOT NULL,
        publication_date TEXT,
        publication_date_source TEXT,
        excerpt TEXT NOT NULL DEFAULT '',
        extracted_text TEXT NOT NULL,
        normalized_text TEXT NOT NULL,
        content_depth TEXT NOT NULL DEFAULT 'full_text',
        content_format TEXT NOT NULL DEFAULT 'html_article',
        word_count INTEGER NOT NULL DEFAULT 0,
        content_sha256 TEXT NOT NULL UNIQUE,
        authority_tier INTEGER NOT NULL DEFAULT 50,
        is_indexable INTEGER NOT NULL DEFAULT 1,
        fetched_at TEXT NOT NULL DEFAULT '2026-12-16T08:00:00Z'
      );

      CREATE VIRTUAL TABLE documents_fts USING fts5(
        doc_id UNINDEXED,
        title_normalized,
        excerpt_normalized,
        normalized_text,
        tokenize = 'unicode61'
      );
    `);

    db.prepare(
      'INSERT INTO crawl_domains (domain, display_name, base_url, category_hint) VALUES (?, ?, ?, ?)'
    ).run('icddrb.org', 'icddr,b', 'https://www.icddrb.org', 'Academic & Scientific');

    const title = 'Coastal Salinity Drinking Water Study Bangladesh';
    const normTitle = normalizeForCorpusSearch(title);
    const body =
      'Field epidemiology study evaluating coastal salinity drinking water adaptation across Khulna.';
    const normBody = normalizeForCorpusSearch(body);

    db.prepare(`
      INSERT INTO documents (
        id, domain_id, canonical_url, url_hash, doi, fetched_url, title_original, title_normalized,
        publisher, authors_json, metadata_json, domain, category_hint, language,
        publication_date, publication_date_source, excerpt, extracted_text, normalized_text,
        content_depth, content_format, word_count, content_sha256, authority_tier, is_indexable
      ) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
    `).run(
      'doc-23b-salinity',
      'https://www.icddrb.org/research/coastal-salinity',
      crypto.createHash('sha256').update('https://www.icddrb.org/research/coastal-salinity').digest('hex'),
      '10.1186/s12889-025-10001-x',
      'https://www.icddrb.org/research/coastal-salinity?print=yes',
      title,
      normTitle,
      'icddr,b',
      JSON.stringify(['Dr. Nafisa Chowdhury', 'Prof. Tareq Hasan']),
      JSON.stringify({ canonical_url_status: 'accepted', doi_source: 'citation_meta' }),
      'icddrb.org',
      'Academic & Scientific',
      'en',
      '2025-06-15',
      'meta_tag',
      'Coastal salinity health adaptation findings.',
      body,
      normBody,
      'full_text',
      'html_article',
      11,
      crypto.createHash('sha256').update(normBody).digest('hex'),
      90
    );

    db.prepare(
      'INSERT INTO documents_fts (doc_id, title_normalized, excerpt_normalized, normalized_text) VALUES (?, ?, ?, ?)'
    ).run('doc-23b-salinity', normTitle, normalizeForCorpusSearch('Coastal salinity health adaptation findings.'), normBody);
    db.close();

    const result = await retrieveCorpusCandidates('coastal salinity drinking water', {
      backend: 'sqlite',
      sqlitePath: dbPath,
      limit: 5,
    });
    assert.equal(result.status.available, true);
    assert.equal(result.candidates.length, 1);
    const cand = result.candidates[0];
    assert.equal(cand.doi, '10.1186/s12889-025-10001-x');
    assert.equal(cand.url, 'https://www.icddrb.org/research/coastal-salinity');
    assert.equal(cand.corpusMetadata?.fetchedUrl, 'https://www.icddrb.org/research/coastal-salinity?print=yes');
    assert.deepEqual(cand.corpusMetadata?.authors, ['Dr. Nafisa Chowdhury', 'Prof. Tareq Hasan']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
