import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import http from 'node:http';
import { createVeriqApp } from '../server.js';
import {
  buildConversationContextBlock,
  hashConversationContext,
  resolveContextualRetrievalQuery,
  selectBoundedConversationContext,
} from '../server/services/conversationContext.js';
import { generateUuidV7 } from '../server/services/idGenerator.js';
import type {
  ConversationTurnContext,
  InvestigationReport,
  Language,
  WebSearchResponse,
} from '../src/types/veriq.js';

interface TestServerHandle {
  baseUrl: string;
  close: () => Promise<void>;
}

async function startTestApp(options: {
  sqlitePath: string;
  runSearch: NonNullable<Parameters<typeof createVeriqApp>[0]>['runSearch'];
  runInvestigate: NonNullable<Parameters<typeof createVeriqApp>[0]>['runInvestigate'];
}): Promise<TestServerHandle> {
  const { app, historyStore, threadStore } = await createVeriqApp({
    sqlitePath: options.sqlitePath,
    skipFrontendMiddleware: true,
    autoStartJobWorker: false,
    runSearch: options.runSearch,
    runInvestigate: options.runInvestigate,
    getEnv: () => ({
      ...process.env,
      NODE_ENV: 'test',
      VERIQ_STORAGE_BACKEND: 'sqlite',
      DISABLE_HMR: 'true',
    }),
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  return {
    baseUrl,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await threadStore.close();
      await historyStore.close();
    },
  };
}

function makeFakeSearchResult(query: string, lang: Language = 'en'): WebSearchResponse {
  return {
    id: generateUuidV7(),
    query,
    detectedLanguage: lang,
    responseLanguage: lang,
    createdAt: new Date().toISOString(),
    overview: `Search summary for: ${query}`,
    keyTakeaways: [`Key point about ${query}`],
    searchQueriesExecuted: [query],
    sources: [
      {
        id: 'S1',
        originalTitle: `Source for ${query}`,
        publisher: 'Example Journal',
        domain: 'example.org',
        url: 'https://example.org/article',
        category: 'Reputable Journalism',
        publicationDate: '2026-01-15',
        snippet: `Reported facts regarding ${query}.`,
        relevanceNote: 'Direct match.',
      },
    ],
  };
}

function makeFakeReport(query: string, lang: Language = 'en'): InvestigationReport {
  return {
    id: generateUuidV7(),
    query,
    detectedLanguage: lang,
    reportLanguage: lang,
    createdAt: new Date().toISOString(),
    assessment: 'Partially Supported',
    assessmentRationale: `Evidence partially supports claim: ${query}`,
    searchQueriesExecuted: [query],
    questionAnalysis: {
      mainClaim: query,
      context: 'Test investigation context.',
      subtopics: ['Evidence'],
    },
    sections: {
      directAnswer: `Verified answer for: ${query}`,
      supportingEvidence: [
        {
          id: 'E1',
          claim: `Supporting finding for ${query}`,
          sourceFinding: 'Source indicates partial support.',
          interpretation: 'Needs corroboration.',
          directness: 'direct',
          sourceIds: ['S1'],
        },
      ],
      contradictingEvidence: [],
      sourceAnalysis: [
        {
          id: 'S1',
          originalTitle: `Primary Source for ${query}`,
          publisher: 'Example Institute',
          domain: 'example.edu',
          url: 'https://example.edu/paper',
          category: 'Academic & Scientific',
          publicationDate: '2026-02-01',
          relevantFinding: 'Relevant finding excerpt.',
          authorityAssessment: 'Peer-reviewed test source.',
          methodologyNote: 'Test fixture source.',
          evidenceRole: 'supporting',
        },
      ],
      evidenceAssessment: {
        strength: 'Moderate',
        limitations: 'Single test source.',
        sourceIndependence: 'Test mock only.',
        agreementAndDisagreement: 'Consistent in fixture.',
        unresolvedQuestions: [`What more is known about ${query}?`],
      },
      finalAssessment: `Final assessment for: ${query}`,
    },
    evidenceMap: {
      nodes: [],
      edges: [],
    },
    processTrace: [],
  };
}

function extractCookie(res: Response, prevCookie: string): string {
  const setCookies =
    typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : res.headers.get('set-cookie')
        ? [res.headers.get('set-cookie') as string]
        : [];
  const match = setCookies.find((c) => c.startsWith('veriq_history_sid='));
  return match ? match.split(';')[0] : prevCookie;
}

test('Tests 1-7: Single-thread lifecycle, context forwarding, mode switching, New Chat & restore', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-threads-'));
  const sqlitePath = path.join(tmpDir, 'test.sqlite');
  const capturedSearchContexts: Array<{ query: string; ctx: ConversationTurnContext[] }> = [];
  const capturedInvestigateContexts: Array<{ query: string; ctx: ConversationTurnContext[] }> = [];

  const handle = await startTestApp({
    sqlitePath,
    runSearch: async (query, lang, options) => {
      capturedSearchContexts.push({
        query,
        ctx: options?.conversationContext ?? [],
      });
      return {
        data: makeFakeSearchResult(query, lang ?? 'en'),
        cacheHit: false,
        ageSeconds: 0,
        ttlRemainingSeconds: 600,
        modelUsed: 'mock-search',
        usedFallback: false,
      };
    },
    runInvestigate: async (query, lang, options) => {
      capturedInvestigateContexts.push({
        query,
        ctx: options?.conversationContext ?? [],
      });
      return {
        data: makeFakeReport(query, lang ?? 'en'),
        cacheHit: false,
        ageSeconds: 0,
        ttlRemainingSeconds: 600,
        modelUsed: 'mock-investigate',
        usedFallback: false,
      };
    },
  });

  try {
    let cookie = '';
    const jsonHeaders = () => ({
      'Content-Type': 'application/json',
      'X-Requested-With': 'VERIQ-Client',
      ...(cookie ? { Cookie: cookie } : {}),
    });

    // Test 1: Create first thread + send first search message
    const createRes = await fetch(`${handle.baseUrl}/api/threads`, {
      method: 'POST',
      headers: jsonHeaders(),
      body: JSON.stringify({}),
    });
    assert.equal(createRes.status, 201);
    assert.equal(createRes.headers.get('cache-control'), 'no-store, private');
    cookie = extractCookie(createRes, cookie);
    assert(cookie.startsWith('veriq_history_sid='));
    const created = (await createRes.json()) as { thread: { id: string; title: string } };
    const thread1Id = created.thread.id;

    const m1Res = await fetch(`${handle.baseUrl}/api/threads/${thread1Id}/messages`, {
      method: 'POST',
      headers: jsonHeaders(),
      body: JSON.stringify({
        content: 'What is renewable energy adoption in Bangladesh?',
        messageType: 'search',
        uiLanguage: 'en',
        clientRequestId: generateUuidV7(),
      }),
    });
    assert.equal(m1Res.status, 201);
    const m1 = (await m1Res.json()) as {
      thread: { id: string; title: string; messageCount: number };
      userMessage: { seq: number };
      assistantMessage: { seq: number };
    };
    assert.equal(m1.thread.id, thread1Id);
    assert.equal(m1.thread.title, 'What is renewable energy adoption in Bangladesh?');
    assert.equal(m1.thread.messageCount, 2);
    assert.deepEqual([m1.userMessage.seq, m1.assistantMessage.seq], [1, 2]);
    assert.equal(capturedSearchContexts[0].ctx.length, 0);

    // Test 2 & 5: Second message switches Search -> Investigation in SAME thread with context
    const m2Res = await fetch(`${handle.baseUrl}/api/threads/${thread1Id}/messages`, {
      method: 'POST',
      headers: jsonHeaders(),
      body: JSON.stringify({
        content: 'Why is it growing slowly?',
        messageType: 'investigation',
        uiLanguage: 'en',
        clientRequestId: generateUuidV7(),
      }),
    });
    assert.equal(m2Res.status, 201);
    const m2 = (await m2Res.json()) as {
      thread: { id: string; messageCount: number };
      userMessage: { seq: number };
      assistantMessage: { seq: number };
    };
    assert.equal(m2.thread.id, thread1Id);
    assert.equal(m2.thread.messageCount, 4);
    assert.deepEqual([m2.userMessage.seq, m2.assistantMessage.seq], [3, 4]);
    assert.equal(capturedInvestigateContexts[0].ctx.length, 2);
    assert.match(capturedInvestigateContexts[0].ctx[0].content, /renewable energy adoption/i);
    assert.equal(capturedInvestigateContexts[0].ctx[1].role, 'assistant');

    // Test 3: Third message switches back Investigation -> Search preserving all earlier messages
    const m3Res = await fetch(`${handle.baseUrl}/api/threads/${thread1Id}/messages`, {
      method: 'POST',
      headers: jsonHeaders(),
      body: JSON.stringify({
        content: 'Compare it with the previous policy target',
        messageType: 'search',
        uiLanguage: 'en',
        clientRequestId: generateUuidV7(),
      }),
    });
    assert.equal(m3Res.status, 201);
    const m3 = (await m3Res.json()) as {
      thread: { id: string; messageCount: number };
      userMessage: { seq: number };
      assistantMessage: { seq: number };
    };
    assert.equal(m3.thread.messageCount, 6);
    assert.deepEqual([m3.userMessage.seq, m3.assistantMessage.seq], [5, 6]);
    assert.equal(capturedSearchContexts[1].ctx.length, 4);

    // Test 6: Explicit New Chat creates a separate thread without deleting thread1
    const create2Res = await fetch(`${handle.baseUrl}/api/threads`, {
      method: 'POST',
      headers: jsonHeaders(),
      body: JSON.stringify({}),
    });
    assert.equal(create2Res.status, 201);
    const thread2Id = ((await create2Res.json()) as { thread: { id: string } }).thread.id;
    assert.notEqual(thread2Id, thread1Id);

    // Test 7: Listing and opening thread1 restores all 6 messages in order
    const listRes = await fetch(`${handle.baseUrl}/api/threads`, {
      headers: { Cookie: cookie },
    });
    assert.equal(listRes.status, 200);
    const list = (await listRes.json()) as { threads: Array<{ id: string }> };
    assert.equal(list.threads.length, 2);

    const detailRes = await fetch(`${handle.baseUrl}/api/threads/${thread1Id}`, {
      headers: { Cookie: cookie },
    });
    assert.equal(detailRes.status, 200);
    const detail = (await detailRes.json()) as {
      messages: Array<{ seq: number; role: string; messageType: string }>;
    };
    assert.equal(detail.messages.length, 6);
    assert.deepEqual(
      detail.messages.map((m) => m.seq),
      [1, 2, 3, 4, 5, 6]
    );
    assert.deepEqual(
      detail.messages.map((m) => m.messageType),
      ['search', 'search', 'investigation', 'investigation', 'search', 'search']
    );
  } finally {
    await handle.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Tests 8-13: Reload persistence, cross-session isolation, legacy history, concurrency, idempotency & failure safety', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-threads-sec-'));
  const sqlitePath = path.join(tmpDir, 'test.sqlite');
  let aiCallCount = 0;
  let shouldFail = false;

  const makeHandlers = () => ({
    runSearch: async (query: string, lang?: Language) => {
      aiCallCount += 1;
      await new Promise((resolve) => setTimeout(resolve, 15));
      if (shouldFail) {
        throw new Error('Simulated upstream failure');
      }
      return {
        data: makeFakeSearchResult(query, lang ?? 'en'),
        cacheHit: false,
        ageSeconds: 0,
        ttlRemainingSeconds: 600,
        modelUsed: 'mock-search',
        usedFallback: false,
      };
    },
    runInvestigate: async (query: string, lang?: Language) => {
      aiCallCount += 1;
      return {
        data: makeFakeReport(query, lang ?? 'en'),
        cacheHit: false,
        ageSeconds: 0,
        ttlRemainingSeconds: 600,
        modelUsed: 'mock-investigate',
        usedFallback: false,
      };
    },
  });

  let handle = await startTestApp({ sqlitePath, ...makeHandlers() });
  let cookieA = '';
  let cookieB = '';
  let threadAId = '';

  try {
    // Create Session A thread
    const createA = await fetch(`${handle.baseUrl}/api/threads`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'VERIQ-Client',
      },
      body: JSON.stringify({}),
    });
    assert.equal(createA.status, 201);
    cookieA = extractCookie(createA, cookieA);
    threadAId = ((await createA.json()) as { thread: { id: string } }).thread.id;

    // Test 10: Legacy /api/history stays intact alongside /api/threads
    const legacySave = await fetch(`${handle.baseUrl}/api/history`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'VERIQ-Client',
        Cookie: cookieA,
      },
      body: JSON.stringify({
        entry: {
          id: generateUuidV7(),
          type: 'search',
          query: 'Legacy history query',
          language: 'en',
          createdAt: new Date().toISOString(),
          sourceCount: 1,
          searchResult: makeFakeSearchResult('Legacy history query', 'en'),
        },
      }),
    });
    assert.equal(legacySave.status, 201);

    // Test 12: Retry idempotency with same clientRequestId
    const reqId = generateUuidV7();
    const firstSend = await fetch(`${handle.baseUrl}/api/threads/${threadAId}/messages`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'VERIQ-Client',
        Cookie: cookieA,
      },
      body: JSON.stringify({
        content: 'First idempotent question',
        messageType: 'search',
        uiLanguage: 'en',
        clientRequestId: reqId,
      }),
    });
    assert.equal(firstSend.status, 201);
    const countAfterFirst = aiCallCount;

    const retrySend = await fetch(`${handle.baseUrl}/api/threads/${threadAId}/messages`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'VERIQ-Client',
        Cookie: cookieA,
      },
      body: JSON.stringify({
        content: 'First idempotent question',
        messageType: 'search',
        uiLanguage: 'en',
        clientRequestId: reqId,
      }),
    });
    assert.equal(retrySend.status, 200);
    const retryBody = (await retrySend.json()) as { deduplicated: boolean };
    assert.equal(retryBody.deduplicated, true);
    assert.equal(aiCallCount, countAfterFirst);

    // Test 13: Failure does NOT insert a misleading assistant message; retry succeeds cleanly
    const failReqId = generateUuidV7();
    shouldFail = true;
    const failRes = await fetch(`${handle.baseUrl}/api/threads/${threadAId}/messages`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'VERIQ-Client',
        Cookie: cookieA,
      },
      body: JSON.stringify({
        content: 'Transiently failing query',
        messageType: 'search',
        uiLanguage: 'en',
        clientRequestId: failReqId,
      }),
    });
    assert(failRes.status >= 400);
    const afterFailDetail = (await (
      await fetch(`${handle.baseUrl}/api/threads/${threadAId}`, {
        headers: { Cookie: cookieA },
      })
    ).json()) as { messages: Array<{ role: string; content: string }> };
    const assistantAfterFail = afterFailDetail.messages.filter((m) => m.role === 'assistant');
    assert.equal(assistantAfterFail.length, 1);

    // Retry same clientRequestId once service recovers
    shouldFail = false;
    const recoverRes = await fetch(`${handle.baseUrl}/api/threads/${threadAId}/messages`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'VERIQ-Client',
        Cookie: cookieA,
      },
      body: JSON.stringify({
        content: 'Transiently failing query',
        messageType: 'search',
        uiLanguage: 'en',
        clientRequestId: failReqId,
      }),
    });
    assert.equal(recoverRes.status, 201);

    // Test 11: Concurrent requests keep deterministic monotonic seq ordering
    await Promise.all([
      fetch(`${handle.baseUrl}/api/threads/${threadAId}/messages`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
          Cookie: cookieA,
        },
        body: JSON.stringify({
          content: 'Concurrent turn A',
          messageType: 'search',
          uiLanguage: 'en',
          clientRequestId: generateUuidV7(),
        }),
      }),
      fetch(`${handle.baseUrl}/api/threads/${threadAId}/messages`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'VERIQ-Client',
          Cookie: cookieA,
        },
        body: JSON.stringify({
          content: 'Concurrent turn B',
          messageType: 'search',
          uiLanguage: 'en',
          clientRequestId: generateUuidV7(),
        }),
      }),
    ]);

    // Test 9: Session B cannot access or mutate Session A's thread
    const createB = await fetch(`${handle.baseUrl}/api/threads`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'VERIQ-Client',
      },
      body: JSON.stringify({}),
    });
    assert.equal(createB.status, 201);
    cookieB = extractCookie(createB, cookieB);

    const bGet = await fetch(`${handle.baseUrl}/api/threads/${threadAId}`, {
      headers: { Cookie: cookieB },
    });
    assert.equal(bGet.status, 404);

    const bPost = await fetch(`${handle.baseUrl}/api/threads/${threadAId}/messages`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'VERIQ-Client',
        Cookie: cookieB,
      },
      body: JSON.stringify({
        content: 'Unauthorized cross-session attempt',
        messageType: 'search',
      }),
    });
    assert.equal(bPost.status, 404);

    const bDel = await fetch(`${handle.baseUrl}/api/threads/${threadAId}`, {
      method: 'DELETE',
      headers: {
        'X-Requested-With': 'VERIQ-Client',
        Cookie: cookieB,
      },
    });
    assert.equal(bDel.status, 404);

    // CSRF rejection without header
    const noCsrf = await fetch(`${handle.baseUrl}/api/threads`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookieA },
      body: JSON.stringify({}),
    });
    assert.equal(noCsrf.status, 403);

    // Invalid UUID returns 400
    const badId = await fetch(`${handle.baseUrl}/api/threads/not-a-uuid`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(badId.status, 400);

    // Test 8: Restart server on same SQLite file — verify full conversation + legacy history persist
    await handle.close();
    handle = await startTestApp({ sqlitePath, ...makeHandlers() });

    const reloaded = await fetch(`${handle.baseUrl}/api/threads/${threadAId}`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(reloaded.status, 200);
    const reloadedBody = (await reloaded.json()) as {
      messages: Array<{ seq: number; role: string }>;
    };
    assert.equal(reloadedBody.messages.length, 8);
    assert.deepEqual(
      reloadedBody.messages.map((m) => m.seq),
      [1, 2, 3, 4, 5, 6, 7, 8]
    );

    const legacyList = await fetch(`${handle.baseUrl}/api/history`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(legacyList.status, 200);
    const legacyBody = (await legacyList.json()) as { entries: Array<{ query: string }> };
    assert.equal(legacyBody.entries.length, 1);
    assert.equal(legacyBody.entries[0].query, 'Legacy history query');
  } finally {
    await handle.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Conversation context helpers: truncation, anti-hallucination label, follow-up resolution & cache isolation', () => {
  const nowIso = new Date().toISOString();
  const longHistory: ConversationTurnContext[] = Array.from({ length: 12 }, (_, idx) => ({
    role: idx % 2 === 0 ? 'user' : 'assistant',
    messageType: idx % 2 === 0 ? 'search' : 'investigation',
    content: `Turn ${idx + 1} `.repeat(100),
    createdAt: nowIso,
  }));

  const bounded = selectBoundedConversationContext(longHistory, {
    maxTurns: 4,
    maxTotalChars: 1200,
    maxCharsPerMessage: 350,
  });
  assert(bounded.length <= 4 && bounded.length >= 1);
  assert(bounded.every((t) => t.content.length <= 350));

  const block = buildConversationContextBlock(bounded);
  assert.match(block, /NOT verified evidence/i);
  assert.match(block, /DO NOT treat prior assistant statements as independently verified/i);

  const hashA = hashConversationContext([
    { role: 'user', messageType: 'search', content: 'Topic A', createdAt: nowIso },
  ]);
  const hashB = hashConversationContext([
    { role: 'user', messageType: 'search', content: 'Topic B', createdAt: nowIso },
  ]);
  assert(hashA.length === 16);
  assert.notEqual(hashA, hashB);

  const anchoredEn = resolveContextualRetrievalQuery('Why did it happen?', [
    { role: 'user', messageType: 'search', content: '2026 inflation slowdown in Europe', createdAt: nowIso },
  ]);
  assert.match(anchoredEn, /2026 inflation slowdown in Europe/i);
  assert.match(anchoredEn, /Why did it happen\?/i);

  const anchoredBn = resolveContextualRetrievalQuery('এটা কেন হলো?', [
    { role: 'user', messageType: 'investigation', content: 'বাংলাদেশে সৌরবিদ্যুৎ উৎপাদন বৃদ্ধি', createdAt: nowIso },
  ]);
  assert.match(anchoredBn, /সৌরবিদ্যুৎ/);
  assert.match(anchoredBn, /এটা কেন হলো\?/);
});

test('Migration 009 static safety checks', () => {
  const migrationPath = path.resolve('db/migrations/009_conversational_chat_threads.sql');
  const sql = fs.readFileSync(migrationPath, 'utf8');
  const sqlNoComments = sql.replace(/--.*$/gm, '');
  assert.match(sqlNoComments, /CREATE TABLE IF NOT EXISTS public\.chat_threads/i);
  assert.match(sqlNoComments, /CREATE TABLE IF NOT EXISTS public\.chat_messages/i);
  assert.match(sqlNoComments, /FOREIGN KEY \(session_id, thread_id\)/i);
  assert.match(sqlNoComments, /ON DELETE CASCADE/i);
  assert.match(sqlNoComments, /UNIQUE \(thread_id, seq\)/i);
  assert.match(sqlNoComments, /uq_chat_messages_thread_req_role/i);
  assert.match(sqlNoComments, /veriq_api_history/);
  assert.match(sqlNoComments, /INSERT INTO public\.schema_migrations/i);
  assert.doesNotMatch(sqlNoComments, /\bDROP\s+TABLE\b/i);
  assert.doesNotMatch(sqlNoComments, /\bTRUNCATE\b/i);
});
