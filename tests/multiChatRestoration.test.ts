import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createVeriqApp } from '../server.js';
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
    overview: `Overview for ${query}`,
    keyTakeaways: [`Takeaway for ${query}`],
    searchQueriesExecuted: [query],
    sources: [
      {
        id: 'S1',
        originalTitle: `Source for ${query}`,
        publisher: 'Example Journal',
        domain: 'example.org',
        url: 'https://example.org/source',
        category: 'Reputable Journalism',
        publicationDate: '2026-03-01',
        snippet: `Facts about ${query}`,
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
    assessment: 'Strongly Supported',
    assessmentRationale: `Supported evidence for ${query}`,
    searchQueriesExecuted: [query],
    questionAnalysis: {
      mainClaim: query,
      context: 'Multi-chat isolation test fixture.',
      subtopics: ['Evidence'],
    },
    sections: {
      directAnswer: `Direct answer for ${query}`,
      supportingEvidence: [
        {
          id: 'E1',
          claim: `Claim for ${query}`,
          sourceFinding: `Finding for ${query}`,
          interpretation: 'Consistent.',
          directness: 'direct',
          sourceIds: ['S1'],
        },
      ],
      contradictingEvidence: [],
      sourceAnalysis: [
        {
          id: 'S1',
          originalTitle: `Report source for ${query}`,
          publisher: 'Example Institute',
          domain: 'example.edu',
          url: 'https://example.edu/report',
          category: 'Academic & Scientific',
          publicationDate: '2026-03-10',
          relevantFinding: `Excerpt for ${query}`,
          authorityAssessment: 'Peer reviewed.',
          methodologyNote: 'Test fixture.',
          evidenceRole: 'supporting',
        },
      ],
      evidenceAssessment: {
        strength: 'Strong',
        limitations: 'Fixture only.',
        sourceIndependence: 'Fixture only.',
        agreementAndDisagreement: 'Agreement in fixture.',
        unresolvedQuestions: [],
      },
      finalAssessment: `Final assessment for ${query}`,
    },
    evidenceMap: { nodes: [], edges: [] },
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

test('Independent multi-chat isolation: 3 separate threads, zero cross-chat leakage, reload persistence & deletion', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'veriq-multichat-'));
  const sqlitePath = path.join(tmpDir, 'multichat.sqlite');
  const contextsByQuery = new Map<string, ConversationTurnContext[]>();

  const handlers = {
    runSearch: async (
      query: string,
      lang?: Language,
      options?: { conversationContext?: ConversationTurnContext[] }
    ) => {
      contextsByQuery.set(query, options?.conversationContext ?? []);
      return {
        data: makeFakeSearchResult(query, lang ?? 'en'),
        cacheHit: false,
        ageSeconds: 0,
        ttlRemainingSeconds: 600,
        modelUsed: 'test-search',
        usedFallback: false,
      };
    },
    runInvestigate: async (
      query: string,
      lang?: Language,
      options?: { conversationContext?: ConversationTurnContext[] }
    ) => {
      contextsByQuery.set(query, options?.conversationContext ?? []);
      return {
        data: makeFakeReport(query, lang ?? 'en'),
        cacheHit: false,
        ageSeconds: 0,
        ttlRemainingSeconds: 600,
        modelUsed: 'test-investigate',
        usedFallback: false,
      };
    },
  };

  let handle = await startTestApp({ sqlitePath, ...handlers });
  let cookieA = '';

  const headersA = () => ({
    'Content-Type': 'application/json',
    'X-Requested-With': 'VERIQ-Client',
    ...(cookieA ? { Cookie: cookieA } : {}),
  });

  try {
    // Create 3 distinct independent threads in the same session
    const t1Res = await fetch(`${handle.baseUrl}/api/threads`, {
      method: 'POST',
      headers: headersA(),
      body: JSON.stringify({}),
    });
    assert.equal(t1Res.status, 201);
    cookieA = extractCookie(t1Res, cookieA);
    const chat1Id = ((await t1Res.json()) as { thread: { id: string } }).thread.id;

    const t2Res = await fetch(`${handle.baseUrl}/api/threads`, {
      method: 'POST',
      headers: headersA(),
      body: JSON.stringify({}),
    });
    assert.equal(t2Res.status, 201);
    const chat2Id = ((await t2Res.json()) as { thread: { id: string } }).thread.id;

    const t3Res = await fetch(`${handle.baseUrl}/api/threads`, {
      method: 'POST',
      headers: headersA(),
      body: JSON.stringify({}),
    });
    assert.equal(t3Res.status, 201);
    const chat3Id = ((await t3Res.json()) as { thread: { id: string } }).thread.id;

    assert.equal(new Set([chat1Id, chat2Id, chat3Id]).size, 3);

    // Send distinct topics to each chat
    const c1m1 = await fetch(`${handle.baseUrl}/api/threads/${chat1Id}/messages`, {
      method: 'POST',
      headers: headersA(),
      body: JSON.stringify({
        content: 'Solar power growth in Dhaka',
        messageType: 'search',
        uiLanguage: 'en',
        clientRequestId: generateUuidV7(),
      }),
    });
    assert.equal(c1m1.status, 201);

    const c2m1 = await fetch(`${handle.baseUrl}/api/threads/${chat2Id}/messages`, {
      method: 'POST',
      headers: headersA(),
      body: JSON.stringify({
        content: 'Clinical efficacy of malaria vaccine R21',
        messageType: 'investigation',
        uiLanguage: 'en',
        clientRequestId: generateUuidV7(),
      }),
    });
    assert.equal(c2m1.status, 201);

    const c3m1 = await fetch(`${handle.baseUrl}/api/threads/${chat3Id}/messages`, {
      method: 'POST',
      headers: headersA(),
      body: JSON.stringify({
        content: 'Global wheat price trends 2026',
        messageType: 'search',
        uiLanguage: 'en',
        clientRequestId: generateUuidV7(),
      }),
    });
    assert.equal(c3m1.status, 201);

    // Initial turns across separate chats must receive EMPTY context (zero leakage)
    assert.equal((contextsByQuery.get('Solar power growth in Dhaka') ?? []).length, 0);
    assert.equal((contextsByQuery.get('Clinical efficacy of malaria vaccine R21') ?? []).length, 0);
    assert.equal((contextsByQuery.get('Global wheat price trends 2026') ?? []).length, 0);

    // Follow-up in chat1 must ONLY see chat1 context, never chat2 or chat3
    const c1m2 = await fetch(`${handle.baseUrl}/api/threads/${chat1Id}/messages`, {
      method: 'POST',
      headers: headersA(),
      body: JSON.stringify({
        content: 'What policies accelerated solar adoption there?',
        messageType: 'investigation',
        uiLanguage: 'en',
        clientRequestId: generateUuidV7(),
      }),
    });
    assert.equal(c1m2.status, 201);
    const c1FollowCtx = contextsByQuery.get('What policies accelerated solar adoption there?') ?? [];
    assert.equal(c1FollowCtx.length, 2);
    const c1CtxBlob = c1FollowCtx.map((m) => m.content).join(' ');
    assert.match(c1CtxBlob, /Solar power growth in Dhaka/i);
    assert.doesNotMatch(c1CtxBlob, /malaria|wheat/i);

    // Follow-up in chat2 must ONLY see chat2 context, never chat1 or chat3
    const c2m2 = await fetch(`${handle.baseUrl}/api/threads/${chat2Id}/messages`, {
      method: 'POST',
      headers: headersA(),
      body: JSON.stringify({
        content: 'Which countries approved R21 first?',
        messageType: 'search',
        uiLanguage: 'en',
        clientRequestId: generateUuidV7(),
      }),
    });
    assert.equal(c2m2.status, 201);
    const c2FollowCtx = contextsByQuery.get('Which countries approved R21 first?') ?? [];
    assert.equal(c2FollowCtx.length, 2);
    const c2CtxBlob = c2FollowCtx.map((m) => m.content).join(' ');
    assert.match(c2CtxBlob, /malaria vaccine R21/i);
    assert.doesNotMatch(c2CtxBlob, /Solar|wheat/i);

    // Restart server to verify persistence across reloads
    await handle.close();
    handle = await startTestApp({ sqlitePath, ...handlers });

    const listAfterReload = (await (
      await fetch(`${handle.baseUrl}/api/threads`, { headers: { Cookie: cookieA } })
    ).json()) as { threads: Array<{ id: string; title: string; messageCount: number }> };
    assert.equal(listAfterReload.threads.length, 3);

    const chat1Reload = (await (
      await fetch(`${handle.baseUrl}/api/threads/${chat1Id}`, { headers: { Cookie: cookieA } })
    ).json()) as { messages: Array<{ seq: number; content: string }> };
    assert.equal(chat1Reload.messages.length, 4);
    assert.deepEqual(chat1Reload.messages.map((m) => m.seq), [1, 2, 3, 4]);

    const chat2Reload = (await (
      await fetch(`${handle.baseUrl}/api/threads/${chat2Id}`, { headers: { Cookie: cookieA } })
    ).json()) as { messages: Array<{ seq: number; content: string }> };
    assert.equal(chat2Reload.messages.length, 4);

    const chat3Reload = (await (
      await fetch(`${handle.baseUrl}/api/threads/${chat3Id}`, { headers: { Cookie: cookieA } })
    ).json()) as { messages: Array<{ seq: number; content: string }> };
    assert.equal(chat3Reload.messages.length, 2);

    // Cross-session isolation check
    const sessionBCreate = await fetch(`${handle.baseUrl}/api/threads`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'VERIQ-Client',
      },
      body: JSON.stringify({}),
    });
    const cookieB = extractCookie(sessionBCreate, '');
    const bReadChat1 = await fetch(`${handle.baseUrl}/api/threads/${chat1Id}`, {
      headers: { Cookie: cookieB },
    });
    assert.equal(bReadChat1.status, 404);

    // Single-thread delete: delete chat2 only; chat1 & chat3 stay intact
    const del2 = await fetch(`${handle.baseUrl}/api/threads/${chat2Id}`, {
      method: 'DELETE',
      headers: headersA(),
    });
    assert.equal(del2.status, 200);
    const get2 = await fetch(`${handle.baseUrl}/api/threads/${chat2Id}`, {
      headers: { Cookie: cookieA },
    });
    assert.equal(get2.status, 404);

    const listAfterDel2 = (await (
      await fetch(`${handle.baseUrl}/api/threads`, { headers: { Cookie: cookieA } })
    ).json()) as { threads: Array<{ id: string }> };
    assert.equal(listAfterDel2.threads.length, 2);
    assert.deepEqual(
      new Set(listAfterDel2.threads.map((t) => t.id)),
      new Set([chat1Id, chat3Id])
    );

    // Delete-all simulation (matches App.tsx handleClearHistory deleting every thread)
    await Promise.all(
      [chat1Id, chat3Id].map((id) =>
        fetch(`${handle.baseUrl}/api/threads/${id}`, {
          method: 'DELETE',
          headers: headersA(),
        })
      )
    );
    const listAfterDelAll = (await (
      await fetch(`${handle.baseUrl}/api/threads`, { headers: { Cookie: cookieA } })
    ).json()) as { threads: Array<{ id: string }> };
    assert.equal(listAfterDelAll.threads.length, 0);
  } finally {
    await handle.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('VERIQ (4).html exact palette, preserved black surfaces, orbital loader & restored UI contracts', () => {
  const css = fs.readFileSync(path.resolve('src/index.css'), 'utf8');

  // Exact rendered VERIQ (4).html black & white :root tokens + secondary grays
  for (const token of [
    '--bg: #000;',
    '--panel: #000;',
    '--line: rgba(255, 255, 255, 0.22);',
    '--cyan: #fff;',
    '--text: #fff;',
    '--mute: #fff;',
    'background: #000;',
    '#0b4f45',
    '#141414',
    '#161616',
    '#1c1c1c',
    '#262626',
    '#2a2a2a',
    '#9a9a9a',
    '#cfcfcf',
  ]) {
    assert(css.includes(token), `Missing exact VERIQ (4).html token: ${token}`);
  }

  // Ensure exact surface selectors match VERIQ (4).html
  assert.match(css, /#veriq-srcSheet\s*\{[\s\S]*?background:\s*#161616;/);
  assert.match(css, /#veriq-down\s*\{[\s\S]*?background:\s*#1c1c1c;/);
  assert.match(css, /\.veriq-gcard\s*\{[\s\S]*?background:\s*#141414;/);
  assert.match(css, /#veriq-pDefault\s*\{[\s\S]*?background:\s*#0b4f45;/);

  // Untouched 3-dot orbital loading animation
  const loaderSrc = fs.readFileSync(path.resolve('src/components/LoadingProgressView.tsx'), 'utf8');
  const dotMatches = loaderSrc.match(/veriq-orbit-dot/g) ?? [];
  assert.equal(dotMatches.length, 3, 'LoadingProgressView must contain exactly 3 veriq-orbit-dot nodes');
  assert.match(css, /@keyframes veriqOrbitSpin/);
  assert.match(css, /@keyframes veriqOrbitGlow/);
  assert.match(css, /#veriq-app\.calm \.veriq-orbit-ring/);
  assert.match(css, /prefers-reduced-motion:\s*reduce/);

  // HistoryDrawer swipe-left close gesture
  const drawerSrc = fs.readFileSync(path.resolve('src/components/HistoryDrawer.tsx'), 'utf8');
  assert.match(drawerSrc, /onTouchStart/);
  assert.match(drawerSrc, /onTouchEnd/);
  assert.match(drawerSrc, /dx < -60/);

  // Direct Copy This Answer buttons, circular verdict icon & collapsible How block
  const reportSrc = fs.readFileSync(
    path.resolve('src/components/InvestigationReportView.tsx'),
    'utf8'
  );
  const searchSrc = fs.readFileSync(path.resolve('src/components/SearchResultsView.tsx'), 'utf8');
  assert.match(reportSrc, /veriq-copyone/);
  assert.match(reportSrc, /veriq-vicon/);
  assert.match(reportSrc, /veriq-how/);
  assert.match(searchSrc, /veriq-copyone/);

  // ProfileSheet Copy All Chats handler
  const profileSrc = fs.readFileSync(path.resolve('src/components/ProfileSheet.tsx'), 'utf8');
  assert.match(profileSrc, /onCopyAllChats/);

  // App.tsx independent multi-chat isolation guards + resolvePostExecutionHistoryAction contract
  const appSrc = fs.readFileSync(path.resolve('src/App.tsx'), 'utf8');
  for (const symbol of [
    'abortByThreadRef',
    'submittingThreadsRef',
    'detailGuardRef',
    'messagesByThreadRef',
    'pendingRetryByThreadRef',
    'loadingByThread',
    'errorByThread',
    'handleCopyAllChats',
    'deleteThreadsPromise',
  ]) {
    assert(appSrc.includes(symbol), `App.tsx missing multi-chat isolation symbol: ${symbol}`);
  }
  const helperCount = (appSrc.match(/resolvePostExecutionHistoryAction\(/g) ?? []).length;
  assert.equal(helperCount, 3, 'resolvePostExecutionHistoryAction( must appear exactly 3 times');
});
