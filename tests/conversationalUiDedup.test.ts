import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  deduplicateTakeaways,
  isDuplicateOrRestatement,
  normalizeForComparison,
  reconcileThreadMessages,
  splitIntoParagraphs,
} from '../src/utils/answerPresentation.js';
import type { ChatMessage } from '../src/types/veriq.js';

function makeMessage(overrides: Partial<ChatMessage> & Pick<ChatMessage, 'id' | 'seq' | 'role' | 'content'>): ChatMessage {
  return {
    threadId: '01950000-0000-7000-8000-000000000001',
    messageType: 'investigation',
    createdAt: '2026-12-27T08:00:00.000Z',
    clientRequestId: null,
    responseReference: null,
    ...overrides,
  };
}

test('reconcileThreadMessages deduplicates identical IDs and prefers confirmed server records', () => {
  const existing: ChatMessage[] = [
    makeMessage({
      id: 'u1',
      seq: 0,
      role: 'user',
      content: 'Is solar energy cheaper than coal in 2026?',
      clientRequestId: 'req-1',
    }),
    makeMessage({
      id: 'a1',
      seq: 0,
      role: 'assistant',
      content: 'Pending summary',
      clientRequestId: 'req-1',
      responseReference: null,
    }),
  ];

  const incoming: ChatMessage[] = [
    makeMessage({
      id: 'u1',
      seq: 1,
      role: 'user',
      content: 'Is solar energy cheaper than coal in 2026?',
      clientRequestId: 'req-1',
      createdAt: '2026-12-27T08:00:01.000Z',
    }),
    makeMessage({
      id: 'a1',
      seq: 2,
      role: 'assistant',
      content: 'Confirmed summary',
      clientRequestId: 'req-1',
      createdAt: '2026-12-27T08:00:05.000Z',
      responseReference: {
        kind: 'investigation',
        id: 'rep-1',
        assessment: 'Strongly Supported',
        sourceCount: 3,
      },
    }),
  ];

  const merged = reconcileThreadMessages(existing, incoming);
  assert.equal(merged.length, 2);
  assert.equal(merged[0].seq, 1);
  assert.equal(merged[0].role, 'user');
  assert.equal(merged[1].seq, 2);
  assert.equal(merged[1].content, 'Confirmed summary');
  assert.equal(merged[1].responseReference?.id, 'rep-1');
});

test('reconcileThreadMessages merges optimistic user message with server record having a new ID via clientRequestId:role', () => {
  const optimistic = makeMessage({
    id: 'temp-opt-1',
    seq: 0,
    role: 'user',
    content: 'বাংলাদেশে সৌরবিদ্যুৎ উৎপাদন কত?',
    clientRequestId: 'uuid-req-bn-1',
    createdAt: '2026-12-27T08:01:00.000Z',
  });

  const serverConfirmedUser = makeMessage({
    id: 'srv-msg-1',
    seq: 3,
    role: 'user',
    content: 'বাংলাদেশে সৌরবিদ্যুৎ উৎপাদন কত?',
    clientRequestId: 'uuid-req-bn-1',
    createdAt: '2026-12-27T08:01:01.000Z',
  });

  const serverConfirmedAssistant = makeMessage({
    id: 'srv-msg-2',
    seq: 4,
    role: 'assistant',
    content: 'সর্বশেষ প্রতিবেদন অনুযায়ী সৌরবিদ্যুৎ উৎপাদন বৃদ্ধি পেয়েছে।',
    clientRequestId: 'uuid-req-bn-1',
    createdAt: '2026-12-27T08:01:04.000Z',
    responseReference: {
      kind: 'investigation',
      id: 'rep-bn-1',
      sourceCount: 2,
    },
  });

  const merged = reconcileThreadMessages([optimistic], [serverConfirmedUser, serverConfirmedAssistant]);
  assert.equal(merged.length, 2);
  assert.equal(merged[0].id, 'srv-msg-1');
  assert.equal(merged[0].seq, 3);
  assert.equal(merged[1].id, 'srv-msg-2');
  assert.equal(merged[1].seq, 4);
});

test('reconcileThreadMessages prevents duplicate assistant messages on retry and preserves older confirmed reference', () => {
  const confirmedAssistant = makeMessage({
    id: 'a-srv-1',
    seq: 2,
    role: 'assistant',
    content: 'Verified response with sources',
    clientRequestId: 'req-retry-1',
    responseReference: {
      kind: 'search',
      id: 'srch-1',
      sourceCount: 4,
    },
  });

  const retryEchoWithoutRef = makeMessage({
    id: 'a-echo-1',
    seq: 2,
    role: 'assistant',
    content: 'Retry echo missing reference',
    clientRequestId: 'req-retry-1',
    responseReference: null,
  });

  const merged = reconcileThreadMessages([confirmedAssistant], [retryEchoWithoutRef]);
  assert.equal(merged.length, 1);
  assert.equal(merged[0].id, 'a-srv-1');
  assert.equal(merged[0].responseReference?.id, 'srch-1');
});

test('reconcileThreadMessages preserves distinct separate questions in chronological order', () => {
  const q1 = makeMessage({
    id: 'u-1',
    seq: 1,
    role: 'user',
    content: 'What is inflation in 2026?',
    clientRequestId: 'req-q1',
    createdAt: '2026-12-27T08:00:01.000Z',
  });
  const a1 = makeMessage({
    id: 'a-1',
    seq: 2,
    role: 'assistant',
    content: 'Inflation moderated across major economies.',
    clientRequestId: 'req-q1',
    createdAt: '2026-12-27T08:00:04.000Z',
  });
  const q2 = makeMessage({
    id: 'u-2',
    seq: 3,
    role: 'user',
    content: 'What is inflation in 2026?',
    clientRequestId: 'req-q2',
    createdAt: '2026-12-27T08:05:00.000Z',
  });
  const a2 = makeMessage({
    id: 'a-2',
    seq: 4,
    role: 'assistant',
    content: 'Second independent check confirmed the same trend.',
    clientRequestId: 'req-q2',
    createdAt: '2026-12-27T08:05:04.000Z',
  });

  // Intentionally scrambled order plus duplicate reload row
  const merged = reconcileThreadMessages([q2, a1, q1], [q1, a2, q2]);
  assert.equal(merged.length, 4);
  assert.deepEqual(
    merged.map((m) => m.id),
    ['u-1', 'a-1', 'u-2', 'a-2']
  );
});

test('isDuplicateOrRestatement detects exact, containment, and near-duplicate EN/BN text without dropping distinct analysis', () => {
  // Exact match ignoring punctuation and casing
  assert.equal(
    isDuplicateOrRestatement(
      'Multiple peer-reviewed studies confirm steady growth in solar capacity.',
      'multiple peer reviewed studies confirm steady growth in solar capacity!'
    ),
    true
  );

  // Bengali exact/punctuation match
  assert.equal(
    isDuplicateOrRestatement(
      'সরকারি ও আন্তর্জাতিক প্রতিবেদন অনুযায়ী সৌরবিদ্যুৎ উৎপাদন বেড়েছে।',
      'সরকারি ও আন্তর্জাতিক প্রতিবেদন অনুযায়ী সৌরবিদ্যুৎ উৎপাদন বেড়েছে'
    ),
    true
  );

  // Substring containment (>= 24 chars)
  assert.equal(
    isDuplicateOrRestatement(
      'Utility-scale solar fell below coal generation cost',
      'In most sunny regions, utility-scale solar fell below coal generation cost across new auctions reported in 2026.'
    ),
    true
  );

  // Genuinely distinct rationale vs directAnswer must be preserved
  assert.equal(
    isDuplicateOrRestatement(
      'Rated Partially Supported because two national audits agreed on capacity additions while regional pricing data remains incomplete.',
      'Utility-scale solar capacity expanded by 18% during the latest reporting cycle, led by grid-tied projects in southern districts.'
    ),
    false
  );

  assert.equal(
    normalizeForComparison('বাংলা, ইংরেজি — যাচাই।'),
    'বাংলা ইংরেজি যাচাই'
  );
});

test('deduplicateTakeaways drops restated overview points and duplicates while retaining unique items', () => {
  const overview =
    'Renewable power generation expanded rapidly during 2026, driven mainly by lower solar panel costs and new battery storage mandates.';
  const takeaways = [
    'Renewable power generation expanded rapidly during 2026, driven mainly by lower solar panel costs and new battery storage mandates.',
    'Grid interconnection delays remain the primary bottleneck for rural solar farms.',
    'Grid interconnection delays remain the primary bottleneck for rural solar farms!',
    'Residential rooftop adoption grew fastest in urban areas with net-metering incentives.',
  ];

  const deduped = deduplicateTakeaways(overview, takeaways);
  assert.equal(deduped.length, 2);
  assert.match(deduped[0], /interconnection delays/i);
  assert.match(deduped[1], /rooftop adoption/i);
});

test('splitIntoParagraphs splits multi-paragraph EN and BN prose cleanly', () => {
  const text = 'First paragraph with context.\r\n\r\nSecond paragraph with evidence.\n\n\nতৃতীয় অনুচ্ছেদ বাংলায়।';
  assert.deepEqual(splitIntoParagraphs(text), [
    'First paragraph with context.',
    'Second paragraph with evidence.',
    'তৃতীয় অনুচ্ছেদ বাংলায়।',
  ]);
  assert.deepEqual(splitIntoParagraphs('   '), []);
});

test('Static UI contracts: duplicate user message removed, orbital loader untouched, boxed source cards preserved', () => {
  const appSrc = fs.readFileSync(path.resolve('src/App.tsx'), 'utf8');
  const loaderSrc = fs.readFileSync(path.resolve('src/components/LoadingProgressView.tsx'), 'utf8');
  const cssSrc = fs.readFileSync(path.resolve('src/index.css'), 'utf8');
  const reportSrc = fs.readFileSync(path.resolve('src/components/InvestigationReportView.tsx'), 'utf8');
  const searchSrc = fs.readFileSync(path.resolve('src/components/SearchResultsView.tsx'), 'utf8');

  // 1. App.tsx duplicate pendingUserMessage removed + sync lock + reconcileThreadMessages + history contract preserved
  assert.doesNotMatch(appSrc, /pendingUserMessage/);
  assert.match(appSrc, /submittingRef\.current/);
  assert.match(appSrc, /reconcileThreadMessages/);
  const historyActionMatches = appSrc.match(/resolvePostExecutionHistoryAction\(/g) ?? [];
  assert.equal(historyActionMatches.length, 3);

  // 2. LoadingProgressView orbital 3-dot animation untouched
  const dotMatches = loaderSrc.match(/veriq-orbit-dot/g) ?? [];
  assert.equal(dotMatches.length, 3);
  assert.match(cssSrc, /@keyframes veriqOrbitSpin/);
  assert.match(cssSrc, /@keyframes veriqOrbitGlow/);
  assert.match(cssSrc, /prefers-reduced-motion/);

  // 3. New conversational answer CSS classes present alongside preserved .veriq-card
  assert.match(cssSrc, /\.veriq-answer\b/);
  assert.match(cssSrc, /\.veriq-verdict-compact\b/);
  assert.match(cssSrc, /\.veriq-prose\b/);
  assert.match(cssSrc, /\.veriq-cite-chip\b/);
  assert.match(cssSrc, /\.veriq-limit-note\b/);
  assert.match(cssSrc, /\.veriq-card\b/);

  // 4. InvestigationReportView preserves boxed .veriq-card source links, safe external links, and scoped IDs
  assert.match(reportSrc, /veriq-source-\$\{report\.id\}-\$\{src\.id\}/);
  assert.match(reportSrc, /className=\{`veriq-card/);
  assert.match(reportSrc, /toSafeExternalUrl/);
  assert.match(reportSrc, /target="_blank"/);
  assert.match(reportSrc, /rel="noopener noreferrer"/);
  assert.match(reportSrc, /isDuplicateOrRestatement/);
  assert.match(reportSrc, /splitIntoParagraphs/);

  // 5. SearchResultsView preserves boxed .veriq-card source links, safe external links, and takeaway deduplication
  assert.match(searchSrc, /className=\{`veriq-card/);
  assert.match(searchSrc, /toSafeExternalUrl/);
  assert.match(searchSrc, /target="_blank"/);
  assert.match(searchSrc, /rel="noopener noreferrer"/);
  assert.match(searchSrc, /deduplicateTakeaways/);
  assert.match(searchSrc, /splitIntoParagraphs/);
});
