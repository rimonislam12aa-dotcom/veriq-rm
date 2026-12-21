import test from 'node:test';
import assert from 'node:assert/strict';
import {
  fetchDoajArticles,
  fetchPubMedArticles,
  fetchWorldBankDocuments,
  fetchWorldBankIndicator,
} from '../server/institutionalSources.js';
import { isValidPublicHttpUrl, runDualGroundedSearch } from '../server/search.js';

test('Integration: live runDualGroundedSearch integrates institutional channels, filters noise, and preserves Raw Source Reuse', async () => {
  const query = 'Bangladesh government solar energy target 2030 SREDA';

  // English query uses 0 Gemini API calls (deterministic planner + live institutional/open channels)
  const bundle1 = await runDualGroundedSearch(query, 'en', { forceRefresh: true });

  assert.ok(bundle1.sources.length > 0, 'Expected at least 1 relevant live source');
  assert.ok(bundle1.sources.length <= 10, `Expected <= 10 focused sources, got ${bundle1.sources.length}`);
  assert.ok(bundle1.qualitySummary, 'Expected qualitySummary telemetry on GroundedSearchBundle');
  assert.equal(bundle1.qualitySummary?.primaryIntent, 'policy_governance');
  assert.ok(Array.isArray(bundle1.institutionalStatus) && bundle1.institutionalStatus.length > 0);

  for (const q of bundle1.searchQueriesExecuted) {
    assert.doesNotMatch(q, /environmental life cycle/i);
  }

  const seenUrls = new Set<string>();
  bundle1.sources.forEach((src, idx) => {
    assert.equal(src.id, `S${idx + 1}`);
    assert.equal(isValidPublicHttpUrl(src.url), true, `Invalid/unsafe URL: ${src.url}`);
    assert.doesNotMatch(src.originalTitle, /Fiscal consolidation profile for France/i);
    assert.equal(seenUrls.has(src.url.toLowerCase()), false, `Duplicate URL leaked: ${src.url}`);
    seenUrls.add(src.url.toLowerCase());
  });

  // Raw Source Reuse: second call must hit cache and return exact identical bundle object
  const bundle2 = await runDualGroundedSearch(query, 'en');
  assert.strictEqual(bundle2, bundle1, 'Expected Raw Source Reuse via searchBundleCache hit');
});

test('Integration: live institutional APIs (World Bank WDS + Indicators, PubMed, DOAJ) return valid public responses', async () => {
  const [wbDocs, wbInd, pubmed, doaj] = await Promise.all([
    fetchWorldBankDocuments('Bangladesh solar energy', 'Bangladesh'),
    fetchWorldBankIndicator('BGD', 'FP.CPI.TOTL.ZG'),
    fetchPubMedArticles('microplastics vascular inflammation'),
    fetchDoajArticles('Bangladesh solar energy'),
  ]);

  assert.equal(wbDocs.status.status, 'ok');
  assert.ok(wbDocs.candidates.length > 0);
  assert.equal(wbDocs.candidates[0].categoryHint, 'International Organization');
  assert.equal(isValidPublicHttpUrl(wbDocs.candidates[0].url), true);

  // World Bank Indicators API has occasional >8s latency from this region; verify ok payload OR graceful non-throwing fallback
  assert.ok(
    wbInd.status.status === 'ok' || wbInd.status.status === 'unavailable',
    `Unexpected wbInd status: ${wbInd.status.status}`
  );
  if (wbInd.status.status === 'ok') {
    assert.equal(wbInd.candidates.length, 1);
    assert.match(wbInd.candidates[0].originalTitle, /World Bank Open Data/i);
    assert.match(wbInd.candidates[0].extractedText, /CC BY 4\.0/i);
  } else {
    assert.equal(wbInd.candidates.length, 0);
  }

  assert.equal(pubmed.status.status, 'ok');
  assert.ok(pubmed.candidates.length > 0);
  assert.match(pubmed.candidates[0].url, /^https:\/\/pubmed\.ncbi\.nlm\.nih\.gov\/\d+\/$/);

  assert.equal(doaj.status.status, 'ok');
  assert.ok(doaj.candidates.length > 0);
  assert.equal(isValidPublicHttpUrl(doaj.candidates[0].url), true);
});

test('Integration: Bangladesh economic query & health query route cleanly without irrelevant padding', async () => {
  const [econBundle, healthBundle, obscureBundle] = await Promise.all([
    runDualGroundedSearch('Bangladesh inflation GDP growth 2024 2025', 'en', {
      forceRefresh: true,
    }),
    runDualGroundedSearch('Do microplastics cause cardiovascular inflammation in humans?', 'en', {
      forceRefresh: true,
    }),
    runDualGroundedSearch('Zyxelium994 nonexistent quantum treaty Bangladesh 2029', 'en', {
      forceRefresh: true,
    }),
  ]);

  assert.ok(econBundle.sources.length > 0 && econBundle.sources.length <= 10);
  assert.equal(econBundle.qualitySummary?.primaryIntent, 'economy_finance');
  assert.equal(
    econBundle.institutionalStatus?.find((s) => s.channel === 'PubMed')?.status,
    'skipped_by_intent'
  );

  assert.ok(healthBundle.sources.length > 0 && healthBundle.sources.length <= 10);
  assert.equal(healthBundle.qualitySummary?.primaryIntent, 'health_biomed');
  assert.equal(
    healthBundle.institutionalStatus?.find((s) => s.channel === 'World Bank')?.status,
    'skipped_by_intent'
  );

  assert.ok(obscureBundle.sources.length <= 3);
});
