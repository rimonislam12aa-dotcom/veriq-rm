import assert from 'node:assert/strict';
import test from 'node:test';
import {
  EVIDENCE_API_SCHEMA_VERSION,
  EVIDENCE_VERIFICATION_ENGINE_VERSION,
  toVerificationCoreInput,
  type EvidenceVerificationAsyncResponse,
  type EvidenceVerificationErrorResponse,
  type EvidenceVerificationMeta,
  type EvidenceVerificationRequest,
  type EvidenceVerificationSyncResponse,
} from '../server/services/api/apiContracts.js';
import {
  EVIDENCE_API_DEFAULT_ENABLE_SEMANTIC_REASONING,
  EVIDENCE_API_DEFAULT_EXECUTION_MODE,
  EVIDENCE_API_DEFAULT_INCLUDE_CORPUS,
  EVIDENCE_API_DEFAULT_MAX_RESULTS_PER_PROVIDER,
  EVIDENCE_API_DEFAULT_MAX_TOTAL_CANDIDATES,
  EVIDENCE_API_DEFAULT_PERSIST_HISTORY,
  EVIDENCE_API_DEFAULT_VERIFY_DOIS,
  EvidenceVerifyRequestSchema,
  parseEvidenceVerificationRequest,
  SearchRequestSchema,
} from '../server/services/api/apiValidation.js';

test('accepts valid English, Bengali, and mixed claims verbatim with safe defaults', () => {
  const enClaim = 'Solar power capacity increased in Bangladesh in 2024.';
  const bnClaim = 'বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ উৎপাদন ক্ষমতা বেড়েছে।';
  const mixedClaim = 'Bangladesh-এ ২০২৪ সালে solar capacity উল্লেখযোগ্যভাবে বেড়েছে।';

  for (const claim of [enClaim, bnClaim, mixedClaim]) {
    const result = parseEvidenceVerificationRequest({ claim });
    assert.equal(result.success, true);
    if (!result.success) return;

    assert.equal(result.data.claim, claim);
    assert.equal(result.data.executionMode, EVIDENCE_API_DEFAULT_EXECUTION_MODE);
    assert.equal(result.data.includeCorpus, EVIDENCE_API_DEFAULT_INCLUDE_CORPUS);
    assert.equal(result.data.verifyDois, EVIDENCE_API_DEFAULT_VERIFY_DOIS);
    assert.equal(
      result.data.enableSemanticReasoning,
      EVIDENCE_API_DEFAULT_ENABLE_SEMANTIC_REASONING
    );
    assert.equal(
      result.data.maxResultsPerProvider,
      EVIDENCE_API_DEFAULT_MAX_RESULTS_PER_PROVIDER
    );
    assert.equal(
      result.data.maxTotalCandidates,
      EVIDENCE_API_DEFAULT_MAX_TOTAL_CANDIDATES
    );
    assert.equal(result.data.persistHistory, EVIDENCE_API_DEFAULT_PERSIST_HISTORY);
    assert.equal(result.data.language, undefined);
    assert.equal(result.data.uiLanguage, undefined);
    assert.equal(result.data.providers, undefined);
  }
});

test('accepts full valid request payload and converts cleanly to VerificationCoreInput', () => {
  const request: EvidenceVerificationRequest = {
    claim: 'Global renewable generation expanded in 2024.',
    language: 'en',
    uiLanguage: 'bn',
    executionMode: 'auto',
    providers: [
      'openalex',
      'crossref',
      'world_bank',
      'pubmed',
      'doaj',
      'government_rss',
      'google_news',
      'wikipedia',
      'crawler_corpus',
    ],
    includeCorpus: true,
    verifyDois: false,
    enableSemanticReasoning: true,
    maxResultsPerProvider: 8,
    maxTotalCandidates: 32,
    persistHistory: false,
  };

  const result = parseEvidenceVerificationRequest(request);
  assert.equal(result.success, true);
  if (!result.success) return;

  const coreInput = toVerificationCoreInput(result.data);
  assert.equal(coreInput.claim, request.claim);
  assert.equal(coreInput.language, 'en');
  assert.equal(coreInput.uiLanguage, 'bn');
  assert.deepEqual(coreInput.options?.providers, request.providers);
  assert.equal(coreInput.options?.includeCorpus, true);
  assert.equal(coreInput.options?.verifyDois, false);
  assert.equal(coreInput.options?.enableSemanticReasoning, true);
  assert.equal(coreInput.options?.maxResultsPerProvider, 8);
  assert.equal(coreInput.options?.maxTotalCandidates, 32);
});

test('preserves Unicode combining marks and spacing without destructive normalization', () => {
  // Decomposed accent + Bengali text + intentional punctuation
  const decomposed = 'Cafe\u0301  —  বাংলাদেশের  অর্থনীতি ২০২৪।';
  const result = parseEvidenceVerificationRequest({ claim: decomposed });
  assert.equal(result.success, true);
  if (!result.success) return;
  assert.equal(result.data.claim, decomposed);
});

test('rejects empty, whitespace-only, and oversized claims while accepting exact 2000-character boundary', () => {
  for (const emptyClaim of ['', '   ', '\n\t  ']) {
    const res = parseEvidenceVerificationRequest({ claim: emptyClaim });
    assert.equal(res.success, false);
    if (!res.success) {
      assert.equal(res.error.code, 'VALIDATION_FAILED');
      assert.ok(res.error.details.some((d) => d.field === 'claim'));
    }
  }

  const exact2000 = 'a'.repeat(2000);
  const ok2000 = parseEvidenceVerificationRequest({ claim: exact2000 });
  assert.equal(ok2000.success, true);
  if (ok2000.success) {
    assert.equal(ok2000.data.claim.length, 2000);
  }

  const over2000 = 'a'.repeat(2001);
  const fail2001 = parseEvidenceVerificationRequest({ claim: over2000 });
  assert.equal(fail2001.success, false);
  if (!fail2001.success) {
    assert.ok(fail2001.error.details.some((d) => d.field === 'claim' && d.code === 'too_big'));
  }

  const bn2000 = 'ক'.repeat(2000);
  assert.equal(parseEvidenceVerificationRequest({ claim: bn2000 }).success, true);
  assert.equal(parseEvidenceVerificationRequest({ claim: 'ক'.repeat(2001) }).success, false);
});

test('rejects invalid provider identifiers, empty provider arrays, and duplicate providers', () => {
  const invalidProvider = parseEvidenceVerificationRequest({
    claim: 'Valid claim',
    providers: ['openalex', 'unsupported_provider'],
  });
  assert.equal(invalidProvider.success, false);
  if (!invalidProvider.success) {
    const serialized = JSON.stringify(invalidProvider.error);
    assert.ok(invalidProvider.error.details.some((d) => d.field === 'providers.1'));
    assert.ok(!serialized.includes('unsupported_provider'));
  }

  const emptyProviders = parseEvidenceVerificationRequest({
    claim: 'Valid claim',
    providers: [],
  });
  assert.equal(emptyProviders.success, false);

  const duplicateProviders = parseEvidenceVerificationRequest({
    claim: 'Valid claim',
    providers: ['openalex', 'crossref', 'openalex'],
  });
  assert.equal(duplicateProviders.success, false);
  if (!duplicateProviders.success) {
    assert.ok(
      duplicateProviders.error.details.some(
        (d) => d.field === 'providers.2' && d.message.toLowerCase().includes('duplicate')
      )
    );
  }
});

test('rejects invalid executionMode and unsafe type coercion', () => {
  const badMode = parseEvidenceVerificationRequest({
    claim: 'Valid claim',
    executionMode: 'streaming',
  });
  assert.equal(badMode.success, false);
  if (!badMode.success) {
    assert.ok(badMode.error.details.some((d) => d.field === 'executionMode'));
    assert.ok(!JSON.stringify(badMode.error).includes('streaming'));
  }

  // Stringified numbers and booleans must NOT be coerced
  const coercedNums = parseEvidenceVerificationRequest({
    claim: 'Valid claim',
    maxResultsPerProvider: '5',
    maxTotalCandidates: '24',
  });
  assert.equal(coercedNums.success, false);

  const coercedBools = parseEvidenceVerificationRequest({
    claim: 'Valid claim',
    includeCorpus: 'false',
    verifyDois: 1,
    enableSemanticReasoning: 'true',
    persistHistory: 'yes',
  });
  assert.equal(coercedBools.success, false);
});

test('enforces numeric boundaries for maxResultsPerProvider and maxTotalCandidates', () => {
  for (const invalidVal of [0, -1, 11, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    const res = parseEvidenceVerificationRequest({
      claim: 'Valid claim',
      maxResultsPerProvider: invalidVal,
    });
    assert.equal(res.success, false, `Expected rejection for maxResultsPerProvider=${invalidVal}`);
  }

  for (const invalidVal of [0, -5, 41, 12.7, Number.NaN]) {
    const res = parseEvidenceVerificationRequest({
      claim: 'Valid claim',
      maxTotalCandidates: invalidVal,
    });
    assert.equal(res.success, false, `Expected rejection for maxTotalCandidates=${invalidVal}`);
  }

  assert.equal(
    parseEvidenceVerificationRequest({
      claim: 'Valid claim',
      maxResultsPerProvider: 1,
      maxTotalCandidates: 1,
    }).success,
    true
  );
  assert.equal(
    parseEvidenceVerificationRequest({
      claim: 'Valid claim',
      maxResultsPerProvider: 10,
      maxTotalCandidates: 40,
    }).success,
    true
  );
});

test('rejects unknown properties including callbackUrl and apiKey without echoing secret keys or values', () => {
  const fakeApiKey = ['sk', 'live', 'secretkeyvalue9988776655'].join('-');
  const fakeDsn = 'postgresql://admin:hunter2@ep-secret.neon.tech:5432/veriq';
  const sensitiveClaim = `Confidential claim ${fakeApiKey} ${fakeDsn} ${'x'.repeat(2005)}`;

  const res = parseEvidenceVerificationRequest({
    claim: sensitiveClaim,
    executionMode: `invalid-${fakeApiKey}`,
    providers: [fakeApiKey],
    callbackUrl: 'https://evil.example/hook',
    apiKey: fakeApiKey,
    [`injected_${fakeApiKey}`]: fakeDsn,
  });

  assert.equal(res.success, false);
  if (res.success) return;

  assert.ok(res.error.details.some((d) => d.code === 'unrecognized_keys' && d.field === 'root'));
  const serialized = JSON.stringify(res.error);
  for (const forbidden of [
    fakeApiKey,
    fakeDsn,
    'hunter2',
    'ep-secret.neon.tech',
    'Confidential claim',
    'callbackUrl',
    'apiKey',
    'injected_',
    'evil.example',
  ]) {
    assert.ok(
      !serialized.includes(forbidden),
      `Sensitive value leaked in validation error: ${forbidden}`
    );
  }
});

test('rejects non-object payloads safely', () => {
  for (const badPayload of [null, undefined, 'hello', 42, []]) {
    const res = parseEvidenceVerificationRequest(badPayload);
    assert.equal(res.success, false);
    if (!res.success) {
      assert.equal(res.error.code, 'VALIDATION_FAILED');
      assert.ok(res.error.details.length >= 1);
    }
  }
});

test('preserves backward compatibility of existing API validation schemas', () => {
  const legacyEvidence = EvidenceVerifyRequestSchema.safeParse({
    claim: 'Existing route payload still works',
    maxResultsPerProvider: '5', // existing schema retains coerce behavior
    maxTotalCandidates: '20',
  });
  assert.equal(legacyEvidence.success, true);

  const legacySearch = SearchRequestSchema.safeParse({
    query: 'climate change in Bangladesh',
    language: 'en',
  });
  assert.equal(legacySearch.success, true);
});

test('contracts carry versioned engine identifier and explicit uncalibrated probability flag', () => {
  assert.equal(EVIDENCE_VERIFICATION_ENGINE_VERSION, 'evidence_intelligence_v1');
  assert.equal(EVIDENCE_API_SCHEMA_VERSION, '1.0');

  const meta: EvidenceVerificationMeta = {
    requestId: 'req-001',
    correlationId: 'corr-001',
    apiVersion: EVIDENCE_API_SCHEMA_VERSION,
    engineVersion: EVIDENCE_VERIFICATION_ENGINE_VERSION,
    executionMode: 'sync',
    timestamp: new Date().toISOString(),
    durationMs: 12,
    sourceCount: 0,
    independentClusterCount: 0,
    isStatisticallyCalibratedProbability: false,
  };

  const asyncRes: EvidenceVerificationAsyncResponse = {
    ok: true,
    mode: 'async',
    status: 'queued',
    jobId: '01950f8a-0000-7000-8000-000000000001',
    statusUrl: '/api/v1/jobs/01950f8a-0000-7000-8000-000000000001',
    pollAfterMs: 1500,
    meta: { ...meta, executionMode: 'async' },
  };

  const errRes: EvidenceVerificationErrorResponse = {
    ok: false,
    code: 'VALIDATION_FAILED',
    message: 'Evidence verification request validation failed.',
    correlationId: 'corr-001',
    requestId: 'req-001',
    timestamp: new Date().toISOString(),
    details: [{ field: 'claim', message: 'Claim cannot be empty.', code: 'custom' }],
  };

  // Type-level check for EvidenceVerificationSyncResponse without fabricating fake report data
  const checkSyncType = (res: EvidenceVerificationSyncResponse) =>
    res.ok && res.mode === 'sync' && res.meta.isStatisticallyCalibratedProbability === false;

  assert.equal(meta.isStatisticallyCalibratedProbability, false);
  assert.equal(asyncRes.mode, 'async');
  assert.equal(errRes.ok, false);
  assert.equal(typeof checkSyncType, 'function');
});
