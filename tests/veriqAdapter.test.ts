import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  VERIQ_BACKEND_CAPABILITIES,
  VERIQ_ENDPOINTS,
  createAbortableRequestSignal,
  createStaleResponseGuard,
  mapReportToPresentationModel,
  mapSearchToPresentationModel,
  validateAssistantMessage,
  validateInvestigationReport,
  validateThreadSendResponse,
  validateWebSearchResponse,
} from '../src/utils/veriqAdapter';
import type { InvestigationReport, WebSearchResponse } from '../src/types/veriq';

function makeValidReport(overrides: Partial<Record<string, unknown>> = {}): Record<string, unknown> {
  return {
    id: 'rep_test_1',
    query: 'Does regular walking improve sleep?',
    detectedLanguage: 'en',
    reportLanguage: 'en',
    createdAt: '2026-12-27T12:00:00.000Z',
    searchQueriesExecuted: ['walking sleep randomized trial'],
    questionAnalysis: {
      mainClaim: 'Regular walking improves sleep quality',
      context: 'General adult population',
      subtopics: ['sleep latency', 'duration'],
    },
    assessment: 'Partially Supported',
    evidenceClassification: 'Moderate Evidence',
    assessmentRationale: 'Several studies show benefit with modest effect sizes.',
    sections: {
      directAnswer: 'Evidence suggests moderate walking may improve sleep quality.',
      supportingEvidence: [
        {
          claim: 'Adults walking daily reported better subjective sleep scores.',
          sourceIds: ['S1'],
          strengthNote: 'Peer-reviewed study',
        },
      ],
      contradictingEvidence: [
        {
          claim: 'One small trial found no statistically significant difference.',
          sourceIds: ['S2'],
          strengthNote: 'Limited sample size',
        },
      ],
      sourceAnalysis: [
        {
          id: 'S1',
          originalTitle: 'Walking and Sleep Study',
          url: 'https://example.edu/sleep-study',
          domain: 'example.edu',
          publisher: 'Example University',
          publicationDate: '2025-02-01',
          relevantFinding: 'Improved PSQI scores.',
          authorityAssessment: 'Peer-reviewed',
          methodologyNote: 'RCT',
          evidenceRole: 'supporting',
        },
        {
          id: 'S2',
          originalTitle: 'Null Sleep Trial',
          url: 'https://journal.org/null-trial',
          domain: 'journal.org',
          publicationDate: '2024-06-15',
          relevantFinding: 'No significant change.',
          authorityAssessment: 'Journal article',
          methodologyNote: 'Small cohort',
          evidenceRole: 'contradicting',
        },
        {
          id: 'S3',
          originalTitle: 'Background Review',
          url: 'https://health.gov/sleep-overview',
          domain: 'health.gov',
          publicationDate: '2023-09-10',
          relevantFinding: 'General overview.',
          authorityAssessment: 'Public agency',
          methodologyNote: 'Guidance',
          evidenceRole: 'context',
        },
        {
          id: 'S4',
          originalTitle: 'Unsafe Link Item',
          url: 'javascript:alert(1)',
          domain: 'evil.invalid',
          publicationDate: null,
          relevantFinding: 'Should be stripped.',
          authorityAssessment: 'Unknown',
          methodologyNote: '',
          evidenceRole: 'supporting',
        },
      ],
      evidenceAssessment: {
        strength: 'Moderate',
        limitations: 'Self-reported measures',
        sourceIndependence: 'Independent groups',
        agreementAndDisagreement: 'Mostly positive with small null trial',
        unresolvedQuestions: ['Optimal walking duration'],
      },
      finalAssessment: 'Partially supported overall.',
    },
    evidenceMap: { nodes: [], edges: [] },
    processTrace: [],
    ...overrides,
  };
}

describe('VERIQ Frontend ↔ Backend Adapter', () => {
  it('exposes real backend endpoints and honest capability flags', () => {
    assert.equal(VERIQ_ENDPOINTS.investigate, '/api/investigate');
    assert.equal(VERIQ_ENDPOINTS.search, '/api/search');
    assert.equal(VERIQ_ENDPOINTS.translate, '/api/investigate/translate');
    assert.equal(VERIQ_ENDPOINTS.assistant, '/api/assistant');
    assert.equal(VERIQ_ENDPOINTS.threads, '/api/threads');
    assert.equal(VERIQ_ENDPOINTS.sessionCurrent, '/api/sessions/current');
    assert.equal(VERIQ_BACKEND_CAPABILITIES.userAccountsLogin, false);
    assert.equal(VERIQ_BACKEND_CAPABILITIES.serverProfileStorage, false);
    assert.equal(VERIQ_BACKEND_CAPABILITIES.feedbackSubmission, false);
    assert.equal(VERIQ_BACKEND_CAPABILITIES.binaryImageUpload, false);
    assert.equal(VERIQ_BACKEND_CAPABILITIES.directArbitraryUrlFetch, false);
  });

  it('validates investigation reports and strips unsafe URLs', () => {
    const validated = validateInvestigationReport(makeValidReport(), 'en');
    assert.equal(validated.id, 'rep_test_1');
    assert.equal(validated.assessment, 'Partially Supported');
    assert.equal(validated.sections.sourceAnalysis.length, 4);
    const unsafe = validated.sections.sourceAnalysis.find((s) => s.id === 'S4');
    assert.ok(unsafe);
    assert.equal(unsafe.url, '');
  });

  it('validates Bengali investigation reports and rejects malformed payloads', () => {
    const bnReport = validateInvestigationReport(
      makeValidReport({
        id: 'rep_bn_1',
        query: 'নিয়মিত হাঁটলে কি ঘুম ভালো হয়?',
        detectedLanguage: 'bn',
        reportLanguage: 'bn',
      }),
      'bn'
    );
    assert.equal(bnReport.reportLanguage, 'bn');
    assert.equal(bnReport.detectedLanguage, 'bn');

    assert.throws(() => validateInvestigationReport(null, 'en'), /incomplete or invalid/i);
    assert.throws(
      () => validateInvestigationReport(makeValidReport({ id: '' }), 'en'),
      /missing report id or query/i
    );
    assert.throws(
      () => validateInvestigationReport(makeValidReport({ assessment: '100% True' }), 'en'),
      /invalid or missing assessment label/i
    );
    assert.throws(
      () => validateInvestigationReport(makeValidReport({ sections: {} }), 'bn'),
      /sections\.sourceAnalysis/i
    );
  });

  it('maps reports with separated evidence, cited vs more sources, and never invents calibrated probabilities', () => {
    const report = validateInvestigationReport(
      makeValidReport({
        evidenceIntelligence: {
          independentClusterCount: 2,
          supportingIndependentCount: 1,
          contradictingIndependentCount: 1,
          rejectedCitationCount: 1,
          isStatisticallyCalibratedProbability: true, // adapter must force false
          fallbackUsed: false,
        },
      }),
      'en'
    );
    assert.equal(report.evidenceIntelligence?.isStatisticallyCalibratedProbability, false);

    const presentation = mapReportToPresentationModel(report);
    assert.equal(presentation.supportingSources.length, 1);
    assert.equal(presentation.opposingSources.length, 1);
    assert.equal(presentation.contextSources.length, 1);
    assert.equal(presentation.unmatchedSources.length, 1);
    assert.equal(presentation.citedSources.length, 2); // S1, S2
    assert.equal(presentation.moreSources.length, 1); // S3
    assert.equal(presentation.uniqueHosts.length, 3);
    assert.equal(presentation.isInsufficientEvidence, false);
    assert.equal(presentation.insufficientReasonCode, null);
    assert.equal(presentation.verifiedUrlCount, 3);
  });

  it('marks insufficient evidence honestly for zero sources and insufficient verdicts', () => {
    const zeroSrc = validateInvestigationReport(
      makeValidReport({
        sections: {
          directAnswer: 'No verified sources found.',
          supportingEvidence: [],
          contradictingEvidence: [],
          sourceAnalysis: [],
          evidenceAssessment: {},
          finalAssessment: '',
        },
      }),
      'en'
    );
    const pZero = mapReportToPresentationModel(zeroSrc);
    assert.equal(pZero.isInsufficientEvidence, true);
    assert.equal(pZero.insufficientReasonCode, 'zero_sources');

    const notSupported = validateInvestigationReport(
      makeValidReport({ assessment: 'Not Sufficiently Supported' }),
      'en'
    );
    const pNot = mapReportToPresentationModel(notSupported);
    assert.equal(pNot.isInsufficientEvidence, true);
    assert.equal(pNot.insufficientReasonCode, 'not_sufficiently_supported');

    const insufficientClass = validateInvestigationReport(
      makeValidReport({ evidenceClassification: 'Insufficient Evidence' }),
      'en'
    );
    const pClass = mapReportToPresentationModel(insufficientClass);
    assert.equal(pClass.isInsufficientEvidence, true);
    assert.equal(pClass.insufficientReasonCode, 'insufficient_classification');

    const unverifiable = validateInvestigationReport(
      makeValidReport({
        evidenceIntelligence: { verificationStatus: 'Unverifiable' },
      }),
      'en'
    );
    const pUnv = mapReportToPresentationModel(unverifiable);
    assert.equal(pUnv.isInsufficientEvidence, true);
    assert.equal(pUnv.insufficientReasonCode, 'unverifiable');
  });

  it('validates search responses and flags missing safe URLs honestly', () => {
    const valid = validateWebSearchResponse(
      {
        id: 'srch_1',
        query: 'VERIQ sources',
        overview: 'Search overview.',
        keyTakeaways: ['Point 1'],
        sources: [
          {
            id: 'S1',
            originalTitle: 'Alpha',
            url: 'https://www.alpha.org/page',
            domain: 'alpha.org',
            snippet: 'Snippet A',
            relevanceNote: 'High',
          },
          {
            id: 'S2',
            originalTitle: 'Duplicate URL',
            url: 'https://www.alpha.org/page',
            domain: 'alpha.org',
            snippet: 'Dup',
            relevanceNote: 'Dup',
          },
        ],
      },
      'en'
    );
    const mapped = mapSearchToPresentationModel(valid);
    assert.equal(mapped.citedSources.length, 1);
    assert.equal(mapped.uniqueHosts[0], 'alpha.org');
    assert.equal(mapped.isMissingSources, false);

    const emptySearch: WebSearchResponse = validateWebSearchResponse(
      {
        id: 'srch_2',
        query: 'Nothing',
        overview: 'No safe links found.',
        sources: [{ id: 'S1', originalTitle: 'Bad', url: 'ftp://invalid.host/file' }],
      },
      'bn'
    );
    const emptyMapped = mapSearchToPresentationModel(emptySearch);
    assert.equal(emptyMapped.isMissingSources, true);
    assert.equal(emptyMapped.verifiedUrlCount, 0);

    assert.throws(() => validateWebSearchResponse({ id: 'x', query: 'y' }, 'en'));
  });

  it('validates assistant messages and thread send responses with diagnostic headers', () => {
    const ast = validateAssistantMessage({ id: 'a1', content: 'Grounded answer.' }, 'en');
    assert.equal(ast.role, 'assistant');
    assert.equal(ast.content, 'Grounded answer.');
    assert.throws(() => validateAssistantMessage({ content: '   ' }, 'en'));

    const headers = new Map<string, string>([
      ['X-VERIQ-Cache', 'HIT'],
      ['X-VERIQ-Model-Used', 'gemini-test'],
      ['X-VERIQ-Fallback-Used', 'true'],
    ]);
    const res = validateThreadSendResponse(
      {
        thread: { id: 't1', title: 'T', messages: [] },
        userMessage: { id: 'u1', role: 'user', content: 'Q' },
        assistantMessage: { id: 'a1', role: 'assistant', content: 'A' },
        deduplicated: false,
        report: makeValidReport(),
        backend: 'postgres',
      },
      { get: (k: string) => headers.get(k) ?? null },
      'en'
    );
    assert.equal(res.backend, 'postgres');
    assert.equal(res.cacheHit, true);
    assert.equal(res.modelUsed, 'gemini-test');
    assert.equal(res.fallbackUsed, true);
    assert.ok(res.report);
    assert.equal((res.report as InvestigationReport).id, 'rep_test_1');

    assert.throws(() => validateThreadSendResponse({ thread: {} }, null, 'en'));
  });

  it('enforces stale response guarding', () => {
    const guard = createStaleResponseGuard();
    const t1 = guard.next();
    assert.equal(guard.isCurrent(t1), true);
    const t2 = guard.next();
    assert.equal(guard.isCurrent(t1), false);
    assert.equal(guard.isCurrent(t2), true);
    guard.invalidate();
    assert.equal(guard.isCurrent(t2), false);
  });

  it('supports external cancellation and timeout detection', async () => {
    const ext = new AbortController();
    const sigCancel = createAbortableRequestSignal(5000, ext.signal);
    ext.abort();
    assert.equal(sigCancel.signal.aborted, true);
    assert.equal(sigCancel.didTimeout(), false);
    sigCancel.cleanup();

    const sigTimeout = createAbortableRequestSignal(25);
    await new Promise((resolve) => setTimeout(resolve, 60));
    assert.equal(sigTimeout.signal.aborted, true);
    assert.equal(sigTimeout.didTimeout(), true);
    sigTimeout.cleanup();
  });

  it('enforces static security & honesty contracts across integrated frontend files', () => {
    const root = process.cwd();
    const srcFiles = [
      'src/App.tsx',
      'src/utils/veriqAdapter.ts',
      'src/utils/threadApi.ts',
      'src/components/SourcesBottomSheet.tsx',
      'src/components/ProfileSheet.tsx',
      'src/components/InvestigationReportView.tsx',
      'src/components/SearchResultsView.tsx',
      'src/components/InvestigationAssistant.tsx',
    ];
    for (const rel of srcFiles) {
      const content = fs.readFileSync(path.join(root, rel), 'utf8');
      assert.doesNotMatch(content, /window\.claude/, `${rel} must not call window.claude`);
      assert.doesNotMatch(content, /askVeriq\s*\(/, `${rel} must not contain prototype askVeriq()`);
      assert.doesNotMatch(content, /dangerouslySetInnerHTML/, `${rel} must not inject raw HTML`);
      assert.doesNotMatch(content, /process\.env\./, `${rel} must not access server env vars`);
    }

    const sheet = fs.readFileSync(path.join(root, 'src/components/SourcesBottomSheet.tsx'), 'utf8');
    assert.match(sheet, /toSafeExternalUrl/);
    assert.match(sheet, /rel="noopener noreferrer"/);
    assert.match(sheet, /target="_blank"/);

    const profile = fs.readFileSync(path.join(root, 'src/components/ProfileSheet.tsx'), 'utf8');
    assert.match(profile, /never sent to the AI/i);
    assert.match(profile, /Direct server feedback submission is not available yet/i);
  });
});
