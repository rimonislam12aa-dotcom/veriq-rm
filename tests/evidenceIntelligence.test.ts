import test from 'node:test';
import assert from 'node:assert/strict';
import { verifySourceDoiMetadata } from '../server/doiVerifier.js';
import {
  NodeRobotsComplianceGuard,
  safeServerFetch,
  VERIQ_CRAWLER_USER_AGENT,
} from '../server/robotsCompliance.js';
import {
  buildQueryProfile,
  scoreCandidateRelevance,
  type RawRetrievedCandidate,
} from '../server/searchQuality.js';
import {
  calibrateEvidenceClassification,
  evaluateSourceReliability,
} from '../server/sourceReliability.js';
import type { VerifiedSource } from '../src/types/veriq.js';

function makeCandidate(overrides: Partial<RawRetrievedCandidate>): RawRetrievedCandidate {
  return {
    id: 'S1',
    channel: 'OpenAlex',
    hasAbstract: true,
    originalTitle: 'Rooftop solar energy adoption in Bangladesh',
    url: 'https://doi.org/10.1016/j.rser.2024.100001',
    domain: 'doi.org',
    categoryHint: 'Academic & Scientific',
    publicationDate: '2024',
    publisher: 'Renewable and Sustainable Energy Reviews',
    extractedText:
      'Abstract: Observational study of rooftop solar net metering across industrial zones in Bangladesh.',
    doi: '10.1016/j.rser.2024.100001',
    ...overrides,
  };
}

test('DOI verification verifies matching Crossref metadata and flags mismatches, 404s, and retractions honestly', async () => {
  const validCandidate = makeCandidate({});
  const validOutcome = await verifySourceDoiMetadata(validCandidate, {
    skipDnsCheck: true,
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          message: {
            DOI: '10.1016/j.rser.2024.100001',
            title: ['Rooftop solar energy adoption in Bangladesh'],
            publisher: 'Elsevier BV',
            'container-title': ['Renewable and Sustainable Energy Reviews'],
            type: 'journal-article',
            author: [{ given: 'Amina', family: 'Rahman' }],
            issued: { 'date-parts': [[2024, 5]] },
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      ),
  });
  assert.equal(validOutcome.status, 'verified_metadata');
  assert.deepEqual(validOutcome.verifiedAuthors, ['Amina Rahman']);
  assert.equal(validOutcome.verifiedPublisher, 'Elsevier BV');

  // Metadata mismatch (DOI points to a completely unrelated article/year)
  const mismatchOutcome = await verifySourceDoiMetadata(validCandidate, {
    skipDnsCheck: true,
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          message: {
            DOI: '10.1016/j.rser.2024.100001',
            title: ['Quantum Hall conductivity in graphene bilayers at 4 Kelvin'],
            publisher: 'APS',
            issued: { 'date-parts': [[2019, 1]] },
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      ),
  });
  assert.equal(mismatchOutcome.status, 'metadata_mismatch');
  assert.match(mismatchOutcome.note, /Title mismatch/i);

  // Non-existent DOI (404)
  const missingOutcome = await verifySourceDoiMetadata(
    makeCandidate({ doi: '10.9999/nonexistent-doi-xyz', url: 'https://doi.org/10.9999/nonexistent-doi-xyz' }),
    {
      skipDnsCheck: true,
      fetchImpl: async () => new Response('Not Found', { status: 404 }),
    }
  );
  assert.equal(missingOutcome.status, 'verification_failed');

  // Retracted DOI
  const retractedOutcome = await verifySourceDoiMetadata(
    makeCandidate({ doi: '10.1016/retracted-study-1' }),
    {
      skipDnsCheck: true,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            message: {
              DOI: '10.1016/retracted-study-1',
              title: ['Rooftop solar energy adoption in Bangladesh'],
              'update-to': [{ type: 'retraction' }],
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        ),
    }
  );
  assert.equal(retractedOutcome.status, 'verification_failed');
  assert.match(retractedOutcome.note, /retraction/i);
});

test('Source reliability prioritizes institutional & academic sources over blogs/social and flags DOI caveats & access levels', () => {
  const whoPrimary = evaluateSourceReliability({
    url: 'https://www.who.int/news-room/fact-sheets/detail/microplastics',
    domain: 'who.int',
    channel: 'International Org RSS',
    categoryHint: 'International Organization',
    originalTitle: 'WHO Microplastics Systematic Review Statement',
    extractedText:
      'Systematic review by the World Health Organization evaluating human exposure pathways and methodological limits.',
  });
  assert.equal(whoPrimary.reliabilityTier, 'priority_1_primary');
  assert.equal(whoPrimary.studyType, 'systematic_review');
  assert.equal(whoPrimary.contentAccessLevel, 'Snippet Only');

  const mediumBlog = evaluateSourceReliability({
    url: 'https://medium.com/@random/microplastics-truth',
    domain: 'medium.com',
    channel: 'Google News RSS',
    categoryHint: 'Other Web Source',
    originalTitle: 'Why microplastics are everywhere',
    extractedText: 'Personal blog post summarizing social media commentary.',
  });
  assert.equal(mediumBlog.reliabilityTier, 'priority_4_other');
  assert.equal(mediumBlog.isLowCredibilityHost, true);
  assert.ok(whoPrimary.reliabilityScore > mediumBlog.reliabilityScore);

  const predatoryPreprint = evaluateSourceReliability({
    url: 'https://doi.org/10.9999/predatory-01',
    domain: 'doi.org',
    channel: 'CrossRef',
    categoryHint: 'Academic & Scientific',
    originalTitle: 'Preprint on miracle solar cure',
    publisher: 'International Journal of Innovative Research',
    doi: '10.9999/predatory-01',
    extractedText: 'Author-uploaded preprint not peer-reviewed.',
    verificationStatus: 'metadata_mismatch',
  });
  assert.equal(predatoryPreprint.hasPredatoryOrUnverifiableCue, true);
  assert.ok(predatoryPreprint.warnings.length >= 2);

  // Scoring penalty enforces lower rank for blog hosts & failed DOIs
  const profile = buildQueryProfile('Bangladesh rooftop solar energy adoption', 'en');
  const verifiedScore = scoreCandidateRelevance(
    makeCandidate({ verificationStatus: 'verified_metadata' }),
    profile
  );
  const failedDoiScore = scoreCandidateRelevance(
    makeCandidate({ verificationStatus: 'verification_failed' }),
    profile
  );
  assert.ok(verifiedScore.relevanceScore > failedDoiScore.relevanceScore);
});

test('Evidence classification accurately distinguishes Strong, Moderate, Limited, Insufficient, and Conflicting Evidence', () => {
  const mkVerified = (id: string, tier: VerifiedSource['reliabilityTier'], access: VerifiedSource['contentAccessLevel']): VerifiedSource => ({
    id,
    originalTitle: `Study ${id}`,
    url: `https://who.int/doc/${id}`,
    domain: 'who.int',
    category: 'International Organization',
    publicationDate: '2025',
    relevantFinding: 'Verified finding.',
    authorityAssessment: 'WHO',
    methodologyNote: access ?? 'Abstract Reviewed',
    evidenceRole: 'supporting',
    reliabilityTier: tier,
    verificationStatus: 'verified_metadata',
    contentAccessLevel: access,
  });

  assert.equal(
    calibrateEvidenceClassification('Strongly Supported', [
      mkVerified('S1', 'priority_1_primary', 'Abstract Reviewed'),
      mkVerified('S2', 'priority_1_primary', 'Full Text Reviewed'),
    ], 2),
    'Strong Evidence'
  );
  assert.equal(
    calibrateEvidenceClassification('Partially Supported', [
      mkVerified('S1', 'priority_2_research', 'Abstract Reviewed'),
    ], 1),
    'Moderate Evidence'
  );
  assert.equal(
    calibrateEvidenceClassification('Partially Supported', [
      mkVerified('S1', 'priority_4_other', 'Snippet Only'),
    ], 1),
    'Limited Evidence'
  );
  assert.equal(
    calibrateEvidenceClassification('Not Sufficiently Supported', [
      mkVerified('S1', 'priority_4_other', 'Snippet Only'),
    ], 1),
    'Insufficient Evidence'
  );
  assert.equal(
    calibrateEvidenceClassification('Mixed Evidence', [
      mkVerified('S1', 'priority_1_primary', 'Abstract Reviewed'),
      mkVerified('S2', 'priority_2_research', 'Abstract Reviewed'),
    ], 2),
    'Conflicting Evidence'
  );
});

test('Node safeServerFetch enforces SSRF redirect blocking, fail-closed robots.txt, bounded body size, and User-Agent compliance', async () => {
  const guard = new NodeRobotsComplianceGuard();

  // 1. Fail-closed robots.txt when robots returns 503
  const failClosedRes = await safeServerFetch('https://example.org/research/paper', {
    robotsGuard: guard,
    skipDnsCheck: true,
    fetchImpl: async (url) => {
      if (url.endsWith('/robots.txt')) {
        return new Response('Service Unavailable', { status: 503 });
      }
      return new Response('Should never fetch target', { status: 200 });
    },
  });
  assert.equal(failClosedRes.ok, false);
  assert.match(failClosedRes.blockedReason ?? '', /robots_fail_closed_http_503/);

  // 2. Redirect to private loopback IP blocked via manual redirect inspection
  const ssrfRedirectRes = await safeServerFetch('https://public-redirect.example/start', {
    enforceRobots: false,
    skipDnsCheck: true,
    fetchImpl: async (_url, init) => {
      const ua = (init?.headers as Record<string, string>)?.['User-Agent'];
      assert.equal(ua, VERIQ_CRAWLER_USER_AGENT);
      return new Response(null, {
        status: 302,
        headers: { Location: 'http://127.0.0.1:5432/admin' },
      });
    },
  });
  assert.equal(ssrfRedirectRes.ok, false);
  assert.equal(ssrfRedirectRes.blockedReason, 'invalid_or_private_url');

  // 3. DNS resolving hostname to private IPv4 blocked
  const dnsBlockedRes = await safeServerFetch('https://rebind.example/data', {
    enforceRobots: false,
    dnsResolver: async () => [{ address: '169.254.169.254', family: 4 }],
    fetchImpl: async () => new Response('Metadata secret', { status: 200 }),
  });
  assert.equal(dnsBlockedRes.ok, false);
  assert.equal(dnsBlockedRes.blockedReason, 'dns_resolved_private_ip');

  // 4. Response body capped cleanly at maxBytes
  const oversized = 'A'.repeat(2048);
  const cappedRes = await safeServerFetch('https://api.openalex.org/works/W1', {
    enforceRobots: false,
    skipDnsCheck: true,
    maxBytes: 256,
    fetchImpl: async () => new Response(oversized, { status: 200 }),
  });
  assert.equal(cappedRes.ok, true);
  assert.equal(cappedRes.bodyText.length, 256);
});
