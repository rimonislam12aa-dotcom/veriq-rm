import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import type { RawRetrievedCandidate } from '../server/searchQuality.js';
import { createEvidenceIntelligenceService } from '../server/services/evidence/evidenceIntelligenceService.js';
import {
  createEvidenceVerificationCore,
  EVIDENCE_VERIFICATION_ENGINE_VERSION,
} from '../server/services/evidence/evidenceVerificationCore.js';
import type { EvidenceProviderAdapters } from '../server/services/evidence/evidenceCollector.js';

function makeEmptyAdapters(candidates: RawRetrievedCandidate[] = []): EvidenceProviderAdapters {
  const emptyStatus = (
    channel:
      | 'World Bank'
      | 'PubMed'
      | 'DOAJ'
      | 'BD Government RSS'
      | 'International Org RSS'
  ) => ({
    candidates: [] as RawRetrievedCandidate[],
    status: { channel, status: 'empty' as const, retrievedCount: 0, keptCount: 0 },
  });

  return {
    openalex: async () => candidates,
    crossref: async () => [],
    worldBankDocuments: async () => emptyStatus('World Bank'),
    worldBankIndicator: async () => emptyStatus('World Bank'),
    pubmed: async () => emptyStatus('PubMed'),
    doaj: async () => emptyStatus('DOAJ'),
    governmentRss: async (_q, channel) => emptyStatus(channel),
    googleNews: async () => [],
    wikipedia: async () => [],
    corpus: async () => ({ candidates: [] }),
    verifyDoiBatch: async (cands) => cands,
  };
}

function makeSupportingCandidate(): RawRetrievedCandidate {
  return {
    id: 'C1',
    channel: 'OpenAlex',
    hasAbstract: true,
    originalTitle: 'Solar capacity increased in Bangladesh in 2024',
    url: 'https://doi.org/10.1016/j.rser.2024.111222',
    domain: 'doi.org',
    categoryHint: 'Academic & Scientific',
    publicationDate: '2024-06-15',
    publisher: 'Renewable and Sustainable Energy Reviews',
    extractedText:
      'Peer-reviewed analysis confirms solar electricity capacity increased in Bangladesh in 2024.',
    doi: '10.1016/j.rser.2024.111222',
    verificationStatus: 'verified_metadata',
  };
}

test('EvidenceVerificationCore has zero direct or transitive Express imports', () => {
  const root = process.cwd();
  const entry = path.resolve(root, 'server/services/evidence/evidenceVerificationCore.ts');
  const visited = new Set<string>();
  const stack = [entry];
  const expressHits: string[] = [];

  const importRe = /(?:import|export)\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]/g;

  while (stack.length > 0) {
    const file = stack.pop()!;
    if (visited.has(file) || !fs.existsSync(file)) continue;
    visited.add(file);

    const src = fs.readFileSync(file, 'utf8');
    let match: RegExpExecArray | null;
    importRe.lastIndex = 0;
    while ((match = importRe.exec(src)) !== null) {
      const spec = match[1];
      if (spec === 'express' || spec.startsWith('express/')) {
        expressHits.push(`${path.relative(root, file)} -> ${spec}`);
        continue;
      }
      if (!spec.startsWith('.')) continue;

      const base = path.resolve(path.dirname(file), spec);
      const candidates = [
        base,
        base.replace(/\.js$/, '.ts'),
        `${base}.ts`,
        path.join(base, 'index.ts'),
      ];
      const resolved = candidates.find((c) => fs.existsSync(c) && fs.statSync(c).isFile());
      if (resolved && !visited.has(resolved)) {
        stack.push(resolved);
      }
    }
  }

  assert.equal(
    expressHits.length,
    0,
    `Expected zero direct/transitive Express imports, found: ${expressHits.join(', ')}`
  );
  assert.ok(visited.size >= 10, `Expected graph traversal across evidence modules, visited ${visited.size}`);
});

test('EvidenceVerificationCore executes with plain DTO input and no Express Request/Response (EN & BN)', async () => {
  const core = createEvidenceVerificationCore({
    providerAdapters: makeEmptyAdapters([makeSupportingCandidate()]),
  });

  const enResult = await core.verify(
    {
      claim: 'Solar capacity increased in Bangladesh in 2024',
      options: { enableSemanticReasoning: false, verifyDois: false },
    },
    {
      requestId: 'req-en-1',
      correlationId: 'corr-en-1',
      callerKind: 'api_key',
      callerId: 'client-123',
      tenantId: 'tenant-a',
      idempotencyKey: 'idem-001',
    }
  );

  assert.equal(enResult.report.claim.language, 'en');
  assert.equal(enResult.report.reportLanguage, 'en');
  assert.equal(enResult.metadata.requestId, 'req-en-1');
  assert.equal(enResult.metadata.correlationId, 'corr-en-1');
  assert.equal(enResult.metadata.callerKind, 'api_key');
  assert.equal(enResult.metadata.callerId, 'client-123');
  assert.equal(enResult.metadata.tenantId, 'tenant-a');
  assert.equal(enResult.metadata.idempotencyKey, 'idem-001');
  assert.equal(enResult.metadata.engineVersion, EVIDENCE_VERIFICATION_ENGINE_VERSION);
  assert.match(enResult.metadata.claimSha256, /^[0-9a-f]{64}$/);
  assert.equal(enResult.metadata.sourceCount, enResult.report.citations.length);
  assert.equal(enResult.report.citations.length, 1);

  const bnResult = await core.verify({
    claim: 'বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ ক্ষমতা বেড়েছে।',
    options: { enableSemanticReasoning: false, verifyDois: false },
  });

  assert.equal(bnResult.report.claim.language, 'bn');
  assert.equal(bnResult.report.reportLanguage, 'bn');
  assert.equal(bnResult.metadata.callerKind, 'system');
  assert.equal(bnResult.metadata.callerId, 'system');
  assert.ok(bnResult.report.methodology.includes('Evidence Intelligence'));
});

test('EvidenceVerificationCore honors AbortSignal and surfaces errors without swallowing', async () => {
  const core = createEvidenceVerificationCore({
    providerAdapters: makeEmptyAdapters([]),
  });

  const controller = new AbortController();
  controller.abort(new Error('CLIENT_CANCELLED'));

  await assert.rejects(
    () =>
      core.verify(
        { claim: 'Test cancellation claim' },
        { abortSignal: controller.signal }
      ),
    /CLIENT_CANCELLED/
  );
});

test('EvidenceIntelligenceService delegates cleanly to EvidenceVerificationCore while preserving HTTP/history adapter behavior', async () => {
  let persistCalls = 0;
  const headers: Record<string, string> = {};
  const emittedEvents: string[] = [];

  const service = createEvidenceIntelligenceService({
    providerAdapters: makeEmptyAdapters([makeSupportingCandidate()]),
    eventService: {
      emitSafe: async (evt: { eventType: string }) => {
        emittedEvents.push(evt.eventType);
      },
    } as never,
    historyService: {
      backend: 'sqlite',
      persistInvestigationOutcome: async () => {
        persistCalls += 1;
        throw new Error('SIMULATED_DB_FAILURE');
      },
    } as never,
  });

  const report = await service.verifyClaim('Solar capacity increased in Bangladesh in 2024', {
    enableSemanticReasoning: false,
    verifyDois: false,
    req: { headers: { 'x-requested-with': 'VERIQ-Client' } } as never,
    res: {
      headersSent: false,
      setHeader(name: string, value: string) {
        headers[name.toLowerCase()] = value;
      },
    } as never,
  });

  assert.ok(report.id);
  assert.equal(report.citations.length, 1);
  assert.equal(persistCalls, 1);
  assert.equal(headers['x-veriq-history-persisted'], 'false');
  assert.equal(headers['x-veriq-history-status'], 'database_error');
  assert.equal(headers['x-veriq-history-backend'], 'sqlite');
  assert.deepEqual(emittedEvents, ['investigation.requested', 'investigation.completed']);
});
