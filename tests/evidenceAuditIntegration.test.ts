import assert from 'node:assert/strict';
import test from 'node:test';
import type { RawRetrievedCandidate } from '../server/searchQuality.js';
import type { Phase2Store } from '../server/phase2Db.js';
import {
  createAuditService,
  type AuditService,
  type RecordAuditInput,
} from '../server/services/auditService.js';
import { createEventService } from '../server/services/eventService.js';
import type { EvidenceProviderAdapters } from '../server/services/evidence/evidenceCollector.js';
import {
  createEvidenceIntelligenceService,
  EVIDENCE_VERIFICATION_ENGINE_VERSION,
} from '../server/services/evidence/evidenceIntelligenceService.js';
import { generateUuidV7 } from '../server/services/idGenerator.js';
import { generateSecureSessionToken } from '../server/services/sessionToken.js';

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

function makeSupportingCandidate(extraText?: string): RawRetrievedCandidate {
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
      extraText ??
      'Peer-reviewed analysis confirms solar electricity capacity increased in Bangladesh in 2024.',
    doi: '10.1016/j.rser.2024.111222',
    verificationStatus: 'verified_metadata',
  };
}

function createMockAuditService(
  impl?: (input: RecordAuditInput) => Promise<void> | void
): {
  auditService: AuditService;
  recorded: RecordAuditInput[];
} {
  const recorded: RecordAuditInput[] = [];
  const auditService = {
    isConfigured: () => true,
    recordAuditEvent: async (input: RecordAuditInput) => {
      recorded.push(input);
      if (impl) {
        await impl(input);
      }
      return {
        persisted: true,
        record: {
          id: generateUuidV7(),
          eventType: input.eventType,
          actor: input.actor ?? 'anonymous',
          role: input.role ?? null,
          ipAddress: null,
          targetType: input.targetType ?? null,
          targetId: input.targetId ?? null,
          status: input.status,
          detail: input.detail ?? null,
          correlationId: input.correlationId ?? null,
          createdAt: new Date().toISOString(),
        },
      };
    },
  } as unknown as AuditService;

  return { auditService, recorded };
}

test('successful verification records sanitized requested and completed audit events with required metadata', async () => {
  const { auditService, recorded } = createMockAuditService();
  const correlationId = generateUuidV7();
  const identityId = generateUuidV7();
  const requestId = 'req-audit-en-001';

  const service = createEvidenceIntelligenceService({
    providerAdapters: makeEmptyAdapters([makeSupportingCandidate()]),
    auditService,
  });

  const report = await service.verifyClaim(
    'Solar capacity increased in Bangladesh in 2024',
    {
      requestId,
      correlationId,
      actor: {
        actorKind: 'registered_user',
        identityId,
        verified: true,
      },
      enableSemanticReasoning: false,
      verifyDois: false,
    }
  );

  assert.equal(recorded.length, 2);

  const [reqAudit, completedAudit] = recorded;
  assert.equal(reqAudit.eventType, 'investigation_requested');
  assert.equal(reqAudit.status, 'success');
  assert.equal(reqAudit.actor, identityId);
  assert.equal(reqAudit.role, 'web_session');
  assert.equal(reqAudit.targetType, 'investigation');
  assert.ok(reqAudit.targetId);
  assert.equal(reqAudit.correlationId, correlationId);
  assert.ok(reqAudit.detail?.includes('status=requested'));
  assert.ok(reqAudit.detail?.includes(`eng=${EVIDENCE_VERIFICATION_ENGINE_VERSION}`));
  assert.ok(reqAudit.detail?.includes(`req=${requestId}`));
  assert.ok(reqAudit.detail?.includes('caller=web_session'));
  assert.ok(reqAudit.detail?.includes(`vid=${reqAudit.targetId}`));

  assert.equal(completedAudit.eventType, 'investigation_completed');
  assert.equal(completedAudit.status, 'success');
  assert.equal(completedAudit.actor, identityId);
  assert.equal(completedAudit.role, 'web_session');
  assert.equal(completedAudit.targetType, 'investigation');
  assert.equal(completedAudit.targetId, report.id);
  assert.equal(completedAudit.correlationId, correlationId);
  assert.ok(completedAudit.detail?.includes('status=completed'));
  assert.ok(completedAudit.detail?.includes(`eng=${EVIDENCE_VERIFICATION_ENGINE_VERSION}`));
  assert.match(completedAudit.detail ?? '', /dur=\d+ms/);
  assert.ok(completedAudit.detail?.includes(`req=${requestId}`));
  assert.ok(completedAudit.detail?.includes('caller=web_session'));
  assert.ok(completedAudit.detail?.includes(`vid=${report.id}`));
  assert.ok(completedAudit.detail?.includes(`srcs=${report.citations.length}`));
});

test('failed verification records safe failure audit event and never records completion', async () => {
  const { auditService, recorded } = createMockAuditService();
  const correlationId = generateUuidV7();
  const fakeApiKey = ['sk', 'live', 'secret123456789012345678'].join('-');
  const secretProviderError = Object.assign(
    new Error(`Upstream failed with api_key=${fakeApiKey} postgresql://u:p@db.neon.tech/app`),
    { code: 'ETIMEDOUT' }
  );

  const failingCollectorService = createEvidenceIntelligenceService({
    collector: {
      collect: async () => {
        throw secretProviderError;
      },
    } as never,
    auditService,
  });

  await assert.rejects(
    () =>
      failingCollectorService.verifyClaim('Confidential failure claim XYZ-991', {
        correlationId,
        requestId: 'req-fail-001',
        enableSemanticReasoning: false,
      }),
    (err: unknown) => err === secretProviderError
  );

  assert.equal(recorded.length, 2);
  assert.equal(recorded[0].eventType, 'investigation_requested');
  assert.equal(recorded[1].eventType, 'investigation_failed');
  assert.equal(recorded[1].status, 'failure');
  assert.equal(recorded[1].correlationId, correlationId);
  assert.ok(recorded[1].detail?.includes('status=failed'));
  assert.ok(recorded[1].detail?.includes('err=timeout'));
  assert.ok(recorded[1].detail?.includes(`eng=${EVIDENCE_VERIFICATION_ENGINE_VERSION}`));
  assert.match(recorded[1].detail ?? '', /dur=\d+ms/);
  assert.ok(recorded[1].detail?.includes('req=req-fail-001'));

  const serialized = JSON.stringify(recorded);
  assert.ok(!serialized.includes('investigation_completed'));
  assert.ok(!serialized.includes('Confidential failure claim XYZ-991'));
  assert.ok(!serialized.includes('sk-live-secret'));
  assert.ok(!serialized.includes('db.neon.tech'));
  assert.ok(!serialized.includes('u:p@'));

  // Also verify AbortError categorization without leaking abort reason text
  const controller = new AbortController();
  controller.abort(new Error('USER_CANCELLED_SECRET_DETAIL'));
  const abortAudit = createMockAuditService();
  const abortService = createEvidenceIntelligenceService({
    providerAdapters: makeEmptyAdapters([]),
    auditService: abortAudit.auditService,
  });
  await assert.rejects(
    () => abortService.verifyClaim('Abort claim', { abortSignal: controller.signal }),
    /USER_CANCELLED_SECRET_DETAIL/
  );
  assert.ok(abortAudit.recorded.some((r) => r.eventType === 'investigation_failed' && r.detail?.includes('err=aborted')));
  assert.ok(!abortAudit.recorded.some((r) => r.eventType === 'investigation_completed'));
});

test('raw claim text, Bengali claims, API keys, session cookies, passwords, DSNs, and provider payloads never appear in audit payloads', async () => {
  const { auditService, recorded } = createMockAuditService();
  const rawSessionToken = generateSecureSessionToken();
  const rawApiKey = ['sk', 'live', 'supersecretapikey1234567890'].join('-');
  const rawDsn = 'postgresql://admin:hunter2@ep-secret.neon.tech:5432/veriq?sslmode=require';
  const rawEmail = 'researcher@example.org';
  const providerPayloadSecret = 'PROVIDER_INTERNAL_SECRET_PAYLOAD_778899';
  const enClaim = `Private claim with ${rawApiKey} and Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456`;
  const bnClaim = 'গোপন তথ্য: বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ উৎপাদন বেড়েছে।';

  const service = createEvidenceIntelligenceService({
    providerAdapters: makeEmptyAdapters([
      makeSupportingCandidate(`Evidence text containing ${providerPayloadSecret}`),
    ]),
    auditService,
  });

  const enReport = await service.verifyClaim(enClaim, {
    requestId: rawApiKey,
    correlationId: rawSessionToken,
    actor: {
      actorKind: 'anonymous_session',
      actorId: rawEmail,
      sessionId: rawSessionToken,
      verified: true,
    },
    req: {
      headers: {
        authorization: `Bearer ${rawSessionToken}`,
        cookie: `veriq_session=${rawSessionToken}; theme=dark`,
        'x-api-key': rawApiKey,
      },
    } as never,
    enableSemanticReasoning: false,
    verifyDois: false,
  });

  const bnReport = await service.verifyClaim(bnClaim, {
    requestId: `password=${rawDsn}`,
    actor: {
      actorKind: 'anonymous_session',
      actorId: rawDsn,
      verified: true,
    },
    enableSemanticReasoning: false,
    verifyDois: false,
  });

  assert.equal(enReport.reportLanguage, 'en');
  assert.equal(bnReport.reportLanguage, 'bn');
  assert.equal(recorded.length, 4);

  const serialized = JSON.stringify(recorded);
  for (const forbidden of [
    enClaim,
    bnClaim,
    'গোপন তথ্য',
    'Private claim',
    rawApiKey,
    rawSessionToken,
    rawDsn,
    rawEmail,
    providerPayloadSecret,
    'hunter2',
    'veriq_session=',
    'Bearer ',
    'ep-secret.neon.tech',
  ]) {
    assert.ok(
      !serialized.includes(forbidden),
      `Sensitive value leaked into audit payload: ${forbidden}`
    );
  }
});

test('audit service failure (rejected promise or sync throw) never breaks successful verification or masks original errors', async () => {
  const rejectingAudit = createMockAuditService(async () => {
    throw new Error('AUDIT_DB_UNAVAILABLE');
  });
  const throwingAudit = {
    isConfigured: () => true,
    recordAuditEvent: () => {
      throw new Error('AUDIT_SYNC_EXPLOSION');
    },
  } as unknown as AuditService;

  const okWithReject = createEvidenceIntelligenceService({
    providerAdapters: makeEmptyAdapters([makeSupportingCandidate()]),
    auditService: rejectingAudit.auditService,
  });
  const report1 = await okWithReject.verifyClaim('Solar capacity increased in Bangladesh in 2024', {
    enableSemanticReasoning: false,
    verifyDois: false,
  });
  assert.ok(report1.id);
  assert.equal(report1.citations.length, 1);
  assert.equal(rejectingAudit.recorded.length, 2);

  const okWithSyncThrow = createEvidenceIntelligenceService({
    providerAdapters: makeEmptyAdapters([makeSupportingCandidate()]),
    auditService: throwingAudit,
  });
  const report2 = await okWithSyncThrow.verifyClaim('বাংলাদেশে ২০২৪ সালে সৌর বিদ্যুৎ ক্ষমতা বেড়েছে।', {
    enableSemanticReasoning: false,
    verifyDois: false,
  });
  assert.ok(report2.id);
  assert.equal(report2.reportLanguage, 'bn');

  const originalError = new Error('ORIGINAL_VERIFICATION_FAILURE');
  const failingWithBrokenAudit = createEvidenceIntelligenceService({
    collector: {
      collect: async () => {
        throw originalError;
      },
    } as never,
    auditService: rejectingAudit.auditService,
  });

  await assert.rejects(
    () => failingWithBrokenAudit.verifyClaim('Claim triggering original error'),
    (err: unknown) => err === originalError
  );
});

test('deduplicates eventService/auditService writes and preserves history and event behavior', async () => {
  const appendedLogs: Array<Record<string, unknown>> = [];
  const mockAuditStore = {
    isConfigured: () => true,
    appendAuditLog: async (entry: Record<string, unknown>) => {
      appendedLogs.push(entry);
    },
    listAuditLogs: async () => [],
  } as unknown as Phase2Store;

  const auditService = createAuditService({ auditStore: mockAuditStore });
  const eventService = createEventService({ auditService });
  const emittedEvents: string[] = [];
  eventService.onAny((evt) => {
    emittedEvents.push(evt.eventType);
  });

  const headers: Record<string, string> = {};
  let historyCalls = 0;

  const service = createEvidenceIntelligenceService({
    providerAdapters: makeEmptyAdapters([makeSupportingCandidate()]),
    auditService,
    eventService,
    historyService: {
      backend: 'sqlite',
      persistInvestigationOutcome: async () => {
        historyCalls += 1;
        headers['x-veriq-history-persisted'] = 'true';
        headers['x-veriq-history-status'] = 'persisted';
        headers['x-veriq-history-backend'] = 'sqlite';
        return {
          persisted: true,
          status: 'persisted',
          backend: 'sqlite',
          hasSession: true,
        };
      },
    } as never,
  });

  const req = { headers: { 'x-requested-with': 'VERIQ-Client' } } as never;
  const res = {
    headersSent: false,
    setHeader(name: string, value: string) {
      headers[name.toLowerCase()] = value;
    },
  } as never;

  const report1 = await service.verifyClaim('Solar capacity increased in Bangladesh in 2024', {
    idempotencyKey: 'idem-audit-dedupe-001',
    enableSemanticReasoning: false,
    verifyDois: false,
    req,
    res,
  });
  assert.ok(report1.id);
  assert.equal(historyCalls, 1);
  assert.equal(headers['x-veriq-history-persisted'], 'true');
  assert.deepEqual(emittedEvents, ['investigation.requested', 'investigation.completed']);

  // Exactly 1 requested + 1 completed audit record (no duplicate from eventService auto-audit)
  assert.deepEqual(
    appendedLogs.map((l) => l.eventType),
    ['investigation_requested', 'investigation_completed']
  );

  // Repeated completed call with the same idempotencyKey should not write duplicate audit rows
  const report2 = await service.verifyClaim('Solar capacity increased in Bangladesh in 2024', {
    idempotencyKey: 'idem-audit-dedupe-001',
    enableSemanticReasoning: false,
    verifyDois: false,
    req,
    res,
  });
  assert.ok(report2.id);
  assert.equal(appendedLogs.length, 2);
  assert.deepEqual(emittedEvents, [
    'investigation.requested',
    'investigation.completed',
    'investigation.requested',
    'investigation.completed',
  ]);
});
