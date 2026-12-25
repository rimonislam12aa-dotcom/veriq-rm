import type { ClientSessionRecord } from '../historyStore.js';
import type {
  HistoryEntry,
  InvestigationReport,
  WebSearchResponse,
} from '../../src/types/veriq.js';
import type { EventService } from './eventService.js';
import {
  assertValidUuid,
  isValidUuid,
  preserveOrGenerateEntryId,
} from './idGenerator.js';

export type IdentityKind = 'anonymous_session' | 'registered_user';
export type VerificationLevel =
  | 'session_token_verified'
  | 'registered_authenticated'
  | 'unverified';
export type IdentityStatus = 'active' | 'unverified' | 'revoked' | 'expired';

export interface RegisteredIdentityContext {
  userId: string;
  verificationLevel: 'registered_authenticated';
}

export interface FutureRegisteredIdentityProvider {
  /**
   * Optional future extension point for registered-user authentication providers.
   * Implementations must validate server-verified credentials (never raw client-claimed IDs).
   */
  resolveForSession(
    session: ClientSessionRecord
  ): Promise<RegisteredIdentityContext | null>;
}

export interface ResolvedIdentity {
  /** Canonical UUIDv7 application identity identifier (equals anonymousSessionId until user accounts exist). */
  identityId: string;
  kind: IdentityKind;
  verified: boolean;
  verificationLevel: VerificationLevel;
  status: IdentityStatus;
  /** Currently active session UUIDv7 backing this request. */
  activeSessionId: string;
  /** Canonical owner UUIDv7 used for existing investigation_history.session_id scoping. */
  anonymousSessionId: string;
  /** Reserved for future registered user account linkage; always null in current schema. */
  registeredUserId: string | null;
  capabilities: {
    canPersistHistory: boolean;
    canRotateSession: boolean;
    multiDeviceAccountBacked: boolean;
  };
}

export interface IdentityOwnershipResult {
  allowed: boolean;
  reason:
    | 'owner_match'
    | 'cross_identity_denied'
    | 'unverified_identity'
    | 'invalid_target';
}

export class IdentityResolutionError extends Error {
  public readonly code: string;
  public readonly status: number;

  constructor(code: string, message: string, status = 401) {
    super(message);
    this.name = 'IdentityResolutionError';
    this.code = code;
    this.status = status;
  }
}

export interface IdentityServiceOptions {
  registeredIdentityProvider?: FutureRegisteredIdentityProvider;
  eventService?: EventService;
}

/**
 * Central Identity Service for VERIQ.
 *
 * Bridges verified anonymous session identities today (client_sessions.id UUIDv7)
 * with a clean extension point for future registered user identities without
 * introducing fake authentication or unbacked database columns.
 */
export class IdentityService {
  private readonly registeredProvider: FutureRegisteredIdentityProvider | null;
  private readonly eventService: EventService | null;

  constructor(options?: IdentityServiceOptions) {
    this.registeredProvider = options?.registeredIdentityProvider ?? null;
    this.eventService = options?.eventService ?? null;
  }

  /**
   * Resolves a verified application identity strictly from a server-verified active session.
   * Never treats untrusted client-supplied identifiers as authenticated identities.
   */
  public async resolveFromVerifiedSession(
    session: ClientSessionRecord | null | undefined,
    status: IdentityStatus = 'active',
    options?: {
      correlationId?: string | null;
      source?: 'cookie' | 'issued' | 'registered';
    }
  ): Promise<ResolvedIdentity | null> {
    if (!session) {
      return null;
    }
    const cleanSessionId = assertValidUuid(session.id, 'sessionId');
    const isActive = status === 'active';

    let registered: RegisteredIdentityContext | null = null;
    if (isActive && this.registeredProvider) {
      const candidate = await this.registeredProvider.resolveForSession(session);
      if (
        candidate &&
        candidate.verificationLevel === 'registered_authenticated' &&
        isValidUuid(candidate.userId)
      ) {
        registered = {
          userId: assertValidUuid(candidate.userId, 'registeredUserId'),
          verificationLevel: 'registered_authenticated',
        };
      }
    }

    const resolved: ResolvedIdentity = registered
      ? {
          identityId: registered.userId,
          kind: 'registered_user',
          verified: true,
          verificationLevel: registered.verificationLevel,
          status,
          activeSessionId: cleanSessionId,
          anonymousSessionId: cleanSessionId,
          registeredUserId: registered.userId,
          capabilities: {
            canPersistHistory: true,
            canRotateSession: true,
            multiDeviceAccountBacked: true,
          },
        }
      : {
          identityId: cleanSessionId,
          kind: 'anonymous_session',
          verified: isActive,
          verificationLevel: isActive ? 'session_token_verified' : 'unverified',
          status,
          activeSessionId: cleanSessionId,
          anonymousSessionId: cleanSessionId,
          registeredUserId: null,
          capabilities: {
            canPersistHistory: isActive,
            canRotateSession: isActive,
            multiDeviceAccountBacked: false,
          },
        };

    if (isActive && this.eventService) {
      await this.eventService.emitSafe({
        eventType: 'identity.verified',
        correlationId: options?.correlationId ?? null,
        actor: {
          actorKind: resolved.kind,
          identityId: resolved.identityId,
          sessionId: resolved.activeSessionId,
          verified: resolved.verified,
        },
        resource: {
          type: 'identity',
          id: resolved.identityId,
        },
        metadata: {
          identityKind: resolved.kind,
          userId: resolved.registeredUserId,
          source: options?.source ?? (registered ? 'registered' : 'cookie'),
        },
      });
    }

    return resolved;
  }

  /**
   * Explicitly rejects raw client-supplied identity claims (headers/body fields)
   * unless corroborated by a server-verified session or auth provider.
   */
  public rejectUnverifiedClientClaim(
    _unverifiedClaim: unknown,
    options?: { correlationId?: string | null; claimedField?: string }
  ): never {
    if (this.eventService) {
      void this.eventService.emitSafe({
        eventType: 'identity.claim_rejected',
        correlationId: options?.correlationId ?? null,
        actor: {
          actorKind: 'anonymous_session',
          verified: false,
        },
        resource: {
          type: 'identity',
          id: null,
        },
        metadata: {
          reason: 'unverified_client_claim',
          ...(options?.claimedField ? { claimedField: options.claimedField } : {}),
        },
      });
    }
    throw new IdentityResolutionError(
      'UNVERIFIED_IDENTITY_CLAIM',
      'Client-supplied identity claims are rejected without server-side session verification.',
      401
    );
  }

  public assertVerifiedIdentity(
    identity: ResolvedIdentity | null | undefined
  ): ResolvedIdentity {
    if (
      !identity ||
      !identity.verified ||
      identity.status !== 'active' ||
      identity.verificationLevel === 'unverified'
    ) {
      throw new IdentityResolutionError(
        'UNVERIFIED_IDENTITY',
        'A verified active session identity is required.',
        401
      );
    }
    assertValidUuid(identity.identityId, 'identityId');
    assertValidUuid(identity.activeSessionId, 'activeSessionId');
    assertValidUuid(identity.anonymousSessionId, 'anonymousSessionId');
    return identity;
  }

  /**
   * Returns the canonical UUIDv7 owner key for Search/Investigation history storage.
   */
  public getHistoryOwnerSessionId(identity: ResolvedIdentity): string {
    const verified = this.assertVerifiedIdentity(identity);
    return verified.anonymousSessionId;
  }

  /**
   * Verifies that a resolved identity owns a target session UUIDv7.
   * Prevents cross-client session access or revocation.
   */
  public verifySessionOwnership(
    identity: ResolvedIdentity | null | undefined,
    targetSessionId: unknown,
    authorizedSessionIds?: readonly string[]
  ): IdentityOwnershipResult {
    if (!identity || !identity.verified || identity.status !== 'active') {
      return { allowed: false, reason: 'unverified_identity' };
    }
    if (!isValidUuid(targetSessionId)) {
      return { allowed: false, reason: 'invalid_target' };
    }
    const cleanTarget = targetSessionId.trim().toLowerCase();
    if (cleanTarget === identity.activeSessionId.toLowerCase()) {
      return { allowed: true, reason: 'owner_match' };
    }
    if (
      identity.kind === 'registered_user' &&
      Array.isArray(authorizedSessionIds) &&
      authorizedSessionIds.some(
        (id) => isValidUuid(id) && id.trim().toLowerCase() === cleanTarget
      )
    ) {
      return { allowed: true, reason: 'owner_match' };
    }
    return { allowed: false, reason: 'cross_identity_denied' };
  }

  /**
   * Verifies that a history record's owner session matches the resolved identity.
   * Prevents cross-client history access.
   */
  public verifyHistoryOwnership(
    identity: ResolvedIdentity | null | undefined,
    recordOwnerSessionId: unknown
  ): IdentityOwnershipResult {
    return this.verifySessionOwnership(identity, recordOwnerSessionId);
  }

  /**
   * Associates a Search or Investigation record with the verified identity while
   * preserving existing UUIDv7 or legacy entry identifiers.
   */
  public associateRecordWithIdentity<
    T extends HistoryEntry | SearchRecordLike | InvestigationRecordLike
  >(
    identity: ResolvedIdentity,
    record: T
  ): {
    ownerSessionId: string;
    identityId: string;
    kind: IdentityKind;
    entryId: string;
  } {
    const verified = this.assertVerifiedIdentity(identity);
    return {
      ownerSessionId: verified.anonymousSessionId,
      identityId: verified.identityId,
      kind: verified.kind,
      entryId: preserveOrGenerateEntryId(record.id),
    };
  }

  /**
   * Produces a safe, secret-free transition summary for identity_association_changed audit logs.
   */
  public describeIdentityAssociationChange(
    previous: ResolvedIdentity | null,
    next: ResolvedIdentity
  ): {
    changed: boolean;
    previousIdentityId: string | null;
    nextIdentityId: string;
    previousKind: IdentityKind | null;
    nextKind: IdentityKind;
  } {
    const changed =
      !previous ||
      previous.identityId !== next.identityId ||
      previous.kind !== next.kind;
    return {
      changed,
      previousIdentityId: previous?.identityId ?? null,
      nextIdentityId: next.identityId,
      previousKind: previous?.kind ?? null,
      nextKind: next.kind,
    };
  }
}

type SearchRecordLike = Pick<WebSearchResponse, 'id' | 'query'>;
type InvestigationRecordLike = Pick<InvestigationReport, 'id' | 'query'>;

export function createIdentityService(
  options?: IdentityServiceOptions
): IdentityService {
  return new IdentityService(options);
}
