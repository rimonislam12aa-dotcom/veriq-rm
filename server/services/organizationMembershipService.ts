import type { ApiConsumerRecord, ApiOrganizationRecord } from './api/apiTenantStore.js';
import type { ApiEnvironment } from './api/apiAuth.js';
import { ForbiddenError, NotFoundError, ValidationError } from './api/apiError.js';
import type {
  OrganizationMemberRecord,
  OrganizationMemberRole,
  PublicOwnedApiCredentialSummary,
  UserIdentityStore,
  UserOrganizationMembershipSummary,
  UserRecord,
} from './userIdentityStore.js';

export type OrgApiKeyAction =
  | 'org:read'
  | 'consumers:read'
  | 'keys:list'
  | 'keys:create'
  | 'keys:rename'
  | 'keys:rotate'
  | 'keys:revoke';

export type KeyAccessScope = 'none' | 'own' | 'org_user_owned';

export interface RolePermissionEntry {
  canReadOrg: boolean;
  canReadConsumers: boolean;
  listKeysScope: KeyAccessScope;
  canCreateKeys: boolean;
  manageKeysScope: KeyAccessScope;
}

/**
 * Explicit RBAC permission matrix aligned with Batch 4C.3.10 Task 4.
 * - `owner` / `admin`: manage all user-owned org credentials (admin-managed keys stay blocked
 *   unless `allowAdminCredentialManagement` policy is explicitly enabled).
 * - `developer`: create own credentials; list/rename/rotate/revoke own credentials only.
 * - `analyst` / `viewer`: read-only org, consumer, and credential metadata.
 * - `member`: read org & consumers; no key listing or mutation by default.
 */
export const ORG_ROLE_PERMISSION_MATRIX: Record<OrganizationMemberRole, RolePermissionEntry> = {
  owner: {
    canReadOrg: true,
    canReadConsumers: true,
    listKeysScope: 'org_user_owned',
    canCreateKeys: true,
    manageKeysScope: 'org_user_owned',
  },
  admin: {
    canReadOrg: true,
    canReadConsumers: true,
    listKeysScope: 'org_user_owned',
    canCreateKeys: true,
    manageKeysScope: 'org_user_owned',
  },
  developer: {
    canReadOrg: true,
    canReadConsumers: true,
    listKeysScope: 'own',
    canCreateKeys: true,
    manageKeysScope: 'own',
  },
  analyst: {
    canReadOrg: true,
    canReadConsumers: true,
    listKeysScope: 'org_user_owned',
    canCreateKeys: false,
    manageKeysScope: 'none',
  },
  viewer: {
    canReadOrg: true,
    canReadConsumers: true,
    listKeysScope: 'org_user_owned',
    canCreateKeys: false,
    manageKeysScope: 'none',
  },
  member: {
    canReadOrg: true,
    canReadConsumers: true,
    listKeysScope: 'none',
    canCreateKeys: false,
    manageKeysScope: 'none',
  },
};

const UNTRUSTED_OWNERSHIP_FIELDS = [
  'user_id',
  'userId',
  'owner_user_id',
  'ownerUserId',
  'created_by_user_id',
  'createdByUserId',
  'created_by_actor_kind',
  'createdByActorKind',
  'role',
  'organization_id',
  'organizationId',
  'status',
  'pepper_version',
  'pepperVersion',
  'secret_hmac_sha256',
  'secretHmacSha256',
] as const;

export interface AuthorizedOrgContext {
  organization: ApiOrganizationRecord;
  membership: OrganizationMemberRecord;
  permissions: RolePermissionEntry;
}

export interface OrganizationMembershipServiceOptions {
  store: UserIdentityStore;
  /**
   * Defense-in-depth policy flag controlling whether org `owner`/`admin` users may
   * manage `crawler_admin`-created credentials. Defaults to `false` (strict separation).
   */
  allowAdminCredentialManagement?: boolean;
}

/**
 * Defense-in-depth helper ensuring request bodies never supply untrusted ownership,
 * role, actor-kind, or tenant identity claims.
 */
export function assertNoUntrustedOwnershipClaims(body: unknown): void {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return;
  }
  const record = body as Record<string, unknown>;
  for (const field of UNTRUSTED_OWNERSHIP_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(record, field)) {
      throw new ValidationError(`Field "${field}" is not permitted in self-service requests.`, {
        code: 'UNTRUSTED_CLAIM_REJECTED',
      });
    }
  }
}

export class OrganizationMembershipService {
  private readonly store: UserIdentityStore;
  private readonly allowAdminCredentialManagement: boolean;

  constructor(options: OrganizationMembershipServiceOptions) {
    this.store = options.store;
    this.allowAdminCredentialManagement = Boolean(options.allowAdminCredentialManagement);
  }

  public getRolePermissions(role: OrganizationMemberRole): RolePermissionEntry {
    return (
      ORG_ROLE_PERMISSION_MATRIX[role] ?? {
        canReadOrg: false,
        canReadConsumers: false,
        listKeysScope: 'none',
        canCreateKeys: false,
        manageKeysScope: 'none',
      }
    );
  }

  public isAdminCredentialManagementAllowed(): boolean {
    return this.allowAdminCredentialManagement;
  }

  public async listActiveOrganizationsForUser(
    user: UserRecord
  ): Promise<UserOrganizationMembershipSummary[]> {
    if (user.status !== 'active') {
      throw new ForbiddenError('This user account is not active.', {
        code: 'ACCOUNT_INACTIVE',
      });
    }
    const items = await this.store.listOrganizationsForUser(user.id);
    return items.filter(
      (item) => item.membership.status === 'active' && item.organization.status === 'active'
    );
  }

  /**
   * Verifies that `user` is active, holds an `active` membership in an `active`
   * organization, and holds permission for `action`.
   * Returns 404 for non-members or invited/suspended/removed memberships to avoid
   * leaking organization existence across tenants.
   */
  public async authorizeOrgAccess(
    user: UserRecord,
    organizationId: string,
    action: OrgApiKeyAction
  ): Promise<AuthorizedOrgContext> {
    if (user.status !== 'active') {
      throw new ForbiddenError('This user account is not active.', {
        code: 'ACCOUNT_INACTIVE',
      });
    }

    const membership = await this.store.getMembershipForUser(organizationId, user.id);
    if (!membership || membership.status !== 'active') {
      throw new NotFoundError('Organization not found.', {
        code: 'ORGANIZATION_NOT_FOUND',
      });
    }

    const organization = await this.store.getOrganizationById(organizationId);
    if (!organization) {
      throw new NotFoundError('Organization not found.', {
        code: 'ORGANIZATION_NOT_FOUND',
      });
    }
    if (organization.status !== 'active') {
      throw new ForbiddenError('This organization is not currently active.', {
        code: 'ORGANIZATION_INACTIVE',
      });
    }

    const permissions = ORG_ROLE_PERMISSION_MATRIX[membership.role];
    if (!permissions) {
      throw new ForbiddenError('Membership role is not permitted.', {
        code: 'INSUFFICIENT_ROLE',
      });
    }

    if (action === 'org:read' && !permissions.canReadOrg) {
      throw new ForbiddenError('Insufficient role permissions for this organization.', {
        code: 'INSUFFICIENT_ROLE',
      });
    }
    if (action === 'consumers:read' && !permissions.canReadConsumers) {
      throw new ForbiddenError('Insufficient role permissions to view consumers.', {
        code: 'INSUFFICIENT_ROLE',
      });
    }
    if (action === 'keys:list' && permissions.listKeysScope === 'none') {
      throw new ForbiddenError('Insufficient role permissions to list API keys.', {
        code: 'INSUFFICIENT_ROLE',
      });
    }
    if (action === 'keys:create' && !permissions.canCreateKeys) {
      throw new ForbiddenError('Insufficient role permissions to create API keys.', {
        code: 'INSUFFICIENT_ROLE',
      });
    }
    if (
      (action === 'keys:rename' || action === 'keys:rotate' || action === 'keys:revoke') &&
      permissions.manageKeysScope === 'none'
    ) {
      throw new ForbiddenError('Insufficient role permissions to manage API keys.', {
        code: 'INSUFFICIENT_ROLE',
      });
    }

    return { organization, membership, permissions };
  }

  public async requireConsumerInOrganization(
    organizationId: string,
    consumerId: string,
    expectedEnvironment?: ApiEnvironment
  ): Promise<ApiConsumerRecord> {
    const consumer = await this.store.getConsumerById(organizationId, consumerId);
    if (!consumer) {
      throw new NotFoundError('API consumer not found in this organization.', {
        code: 'API_CONSUMER_NOT_FOUND',
      });
    }
    if (consumer.status !== 'active') {
      throw new ForbiddenError('This API consumer is disabled.', {
        code: 'API_CONSUMER_DISABLED',
      });
    }
    if (expectedEnvironment && consumer.environment !== expectedEnvironment) {
      throw new ValidationError(
        'Requested environment does not match the selected API consumer.',
        { code: 'CONSUMER_ENVIRONMENT_MISMATCH' }
      );
    }
    return consumer;
  }

  public filterCredentialsForRole(
    role: OrganizationMemberRole,
    userId: string,
    credentials: PublicOwnedApiCredentialSummary[]
  ): PublicOwnedApiCredentialSummary[] {
    const permissions = ORG_ROLE_PERMISSION_MATRIX[role];
    if (!permissions || permissions.listKeysScope === 'none') {
      return [];
    }
    if (permissions.listKeysScope === 'own') {
      return credentials.filter(
        (c) => c.ownerUserId === userId && c.createdByActorKind === 'registered_user'
      );
    }
    if (this.allowAdminCredentialManagement) {
      return credentials;
    }
    return credentials.filter(
      (c) => c.createdByActorKind === 'registered_user' || c.ownerUserId !== null
    );
  }

  /**
   * Authorizes a single credential mutation (rename / rotate / revoke).
   * - Cross-org or missing credential -> 404
   * - `developer` accessing another user's key -> 404 (prevents IDOR existence leak)
   * - `crawler_admin`-managed key -> 403 unless `allowAdminCredentialManagement` policy enabled
   */
  public async authorizeCredentialAccess(
    user: UserRecord,
    organizationId: string,
    credentialId: string,
    action: 'keys:rename' | 'keys:rotate' | 'keys:revoke'
  ): Promise<{
    context: AuthorizedOrgContext;
    credential: PublicOwnedApiCredentialSummary;
    allowAdminCredentialManagement: boolean;
  }> {
    const context = await this.authorizeOrgAccess(user, organizationId, action);
    const credential = await this.store.getCredentialById(organizationId, credentialId);
    if (!credential) {
      throw new NotFoundError('API credential not found.', {
        code: 'API_CREDENTIAL_NOT_FOUND',
      });
    }

    if (context.permissions.manageKeysScope === 'own') {
      if (credential.ownerUserId !== user.id) {
        throw new NotFoundError('API credential not found.', {
          code: 'API_CREDENTIAL_NOT_FOUND',
        });
      }
      if (credential.createdByActorKind === 'crawler_admin') {
        throw new ForbiddenError(
          'Admin-managed credentials cannot be managed by ordinary user accounts.',
          { code: 'ADMIN_MANAGED_CREDENTIAL' }
        );
      }
    } else if (
      credential.createdByActorKind === 'crawler_admin' &&
      !this.allowAdminCredentialManagement
    ) {
      throw new ForbiddenError(
        'Admin-managed credentials cannot be managed by ordinary user accounts.',
        { code: 'ADMIN_MANAGED_CREDENTIAL' }
      );
    }

    return {
      context,
      credential,
      allowAdminCredentialManagement: this.allowAdminCredentialManagement,
    };
  }
}

export function createOrganizationMembershipService(
  options: OrganizationMembershipServiceOptions
): OrganizationMembershipService {
  return new OrganizationMembershipService(options);
}
