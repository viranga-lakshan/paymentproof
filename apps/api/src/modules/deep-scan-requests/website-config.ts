import { prisma, type WebsiteSecurityConfig } from '@paymentproof/database';
import { SecretBox } from '@paymentproof/security-utils';
import { randomUUID } from 'node:crypto';
import { config } from '../../config/env';

export type ApiAuthzStoredConfig = {
  authType: 'BEARER' | 'COOKIE' | 'API_KEY' | 'BASIC' | 'SESSION_LOGIN';
  unauthenticatedPath: string;
  ownerResourcePath: string;
  crossTenantResourcePath: string;
  endpoints: string[];
  customHeaders?: Record<string, string>;
  accountAEmail?: string;
  accountAPassword?: string;
  accountBEmail?: string;
  accountBPassword?: string;
  ownerBearerToken?: string;
  otherTenantBearerToken?: string;
  // Generic auto-login: the operator describes the target site's own login API
  // shape once, and a fresh session token is then fetched automatically for
  // every verification/scan instead of being pasted in by hand. Works for any
  // website because nothing here assumes a particular login API's field names.
  loginPath?: string;
  loginEmailField?: string;
  loginPasswordField?: string;
  loginExtraFields?: Record<string, string>;
  loginTokenJsonPath?: string;
  loginTokenHeaderName?: string;
  /** Discovered request shape for logins that need a non-trivial body/headers (e.g. a hosted identity provider). */
  loginHeaders?: Record<string, string>;
  loginBodyTemplate?: string;
  /** How the obtained token is replayed: as an Authorization: Bearer header instead of a session cookie. */
  loginTokenUse?: 'bearer';
  // --- Mutating authorization-boundary tests (FULL tier; see mutatingAuthzTestsAuthorized) ---
  /** HTTP verb used for both the cross-tenant write attempt and the mass-assignment/privilege-escalation probe. */
  mutatingWriteMethod?: 'POST' | 'PUT' | 'PATCH';
  /** Name of a safe, non-sensitive field the target accepts on a write (e.g. "nickname", "notes"). Required to run the mutating BOLA-write and mass-assignment checks; never guessed. */
  mutatingCanaryFieldName?: string;
  /** An admin/elevated-function-only endpoint, used to test whether Account B (lower-privileged) can reach it (BFLA). */
  adminOnlyEndpointPath?: string;
  // --- Password-reset flow checks (SAFE_ACTIVE tier) ---
  /** The endpoint that issues/requests a password-reset token (e.g. "/auth/forgot-password"). */
  passwordResetRequestPath?: string;
  /** JSON field name the reset-request endpoint expects for the account email. Defaults to "email". */
  passwordResetEmailField?: string;
};

export type DbMetadataStoredConfig = {
  connectionString: string;
  approvedHostPort: string;
  timeoutMs: number;
};

export function maskSecret(value: string | undefined): string | null {
  if (!value) return null;
  if (value.length <= 4) return '••••';
  return `••••••••${value.slice(-4)}`;
}

function box(): SecretBox {
  return new SecretBox(config().DATA_ENCRYPTION_KEY);
}

export function encryptApiAuthzConfig(requestId: string, payload: ApiAuthzStoredConfig): string {
  return box().encrypt(JSON.stringify(payload), `website-config:${requestId}:API_AUTHZ`);
}

export function decryptApiAuthzConfig(requestId: string, ciphertext: string): ApiAuthzStoredConfig {
  return JSON.parse(box().decrypt(ciphertext, `website-config:${requestId}:API_AUTHZ`)) as ApiAuthzStoredConfig;
}

export function encryptDbMetadataConfig(requestId: string, payload: DbMetadataStoredConfig): string {
  return box().encrypt(JSON.stringify(payload), `website-config:${requestId}:DB_METADATA`);
}

export function decryptDbMetadataConfig(requestId: string, ciphertext: string): DbMetadataStoredConfig {
  return JSON.parse(box().decrypt(ciphertext, `website-config:${requestId}:DB_METADATA`)) as DbMetadataStoredConfig;
}

export async function ensureWebsiteSecurityConfig(
  requestId: string,
  organizationId: string,
  defaultScope: string[],
  passiveScanId?: string | null,
): Promise<WebsiteSecurityConfig> {
  const existing = await prisma.websiteSecurityConfig.findUnique({ where: { requestId } });
  if (existing) return existing;
  return prisma.websiteSecurityConfig.create({
    data: {
      id: randomUUID(),
      requestId,
      organizationId,
      passiveScanId: passiveScanId ?? null,
      approvedScope: defaultScope,
    },
  });
}

export function serializeMaskedWebsiteConfig(cfgRow: WebsiteSecurityConfig) {
  let apiMasked: Record<string, unknown> = { configured: false };
  if (cfgRow.apiAuthzConfigured && cfgRow.apiAuthzConfigEnc) {
    try {
      const dec = decryptApiAuthzConfig(cfgRow.requestId, cfgRow.apiAuthzConfigEnc);
      apiMasked = {
        configured: true,
        authType: dec.authType,
        unauthenticatedPath: dec.unauthenticatedPath,
        ownerResourcePath: dec.ownerResourcePath,
        crossTenantResourcePath: dec.crossTenantResourcePath,
        endpoints: dec.endpoints,
        customHeaders: dec.customHeaders ?? {},
        accountAEmail: dec.accountAEmail ?? null,
        hasAccountAPassword: Boolean(dec.accountAPassword),
        accountBEmail: dec.accountBEmail ?? null,
        hasAccountBPassword: Boolean(dec.accountBPassword),
        ownerTokenMask: maskSecret(dec.ownerBearerToken),
        otherTenantTokenMask: maskSecret(dec.otherTenantBearerToken),
        loginPath: dec.loginPath ?? null,
        loginEmailField: dec.loginEmailField ?? null,
        loginPasswordField: dec.loginPasswordField ?? null,
        loginExtraFields: dec.loginExtraFields ?? {},
        loginTokenJsonPath: dec.loginTokenJsonPath ?? null,
        loginTokenHeaderName: dec.loginTokenHeaderName ?? null,
        loginTokenUse: dec.loginTokenUse ?? null,
        loginShapeDiscovered: Boolean(dec.loginBodyTemplate),
        mutatingWriteMethod: dec.mutatingWriteMethod ?? null,
        mutatingCanaryFieldName: dec.mutatingCanaryFieldName ?? null,
        adminOnlyEndpointPath: dec.adminOnlyEndpointPath ?? null,
        passwordResetRequestPath: dec.passwordResetRequestPath ?? null,
        passwordResetEmailField: dec.passwordResetEmailField ?? null,
      };
    } catch {
      apiMasked = { configured: false, error: 'Stored credential envelope could not be read' };
    }
  }

  let dbMasked: Record<string, unknown> = { configured: false, timeoutMs: cfgRow.dbConnectionTimeoutMs };
  if (cfgRow.dbMetadataConfigured && cfgRow.dbMetadataConfigEnc) {
    try {
      const dec = decryptDbMetadataConfig(cfgRow.requestId, cfgRow.dbMetadataConfigEnc);
      dbMasked = {
        configured: true,
        approvedHostPort: dec.approvedHostPort,
        timeoutMs: dec.timeoutMs,
      };
    } catch {
      dbMasked = { configured: false, timeoutMs: cfgRow.dbConnectionTimeoutMs };
    }
  }

  return {
    requestId: cfgRow.requestId,
    passiveScanId: cfgRow.passiveScanId,
    sqlInjectionEnabled: cfgRow.sqlInjectionEnabled,
    xssReflectionEnabled: cfgRow.xssReflectionEnabled,
    ssrfCallbackEnabled: cfgRow.ssrfCallbackEnabled,
    apiAuthzEnabled: cfgRow.apiAuthzEnabled,
    databaseMetadataEnabled: cfgRow.databaseMetadataEnabled,
    paymentPriceIntegrityEnabled: cfgRow.paymentPriceIntegrityEnabled,
    activeTamperingAuthorized: cfgRow.activeTamperingAuthorized,
    mutatingAuthzTestsAuthorized: cfgRow.mutatingAuthzTestsAuthorized,
    approvedScope: cfgRow.approvedScope,
    dbConnectionTimeoutMs: cfgRow.dbConnectionTimeoutMs,
    ssrfCallbackServiceConfigured: Boolean(config().SSRF_CALLBACK_BASE_URL),
    apiAuthz: apiMasked,
    dbMetadata: dbMasked,
    updatedAt: cfgRow.updatedAt,
  };
}
