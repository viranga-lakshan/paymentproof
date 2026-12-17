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
};

export type DbMetadataStoredConfig = {
  connectionString: string;
  approvedHostPort: string;
  timeoutMs: number;
};

export const PAYMENT_PRICE_INTEGRITY_ENVIRONMENTS = ['DEVELOPMENT', 'STAGING', 'PRODUCTION'] as const;
export type PaymentPriceIntegrityEnvironment = (typeof PAYMENT_PRICE_INTEGRITY_ENVIRONMENTS)[number];

export type PaymentPriceIntegrityStatus = 'NOT_REQUESTED' | 'PENDING_APPROVAL' | 'APPROVED' | 'REJECTED' | 'EXPIRED';

/**
 * The feature's stored status plus expiry date don't always agree — an
 * APPROVED row whose expiresAt has passed is effectively EXPIRED. Every
 * caller (admin UI, worker gating) must reason about the *effective* status,
 * not the raw column, so this is the single place that reconciles the two.
 */
export function paymentPriceIntegrityEffectiveStatus(cfgRow: {
  paymentPriceIntegrityStatus: string;
  paymentPriceIntegrityExpiresAt: Date | null;
}): PaymentPriceIntegrityStatus {
  const status = cfgRow.paymentPriceIntegrityStatus as PaymentPriceIntegrityStatus;
  if (status === 'APPROVED' && (!cfgRow.paymentPriceIntegrityExpiresAt || cfgRow.paymentPriceIntegrityExpiresAt <= new Date())) {
    return 'EXPIRED';
  }
  return status;
}

/** True only when the feature is approved, unexpired, and an environment has been selected. */
export function isPaymentPriceIntegrityActive(cfgRow: {
  paymentPriceIntegrityStatus: string;
  paymentPriceIntegrityExpiresAt: Date | null;
  paymentPriceIntegrityEnvironment: string | null;
}): boolean {
  return paymentPriceIntegrityEffectiveStatus(cfgRow) === 'APPROVED' && Boolean(cfgRow.paymentPriceIntegrityEnvironment);
}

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
    approvedScope: cfgRow.approvedScope,
    dbConnectionTimeoutMs: cfgRow.dbConnectionTimeoutMs,
    ssrfCallbackServiceConfigured: Boolean(config().SSRF_CALLBACK_BASE_URL),
    apiAuthz: apiMasked,
    dbMetadata: dbMasked,
    paymentPriceIntegrity: {
      requested: cfgRow.paymentPriceIntegrityRequested,
      status: paymentPriceIntegrityEffectiveStatus(cfgRow),
      environment: cfgRow.paymentPriceIntegrityEnvironment,
      requestedAt: cfgRow.paymentPriceIntegrityRequestedAt,
      reviewNotes: cfgRow.paymentPriceIntegrityReviewNotes,
      approvedById: cfgRow.paymentPriceIntegrityApprovedById,
      approvedAt: cfgRow.paymentPriceIntegrityApprovedAt,
      rejectedAt: cfgRow.paymentPriceIntegrityRejectedAt,
      expiresAt: cfgRow.paymentPriceIntegrityExpiresAt,
    },
    updatedAt: cfgRow.updatedAt,
  };
}
