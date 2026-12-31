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
  // --- Payment business-logic tests (FULL tier; reuse activeTamperingAuthorized, see module-tags.ts) ---
  /** The webhook/IPN endpoint to probe for signature-verification and replay acceptance (e.g. "/webhooks/stripe"). Required to run PAYMENT_WEBHOOK_SECURITY_TESTS; never guessed. */
  webhookEndpointPath?: string;
  /** HTTP header name the target expects a webhook signature in (e.g. "Stripe-Signature"). Defaults to "x-webhook-signature" if not set. */
  webhookSignatureHeaderName?: string;
  /** The cart/coupon-apply endpoint (e.g. "/cart/apply-coupon"). Required to run PAYMENT_COUPON_ABUSE_TEST and PAYMENT_RACE_CONDITION_TEST; never guessed. */
  couponApplyPath?: string;
  /** A coupon/promo code the admin confirms is valid/redeemable on the test cart, used only to probe double-redemption/race behavior. Never a real customer-facing code. */
  couponTestCode?: string;
  /** JSON field name the coupon-apply endpoint expects for the code. Defaults to "couponCode". */
  couponCodeFieldName?: string;
  // --- GraphQL authorization-boundary tests (via Account A/B synthetic identities) ---
  /** The GraphQL endpoint to run authorization-boundary checks against (e.g. "/graphql"). Required to run API_GRAPHQL_AUTHZ_TESTS; never auto-discovered for this check. */
  graphqlEndpointPath?: string;
  /** An admin-supplied GraphQL query or mutation body that targets a resource owned by Account B, executed using Account A's session to test cross-tenant BOLA. Never guessed/generated. */
  graphqlCrossTenantOperation?: string;
  /** Set true if graphqlCrossTenantOperation is a mutation (state-changing). Requires mutatingAuthzTestsAuthorized in addition to the API_GRAPHQL_AUTHZ_TESTS tag. */
  graphqlCrossTenantOperationIsMutation?: boolean;
  /** An admin-supplied GraphQL query or mutation body that should only be reachable by an elevated role, executed using Account B's (lower-privileged) session to test BFLA. Never guessed/generated. */
  graphqlAdminOperation?: string;
  /** Set true if graphqlAdminOperation is a mutation. Requires mutatingAuthzTestsAuthorized in addition to the API_GRAPHQL_AUTHZ_TESTS tag. */
  graphqlAdminOperationIsMutation?: boolean;
  // --- Stored (persistent) XSS (SAFE_ACTIVE tier; see STORED_XSS_SAFE) ---
  /** The content-write endpoint an inert canary is POSTed to (e.g. "/profile/update", "/reviews"). Required to run STORED_XSS_SAFE; never guessed. Payment/order/account-destroying paths are hard-blocked. */
  storedXssSubmitPath?: string;
  /** The page later GET-fetched to see whether the canary is rendered unescaped (e.g. "/profile", "/reviews"). Required to run STORED_XSS_SAFE. */
  storedXssViewPath?: string;
  /** The form/body field name the canary is submitted in (e.g. "bio", "comment"). Required to run STORED_XSS_SAFE. */
  storedXssFieldName?: string;
  // --- SQL injection POST coverage (SAFE_ACTIVE tier; part of SQL_INJECTION_SAFE) ---
  /** An admin-confirmed safe query/search POST endpoint (e.g. "/api/search") against which error/boolean/time SQLi probes are sent as a JSON body. Optional; GET SQLi always runs regardless. Payment/order/account-destroying paths are hard-blocked. */
  sqlInjectionPostPath?: string;
  /** The JSON body field name the POST SQLi probes vary (e.g. "q", "query"). Defaults to "q". */
  sqlInjectionPostField?: string;
  // --- Refund-logic abuse (FULL tier; reuse activeTamperingAuthorized, see PAYMENT_REFUND_ABUSE_TEST) ---
  /** The refund/return/RMA REQUEST endpoint (e.g. "/account/orders/refund"). Required to run PAYMENT_REFUND_ABUSE_TEST; never guessed. checkout/charge/capture/pay paths are hard-blocked. */
  refundRequestPath?: string;
  /** A test order reference the admin confirms is a synthetic/staging order safe to request refunds against. Required to run PAYMENT_REFUND_ABUSE_TEST. */
  refundTestOrderReference?: string;
  /** JSON field name the refund endpoint expects for the order reference. Defaults to "orderId". */
  refundOrderFieldName?: string;
  /** JSON field name the refund endpoint expects for the refund amount. Defaults to "amount". */
  refundAmountFieldName?: string;
  /** The order's authoritative total (minor units or decimal) the admin supplies, so an over-amount refund probe can exceed it. Required to run the over-amount check. */
  refundOrderTotal?: number;
  // --- Workflow / step-order bypass (FULL tier; reuse activeTamperingAuthorized, see WORKFLOW_BYPASS_TEST) ---
  /** A later-stage workflow step endpoint (e.g. "/checkout/review", "/order/confirm-shipping") invoked WITHOUT its prerequisites to test server-side step-order enforcement. Required to run WORKFLOW_BYPASS_TEST; never guessed. Money-movement paths (pay/charge/capture/refund/void/settle) are hard-blocked. */
  workflowLaterStepPath?: string;
  /** HTTP verb for the workflow-step request. Defaults to "POST". */
  workflowLaterStepMethod?: 'POST' | 'PUT' | 'PATCH';
  /** Optional JSON body template sent with the workflow-step request. */
  workflowStepBodyTemplate?: string;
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
        webhookEndpointPath: dec.webhookEndpointPath ?? null,
        webhookSignatureHeaderName: dec.webhookSignatureHeaderName ?? null,
        couponApplyPath: dec.couponApplyPath ?? null,
        couponTestCode: dec.couponTestCode ?? null,
        couponCodeFieldName: dec.couponCodeFieldName ?? null,
        graphqlEndpointPath: dec.graphqlEndpointPath ?? null,
        graphqlCrossTenantOperation: dec.graphqlCrossTenantOperation ?? null,
        graphqlCrossTenantOperationIsMutation: Boolean(dec.graphqlCrossTenantOperationIsMutation),
        graphqlAdminOperation: dec.graphqlAdminOperation ?? null,
        graphqlAdminOperationIsMutation: Boolean(dec.graphqlAdminOperationIsMutation),
        storedXssSubmitPath: dec.storedXssSubmitPath ?? null,
        storedXssViewPath: dec.storedXssViewPath ?? null,
        storedXssFieldName: dec.storedXssFieldName ?? null,
        sqlInjectionPostPath: dec.sqlInjectionPostPath ?? null,
        sqlInjectionPostField: dec.sqlInjectionPostField ?? null,
        refundRequestPath: dec.refundRequestPath ?? null,
        refundTestOrderReference: dec.refundTestOrderReference ?? null,
        refundOrderFieldName: dec.refundOrderFieldName ?? null,
        refundAmountFieldName: dec.refundAmountFieldName ?? null,
        refundOrderTotal: typeof dec.refundOrderTotal === 'number' ? dec.refundOrderTotal : null,
        workflowLaterStepPath: dec.workflowLaterStepPath ?? null,
        workflowLaterStepMethod: dec.workflowLaterStepMethod ?? null,
        workflowStepConfigured: Boolean(dec.workflowStepBodyTemplate),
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
