import { z } from 'zod';
import {
  ASSESSMENT_MODES,
  ASSESSMENT_STATUSES,
  ORG_ROLES,
  TARGET_ENVIRONMENTS,
  TARGET_STATUSES,
  TEST_METHODS,
  VERIFICATION_METHODS,
} from '@paymentproof/shared-types';

/**
 * Input schemas shared by the API (authoritative validation) and the dashboard
 * (client-side form feedback). The API never trusts client validation.
 */

const trimmed = (min: number, max: number) => z.string().trim().min(min).max(max);

export const emailSchema = z
  .string()
  .trim()
  .toLowerCase()
  .max(254)
  .pipe(z.email({ message: 'Enter a valid email address' }));

export const passwordSchema = z
  .string()
  .min(12, 'Use at least 12 characters')
  .max(128, 'Use at most 128 characters')
  .refine((p) => /[a-zA-Z]/.test(p) && /[0-9]/.test(p), 'Include letters and numbers');

export const registerSchema = z.object({
  name: trimmed(1, 100),
  email: emailSchema,
  password: passwordSchema,
});
export type RegisterInput = z.infer<typeof registerSchema>;

export const loginSchema = z.object({
  email: emailSchema,
  password: z.string().min(1).max(128),
});
export type LoginInput = z.infer<typeof loginSchema>;

export const mfaCodeSchema = z.object({
  code: z.string().regex(/^\d{6}$/, 'Enter the 6-digit code'),
});

export const disableMfaSchema = mfaCodeSchema.extend({ password: z.string().min(1).max(128) });

// ───────────────────────── Organizations ─────────────────────────

export const createOrganizationSchema = z.object({
  name: trimmed(2, 100),
});

export const updateOrganizationSchema = z.object({
  name: trimmed(2, 100).optional(),
  dataRetentionDays: z.number().int().min(30).max(3650).optional(),
});

export const addMemberSchema = z.object({
  email: emailSchema,
  role: z.enum(ORG_ROLES),
});

export const updateMemberSchema = z.object({ role: z.enum(ORG_ROLES) });

// ───────────────────────── Targets ─────────────────────────

/** Loose syntactic check; the API normalises (IDN → punycode) and re-validates. */
export const hostPatternSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(1)
  .max(253)
  .regex(/^(\*\.)?[^\s/:*?#@]+$/, 'Use a host name such as shop.example.com or *.example.com');

export const httpUrlSchema = z
  .string()
  .trim()
  .max(2048)
  .refine((v) => {
    try {
      const u = new URL(v);
      return (u.protocol === 'https:' || u.protocol === 'http:') && !u.username && !u.password;
    } catch {
      return false;
    }
  }, 'Enter an http(s) URL without credentials');
const httpUrl = httpUrlSchema;

export const createTargetSchema = z.object({
  url: httpUrl,
  businessName: trimmed(1, 200),
  websitePlatform: trimmed(1, 100).optional(),
  ecommercePlatform: trimmed(1, 100).optional(),
  paymentProvider: trimmed(1, 100).optional(),
  environment: z.enum(TARGET_ENVIRONMENTS),
  approvedScope: z.array(hostPatternSchema).max(25).optional(),
  ownerAuthorizerName: trimmed(1, 150),
  ownerAuthorizerTitle: trimmed(1, 150),
  assessmentContactName: trimmed(1, 150),
  assessmentContactEmail: emailSchema,
  ownershipAttestation: z.literal(true, { message: 'You must confirm you are authorized to test this website' }),
});
export type CreateTargetInput = z.infer<typeof createTargetSchema>;

export const updateTargetSchema = createTargetSchema
  .pick({
    businessName: true,
    websitePlatform: true,
    ecommercePlatform: true,
    paymentProvider: true,
    assessmentContactName: true,
    assessmentContactEmail: true,
  })
  .partial();

export const startVerificationSchema = z.object({ method: z.enum(VERIFICATION_METHODS) });

export const approveTargetSchema = z.object({
  level: z.enum(ASSESSMENT_MODES),
  authorizerName: trimmed(1, 150),
  authorizerTitle: trimmed(1, 150),
  attestationText: trimmed(20, 4000),
  validUntil: z.coerce.date(),
});
export type ApproveTargetInput = z.infer<typeof approveTargetSchema>;

// ───────────────────────── Assessments ─────────────────────────

export const createAssessmentSchema = z
  .object({
    targetId: z.uuid(),
    name: trimmed(3, 150),
    mode: z.enum(ASSESSMENT_MODES),
    allowedMethods: z.array(z.enum(TEST_METHODS)).min(1).max(TEST_METHODS.length),
    includeScope: z.array(hostPatternSchema).min(1).max(25),
    excludeScope: z.array(hostPatternSchema).max(25).default([]),
    startsAt: z.coerce.date(),
    expiresAt: z.coerce.date(),
    rateLimitPerMinute: z.number().int().min(1).max(600),
    maxConcurrency: z.number().int().min(1).max(5).default(1),
    notes: trimmed(0, 4000).optional(),
  })
  .refine((v) => v.expiresAt > v.startsAt, { path: ['expiresAt'], message: 'Expiry must be after the start time' })
  .refine((v) => v.expiresAt.getTime() - v.startsAt.getTime() <= 90 * 24 * 3600 * 1000, {
    path: ['expiresAt'],
    message: 'Assessment windows are limited to 90 days',
  });
export type CreateAssessmentInput = z.infer<typeof createAssessmentSchema>;

export const approveAssessmentSchema = z.object({
  attestationText: trimmed(20, 4000),
});

// ───────────────────────── Queries ─────────────────────────

export const paginationSchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(20),
  q: z.string().trim().max(200).optional(),
});

export const targetListQuerySchema = paginationSchema.extend({
  status: z.enum(TARGET_STATUSES).optional(),
  environment: z.enum(TARGET_ENVIRONMENTS).optional(),
});

export const assessmentListQuerySchema = paginationSchema.extend({
  status: z.enum(ASSESSMENT_STATUSES).optional(),
  targetId: z.uuid().optional(),
});

export const auditListQuerySchema = paginationSchema.extend({
  action: z.string().trim().max(100).optional(),
});

// ───────────────────────── Public scanner (Mode A) ─────────────────────────
// No ownership verification: passive-only inspection of any public URL.

export const createPublicScanSchema = z.object({
  requestId: z.uuid(),
  maxPages: z.number().int().min(1).max(30).optional(),
  maxDepth: z.number().int().min(0).max(4).optional(),
});
export type CreatePublicScanInput = z.infer<typeof createPublicScanSchema>;

export { z };
