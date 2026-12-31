import { z } from 'zod';

const bool = z
  .enum(['true', 'false'])
  .default('false')
  .transform((v) => v === 'true');

const base64Key = z
  .string()
  .min(1, 'is required')
  .refine((v) => Buffer.from(v, 'base64').length === 32, 'must be 32 bytes, base64-encoded');

const schema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  DATABASE_URL: z.string().min(1),
  API_PORT: z.coerce.number().int().default(4000),
  APP_ORIGIN: z.string().url().default('http://localhost:3000'),
  SESSION_SECRET: base64Key,
  DATA_ENCRYPTION_KEY: base64Key,
  SESSION_TTL_HOURS: z.coerce.number().int().min(1).max(168).default(12),
  SESSION_IDLE_MINUTES: z.coerce.number().int().min(5).max(1440).default(120),
  REQUIRE_MFA_FOR_PRIVILEGED: bool.default(true),
  // Fire-and-forget execution of an assessment's scan jobs from POST
  // /assessments/:id/start. Defaults on for real deployments; tests set it
  // false and drive runAssessment() explicitly so lifecycle assertions (e.g.
  // cancelling a RUNNING assessment) are deterministic rather than racing the
  // background run.
  AUTO_RUN_ASSESSMENTS: bool.default(true),
  TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(5).default(0),
  ALLOW_LOCAL_LAB: bool,
  LAB_ALLOWED_HOSTS: z
    .string()
    .default('localhost,127.0.0.1')
    .transform((v) => v.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)),
  VERIFICATION_VALIDITY_DAYS: z.coerce.number().int().min(1).max(365).default(90),
  SSRF_CALLBACK_BASE_URL: z.preprocess((v) => v === '' ? undefined : v, z.string().url().optional()),
  SSRF_CALLBACK_PORT: z.coerce.number().int().min(0).max(65535).default(4010),
  SSRF_CALLBACK_TOKEN_TTL: z.coerce.number().int().min(30).max(86400).default(900),
  SSRF_CALLBACK_SECRET: z.preprocess((v) => v === '' ? undefined : v, z.string().min(16).optional()),
  DB_METADATA_ALLOWED_HOSTS: z.string().default('').transform((v) => v.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)),
  SLM_BASE_URL: z.preprocess((v) => v === '' ? undefined : v, z.string().url().optional()),
  SLM_MODEL: z.string().default('qwen2.5:1.5b'),
  STRIPE_SECRET_KEY: z.preprocess((v) => v === '' ? undefined : v, z.string().startsWith('sk_test_').optional()),
  STRIPE_WEBHOOK_SECRET: z.preprocess((v) => v === '' ? undefined : v, z.string().startsWith('whsec_').optional()),
  PAYHERE_MERCHANT_ID: z.preprocess((v) => v === '' ? undefined : v, z.string().min(1).optional()),
  PAYHERE_MERCHANT_SECRET: z.preprocess((v) => v === '' ? undefined : v, z.string().min(1).optional()),
  PAYHERE_NOTIFY_URL: z.preprocess((v) => v === '' ? undefined : v, z.string().url().optional()),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
});

export type AppConfig = z.infer<typeof schema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `  ${i.path.join('.')}: ${i.message}`).join('\n');
    throw new Error(`Invalid environment configuration:\n${issues}`);
  }
  if (parsed.data.NODE_ENV === 'production' && parsed.data.SSRF_CALLBACK_BASE_URL && !parsed.data.SSRF_CALLBACK_BASE_URL.startsWith('https://')) {
    throw new Error('SSRF_CALLBACK_BASE_URL must use HTTPS in production');
  }
  if (parsed.data.NODE_ENV === 'production' && parsed.data.ALLOW_LOCAL_LAB) {
    // Lab mode relaxes private-network egress; refuse to boot a public deployment with it.
    throw new Error('ALLOW_LOCAL_LAB must be false when NODE_ENV=production');
  }
  return parsed.data;
}

let cached: AppConfig | undefined;
export function config(): AppConfig {
  cached ??= loadConfig();
  return cached;
}

export function resetConfigForTests(): void {
  cached = undefined;
}
