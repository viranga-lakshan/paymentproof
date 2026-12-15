import { rateLimit, type Options } from 'express-rate-limit';

// In-memory stores for a single API instance. Phase 8 swaps in a Redis store
// so limits hold across horizontally-scaled instances.
const common: Partial<Options> = {
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  handler: (req, res, _next, options) => {
    res.status(options.statusCode).json({
      error: { code: 'RATE_LIMITED', message: 'Too many requests, slow down', requestId: req.ctx?.requestId },
    });
  },
};

// Read on every request (not cached at module load) so tests can flip
// PP_TEST_RATE_LIMITS at runtime without re-importing this module.
const disabled = () => process.env.NODE_ENV === 'test' && process.env.PP_TEST_RATE_LIMITS !== 'true';

export const globalLimiter = rateLimit({ ...common, windowMs: 60_000, limit: 300, skip: disabled });
export const authLimiter = rateLimit({ ...common, windowMs: 15 * 60_000, limit: 20, skip: disabled });
export const verificationLimiter = rateLimit({ ...common, windowMs: 60_000, limit: 10, skip: disabled });
// The public scanner reaches arbitrary third-party hosts with no per-target
// authorization, so it gets its own strict, separate limit (defense against
// using it as an open scanning-as-a-service / amplification vector).
export const publicScanLimiter = rateLimit({ ...common, windowMs: 5 * 60_000, limit: 10, skip: disabled });
