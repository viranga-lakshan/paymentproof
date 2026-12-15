import pino from 'pino';
import { config } from '../config/env';

/** Structured logger. Credentials and tokens are redacted at the source. */
export const logger = pino({
  level: process.env.NODE_ENV === 'test' ? 'silent' : config().LOG_LEVEL,
  redact: {
    paths: [
      'req.headers.authorization',
      'req.headers.cookie',
      'req.headers["x-csrf-token"]',
      'res.headers["set-cookie"]',
      '*.password',
      '*.passwordHash',
      '*.token',
      '*.secret',
      '*.mfaSecretEnc',
    ],
    censor: '[REDACTED]',
  },
  base: { service: 'paymentproof-api' },
  timestamp: pino.stdTimeFunctions.isoTime,
});
