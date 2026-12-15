import type { NextFunction, Request, Response } from 'express';
import { AppError } from '../lib/errors';
import { logger } from '../lib/logger';

interface PrismaKnownError {
  code: string;
  name: string;
}

function isPrismaKnown(err: unknown): err is PrismaKnownError {
  return typeof err === 'object' && err !== null && (err as { name?: string }).name === 'PrismaClientKnownRequestError';
}

/** Consistent error envelope. Internal details never leak to clients. */
export function errorHandler(err: unknown, req: Request, res: Response, _next: NextFunction) {
  const requestId = req.ctx?.requestId;
  let status = 500;
  let body: { code: string; message: string; details?: unknown } = {
    code: 'INTERNAL_ERROR',
    message: 'An unexpected error occurred',
  };

  if (err instanceof AppError) {
    status = err.status;
    body = { code: err.code, message: err.message, details: err.details };
  } else if (isPrismaKnown(err) && err.code === 'P2002') {
    status = 409;
    body = { code: 'ALREADY_EXISTS', message: 'A record with these values already exists' };
  } else if (isPrismaKnown(err) && err.code === 'P2025') {
    status = 404;
    body = { code: 'NOT_FOUND', message: 'Resource not found' };
  } else if (typeof err === 'object' && err !== null && (err as { type?: string }).type === 'entity.parse.failed') {
    status = 400;
    body = { code: 'MALFORMED_JSON', message: 'Request body is not valid JSON' };
  } else if (typeof err === 'object' && err !== null && (err as { type?: string }).type === 'entity.too.large') {
    status = 413;
    body = { code: 'PAYLOAD_TOO_LARGE', message: 'Request body too large' };
  }

  if (status >= 500) logger.error({ err, requestId }, 'unhandled error');
  res.status(status).json({ error: { ...body, requestId } });
}
