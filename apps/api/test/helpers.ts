import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { randomUUID } from 'node:crypto';
import { prisma } from '@paymentproof/database';
import { generateTotp } from '@paymentproof/security-utils';
import cookieParser from 'cookie-parser';
import express, { type Express } from 'express';
import request from 'supertest';
import type TestAgent from 'supertest/lib/agent';
import { createApp } from '../src/app';
import { loadSession } from '../src/middleware/auth';
import { csrfProtection, notFoundHandler, requestContext } from '../src/middleware/core';
import { errorHandler } from '../src/middleware/error-handler';
import { assessmentsRouter } from '../src/modules/assessments/routes';
import { authRouter } from '../src/modules/auth/routes';
import { dashboardRouter } from '../src/modules/dashboard/routes';
import { organizationsRouter } from '../src/modules/organizations/routes';
import { targetsRouter } from '../src/modules/targets/routes';

export const app = createApp();

/**
 * Isolated test-only harness for verifying the unmounted legacy Target &
 * Assessment modules without re-enabling them on the production `createApp()`.
 */
export function createLegacyTestApp(): Express {
  const legacy = express();
  legacy.set('query parser', 'simple');
  legacy.use(requestContext);
  legacy.use(express.json({ limit: '100kb' }));
  legacy.use(cookieParser());
  legacy.use('/api', csrfProtection);
  legacy.use('/api', loadSession);
  const v1 = express.Router();
  v1.use('/auth', authRouter);
  v1.use('/organizations', organizationsRouter);
  v1.use('/targets', targetsRouter);
  v1.use('/assessments', assessmentsRouter);
  v1.use('/dashboard', dashboardRouter);
  legacy.use('/api/v1', v1);
  legacy.use(notFoundHandler);
  legacy.use(errorHandler);
  return legacy;
}
export const PASSWORD = 'correct-horse-battery-9';

export interface Client {
  agent: TestAgent;
  csrf: string;
  orgId?: string;
  userId?: string;
  email: string;
  mfaSecret?: string;
  /** Tracks TOTP steps already used so codes are never replayed in tests. */
  nextStepOffset: number;
}

export async function newClient(email = `user-${randomUUID()}@example.test`, targetApp: Express = app): Promise<Client> {
  const agent = request.agent(targetApp);
  const res = await agent.get('/api/v1/auth/csrf').expect(200);
  return { agent, csrf: res.body.csrfToken as string, email, nextStepOffset: 1 };
}

type Method = 'get' | 'post' | 'put' | 'patch' | 'delete';

/** Issue a request carrying the CSRF header and (if set) the organization header. */
export function call(c: Client, method: Method, url: string, body?: unknown) {
  let r = c.agent[method](url).set('x-csrf-token', c.csrf);
  if (c.orgId) r = r.set('x-organization-id', c.orgId);
  if (body !== undefined) r = r.send(body as object);
  return r;
}

export async function register(c: Client, name = 'Test User') {
  const res = await call(c, 'post', '/api/v1/auth/register', { name, email: c.email, password: PASSWORD }).expect(201);
  c.userId = res.body.user.id;
  return res;
}

export async function createOrg(c: Client, name = 'Acme Security') {
  const res = await call(c, 'post', '/api/v1/organizations', { name }).expect(201);
  c.orgId = res.body.organization.id;
  return res;
}

export async function signupWithOrg(orgName?: string, targetApp: Express = app): Promise<Client> {
  const c = await newClient(undefined, targetApp);
  await register(c);
  await createOrg(c, orgName);
  return c;
}

export async function createApprovedScanRequest(
  c: Client,
  opts: {
    websiteUrl: string;
    websiteHost?: string;
    approvedScope?: string[];
    approvedModules?: string[];
    companyName?: string;
    expiresAt?: Date;
    status?: 'PENDING_REVIEW' | 'APPROVED' | 'REJECTED';
  },
) {
  const parsed = new URL(opts.websiteUrl);
  const host = opts.websiteHost ?? parsed.hostname.toLowerCase();
  const modules = opts.approvedModules ?? ['PASSIVE_WEBSITE_SCAN'];
  const scope = opts.approvedScope ?? [host];
  const status = opts.status ?? 'APPROVED';
  return prisma.deepScanRequest.create({
    data: {
      id: randomUUID(),
      organizationId: c.orgId!,
      requestedById: c.userId!,
      companyName: opts.companyName ?? 'Authorized Lab Co',
      contactName: 'Jordan Owner',
      contactEmail: 'owner@example.test',
      websiteUrl: opts.websiteUrl,
      websiteHost: host,
      requestedScope: scope,
      requestedModules: modules,
      documentEmailSent: true,
      documentsReceived: status === 'APPROVED',
      status,
      approvedScope: status === 'APPROVED' ? scope : undefined,
      approvedModules: status === 'APPROVED' ? modules : undefined,
      approvedById: status === 'APPROVED' ? c.userId! : undefined,
      approvedAt: status === 'APPROVED' ? new Date() : undefined,
      expiresAt: status === 'APPROVED' ? (opts.expiresAt ?? new Date(Date.now() + 7 * 86400_000)) : undefined,
    },
  });
}

export function nextTotp(c: Client): string {
  if (!c.mfaSecret) throw new Error('MFA not set up for this client');
  // Each call uses a later 30s step within the ±1 verification window.
  const code = generateTotp(c.mfaSecret, Date.now() + c.nextStepOffset * 30_000);
  c.nextStepOffset = Math.min(c.nextStepOffset + 1, 1);
  return code;
}

export async function enableMfa(c: Client) {
  const setup = await call(c, 'post', '/api/v1/auth/mfa/setup').expect(200);
  c.mfaSecret = setup.body.secret;
  await call(c, 'post', '/api/v1/auth/mfa/enable', { code: generateTotp(c.mfaSecret!, Date.now()) }).expect(200);
}

/** Local "lab website" that serves an arbitrary well-known verification body. */
export async function startLabSite(handler: (req: http.IncomingMessage, res: http.ServerResponse) => void, port = 0) {
  const server = http.createServer(handler);
  // Reject on a listen error (e.g. EADDRINUSE from a leaked server in a prior
  // run on a fixed port) instead of hanging the test forever waiting on a
  // listen callback that will never fire.
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve();
    });
  });
  const boundPort = (server.address() as AddressInfo).port;
  return { url: `http://127.0.0.1:${boundPort}`, port: boundPort, close: () => new Promise<void>((r) => server.close(() => r())) };
}

export function targetInput(overrides: Record<string, unknown> = {}) {
  return {
    url: 'https://shop.example.com',
    businessName: 'Example Shop Ltd',
    environment: 'STAGING',
    ownerAuthorizerName: 'Jordan Owner',
    ownerAuthorizerTitle: 'CTO',
    assessmentContactName: 'Sam Contact',
    assessmentContactEmail: 'security@example.com',
    ownershipAttestation: true,
    ...overrides,
  };
}

export const inDays = (d: number) => new Date(Date.now() + d * 86400_000).toISOString();
