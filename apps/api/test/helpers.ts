import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { randomUUID } from 'node:crypto';
import { generateTotp } from '@paymentproof/security-utils';
import request from 'supertest';
import type TestAgent from 'supertest/lib/agent';
import { createApp } from '../src/app';

export const app = createApp();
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

export async function newClient(email = `user-${randomUUID()}@example.test`): Promise<Client> {
  const agent = request.agent(app);
  const res = await agent.get('/api/v1/auth/csrf').expect(200);
  return { agent, csrf: res.body.csrfToken as string, email, nextStepOffset: 1 };
}

type Method = 'get' | 'post' | 'patch' | 'delete';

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

export async function signupWithOrg(orgName?: string): Promise<Client> {
  const c = await newClient();
  await register(c);
  await createOrg(c, orgName);
  return c;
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
