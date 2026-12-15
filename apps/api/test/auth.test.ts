import { prisma } from '@paymentproof/database';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { app, call, enableMfa, newClient, nextTotp, PASSWORD, register } from './helpers';

describe('authentication', () => {
  it('registers, establishes a session and reports /me', async () => {
    const c = await newClient();
    const res = await register(c);
    expect(res.body.user.email).toBe(c.email);
    expect(res.body.user).not.toHaveProperty('passwordHash');
    const setCookie = String(res.headers['set-cookie']);
    expect(setCookie).toMatch(/pp_session=.*HttpOnly/i);
    expect(setCookie).toMatch(/SameSite=Lax/i);
    const me = await call(c, 'get', '/api/v1/auth/me').expect(200);
    expect(me.body.user.id).toBe(c.userId);
    expect(me.body.organizations).toEqual([]);
  });

  it('stores an argon2id hash, never the password', async () => {
    const c = await newClient();
    await register(c);
    const user = await prisma.user.findUniqueOrThrow({ where: { email: c.email } });
    expect(user.passwordHash.startsWith('$argon2id$')).toBe(true);
    expect(user.passwordHash).not.toContain(PASSWORD);
  });

  it('rejects weak passwords and duplicate emails', async () => {
    const c = await newClient();
    const weak = await call(c, 'post', '/api/v1/auth/register', { name: 'x', email: c.email, password: 'short' }).expect(400);
    expect(weak.body.error.code).toBe('VALIDATION_FAILED');
    await register(c);
    const c2 = await newClient(c.email);
    const dup = await call(c2, 'post', '/api/v1/auth/register', { name: 'y', email: c.email, password: PASSWORD }).expect(409);
    expect(dup.body.error.code).toBe('EMAIL_IN_USE');
  });

  it('returns the same error for unknown accounts and wrong passwords', async () => {
    const c = await newClient();
    await register(c);
    const fresh = await newClient();
    const wrong = await call(fresh, 'post', '/api/v1/auth/login', { email: c.email, password: 'wrong-password-1' }).expect(401);
    const unknown = await call(fresh, 'post', '/api/v1/auth/login', { email: 'nobody@example.test', password: 'wrong-password-1' }).expect(401);
    expect(wrong.body.error.message).toBe(unknown.body.error.message);
  });

  it('locks the account after 5 failed attempts', async () => {
    const c = await newClient();
    await register(c);
    const attacker = await newClient();
    for (let i = 0; i < 5; i++) {
      await call(attacker, 'post', '/api/v1/auth/login', { email: c.email, password: 'wrong-password-1' }).expect(401);
    }
    const locked = await call(attacker, 'post', '/api/v1/auth/login', { email: c.email, password: PASSWORD }).expect(423);
    expect(locked.body.error.code).toBe('ACCOUNT_LOCKED');
    const logs = await prisma.auditLog.findMany({ where: { entityId: c.userId, action: 'auth.account.locked' } });
    expect(logs).toHaveLength(1);
  });

  it('logs out and invalidates the session server-side', async () => {
    const c = await newClient();
    await register(c);
    await call(c, 'post', '/api/v1/auth/logout').expect(204);
    await call(c, 'get', '/api/v1/auth/me').expect(401);
  });
});

describe('CSRF protection', () => {
  it('rejects state-changing requests without a token', async () => {
    const res = await request(app).post('/api/v1/auth/login').send({ email: 'a@b.test', password: 'x' }).expect(403);
    expect(res.body.error.code).toBe('CSRF_INVALID');
  });

  it('rejects forged or mismatched tokens', async () => {
    const c = await newClient();
    const res = await c.agent.post('/api/v1/auth/login').set('x-csrf-token', 'forged.token').send({}).expect(403);
    expect(res.body.error.code).toBe('CSRF_INVALID');
  });

  it('rejects cross-origin requests', async () => {
    const c = await newClient();
    const res = await call(c, 'post', '/api/v1/auth/login', { email: 'a@b.test', password: 'x' }).set('origin', 'https://evil.example').expect(403);
    expect(res.body.error.code).toBe('CSRF_ORIGIN_MISMATCH');
  });
});

describe('multi-factor authentication', () => {
  it('enrols TOTP, then requires the second factor at login', async () => {
    const c = await newClient();
    await register(c);
    await enableMfa(c);
    const stored = await prisma.user.findUniqueOrThrow({ where: { id: c.userId } });
    expect(stored.mfaSecretEnc).toMatch(/^v1\./); // encrypted at rest
    expect(stored.mfaSecretEnc).not.toContain(c.mfaSecret!);

    const fresh = await newClient(c.email);
    fresh.mfaSecret = c.mfaSecret;
    const login = await call(fresh, 'post', '/api/v1/auth/login', { email: c.email, password: PASSWORD }).expect(200);
    expect(login.body.mfaRequired).toBe(true);

    const blocked = await call(fresh, 'get', '/api/v1/organizations').expect(403);
    expect(blocked.body.error.code).toBe('MFA_PENDING');
    const me = await call(fresh, 'get', '/api/v1/auth/me').expect(200);
    expect(me.body.session.mfaPending).toBe(true);

    await call(fresh, 'post', '/api/v1/auth/mfa/verify', { code: '000000' }).expect(400);
    const code = nextTotp(fresh);
    await call(fresh, 'post', '/api/v1/auth/mfa/verify', { code }).expect(200);
    await call(fresh, 'get', '/api/v1/organizations').expect(200);

    // The same code cannot be replayed on another login.
    const replay = await newClient(c.email);
    await call(replay, 'post', '/api/v1/auth/login', { email: c.email, password: PASSWORD }).expect(200);
    await call(replay, 'post', '/api/v1/auth/mfa/verify', { code }).expect(400);
  });

  it('revokes other sessions when MFA is enabled', async () => {
    const c = await newClient();
    await register(c);
    const other = await newClient(c.email);
    await call(other, 'post', '/api/v1/auth/login', { email: c.email, password: PASSWORD }).expect(200);
    await enableMfa(c);
    await call(other, 'get', '/api/v1/auth/me').expect(401);
    await call(c, 'get', '/api/v1/auth/me').expect(200);
  });
});
