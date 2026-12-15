import { prisma } from '@paymentproof/database';
import { describe, expect, it } from 'vitest';
import { call, enableMfa, newClient, register, signupWithOrg, targetInput } from './helpers';

describe('organization isolation', () => {
  it('lists only the caller’s organizations', async () => {
    const a = await signupWithOrg('Org A');
    await signupWithOrg('Org B');
    const res = await call(a, 'get', '/api/v1/organizations').expect(200);
    expect(res.body.items).toHaveLength(1);
    expect(res.body.items[0].name).toBe('Org A');
    expect(res.body.items[0].role).toBe('OWNER');
  });

  it('returns 404 (not 403) when a user targets another tenant', async () => {
    const a = await signupWithOrg('Tenant A');
    const b = await signupWithOrg('Tenant B');
    const created = await call(a, 'post', '/api/v1/targets', targetInput({ url: 'https://shop.tenant-a.com' })).expect(201);
    const targetId = created.body.target.id as string;

    // B uses its own org header: A's target must be invisible.
    await call(b, 'get', `/api/v1/targets/${targetId}`).expect(404);
    await call(b, 'patch', `/api/v1/targets/${targetId}`, { businessName: 'pwned' }).expect(404);
    await call(b, 'post', `/api/v1/targets/${targetId}/verify`, { method: 'DNS_TXT' }).expect(404);
    const list = await call(b, 'get', '/api/v1/targets').expect(200);
    expect(list.body.items).toHaveLength(0);

    // B spoofs A's org header: membership check fails with 404.
    const spoof = await call({ ...b, orgId: a.orgId }, 'get', '/api/v1/targets').expect(404);
    expect(spoof.body.error.code).toBe('NOT_FOUND');
    await call({ ...b, orgId: a.orgId }, 'get', `/api/v1/organizations/${a.orgId}`).expect(404);

    const untouched = await prisma.target.findUniqueOrThrow({ where: { id: targetId } });
    expect(untouched.businessName).toBe('Example Shop Ltd');
  });

  it('requires an organization context for tenant resources', async () => {
    const c = await newClient();
    await register(c);
    const res = await call(c, 'get', '/api/v1/targets').expect(403);
    expect(res.body.error.code).toBe('ORG_REQUIRED');
  });
});

describe('role-based access control', () => {
  it('enforces permissions per role and MFA for team management', async () => {
    const owner = await signupWithOrg('RBAC Org');
    const viewer = await newClient();
    await register(viewer);

    // Team management is privileged → MFA required.
    const noMfa = await call(owner, 'post', `/api/v1/organizations/${owner.orgId}/members`, { email: viewer.email, role: 'REPORT_VIEWER' }).expect(403);
    expect(noMfa.body.error.code).toBe('MFA_REQUIRED');
    await enableMfa(owner);
    await call(owner, 'post', `/api/v1/organizations/${owner.orgId}/members`, { email: viewer.email, role: 'REPORT_VIEWER' }).expect(201);

    viewer.orgId = owner.orgId;
    await call(viewer, 'get', '/api/v1/targets').expect(200);
    const denied = await call(viewer, 'post', '/api/v1/targets', targetInput({ url: 'https://shop.rbac.com' })).expect(403);
    expect(denied.body.error.code).toBe('FORBIDDEN');
    await call(viewer, 'get', '/api/v1/audit-logs').expect(403);
    await call(viewer, 'patch', `/api/v1/organizations/${owner.orgId}`, { name: 'Renamed' }).expect(403);
  });

  it('prevents removing the last owner', async () => {
    const owner = await signupWithOrg('Owner Org');
    await enableMfa(owner);
    const members = await call(owner, 'get', `/api/v1/organizations/${owner.orgId}/members`).expect(200);
    const self = members.body.items[0];
    const res = await call(owner, 'delete', `/api/v1/organizations/${owner.orgId}/members/${self.id}`).expect(422);
    expect(res.body.error.code).toBe('LAST_OWNER');
  });
});
