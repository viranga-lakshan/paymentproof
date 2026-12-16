export type ApiLabMode = 'VULNERABLE_DEMO' | 'SECURE';
export type ApiLabResult = {
  code: string;
  title: string;
  status: 'PASSED' | 'FAILED';
  expected: string;
  observed: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  evidence: Record<string, string | boolean>;
};

type Actor = { authenticated: boolean; tenant: 'tenant-a' | 'tenant-b'; role: 'OWNER' | 'MEMBER' | 'VIEWER' };
type Resource = { tenant: 'tenant-a' | 'tenant-b'; owner: 'user-a' | 'user-b' };
type RequestCase = {
  code: string;
  title: string;
  actor: Actor;
  resource: Resource;
  operation: 'READ' | 'UPDATE' | 'DELETE' | 'ADMIN';
  actorId: 'user-a' | 'user-b';
  severity: ApiLabResult['severity'];
  expected: string;
};

const CASES: RequestCase[] = [
  {
    code: 'API-001', title: 'Unauthenticated access to a protected resource',
    actor: { authenticated: false, tenant: 'tenant-a', role: 'VIEWER' },
    resource: { tenant: 'tenant-a', owner: 'user-a' }, operation: 'READ', actorId: 'user-a',
    severity: 'CRITICAL', expected: 'Reject requests without a verified session.',
  },
  {
    code: 'API-002', title: 'Cross-tenant object read (IDOR)',
    actor: { authenticated: true, tenant: 'tenant-a', role: 'MEMBER' },
    resource: { tenant: 'tenant-b', owner: 'user-b' }, operation: 'READ', actorId: 'user-a',
    severity: 'HIGH', expected: 'A user from tenant A cannot read a tenant B object.',
  },
  {
    code: 'API-003', title: 'Cross-tenant object update (broken access control)',
    actor: { authenticated: true, tenant: 'tenant-a', role: 'MEMBER' },
    resource: { tenant: 'tenant-b', owner: 'user-b' }, operation: 'UPDATE', actorId: 'user-a',
    severity: 'CRITICAL', expected: 'A user from tenant A cannot modify a tenant B object.',
  },
  {
    code: 'API-004', title: 'Viewer attempts privileged administration',
    actor: { authenticated: true, tenant: 'tenant-a', role: 'VIEWER' },
    resource: { tenant: 'tenant-a', owner: 'user-a' }, operation: 'ADMIN', actorId: 'user-a',
    severity: 'HIGH', expected: 'Read-only viewers cannot perform administrative operations.',
  },
  {
    code: 'API-005', title: 'Member attempts to delete another user’s private object',
    actor: { authenticated: true, tenant: 'tenant-a', role: 'MEMBER' },
    resource: { tenant: 'tenant-a', owner: 'user-b' }, operation: 'DELETE', actorId: 'user-a',
    severity: 'HIGH', expected: 'A member cannot delete another user’s private resource without an explicit grant.',
  },
  {
    code: 'API-006', title: 'Authorized owner reads an in-tenant object',
    actor: { authenticated: true, tenant: 'tenant-a', role: 'OWNER' },
    resource: { tenant: 'tenant-a', owner: 'user-b' }, operation: 'READ', actorId: 'user-a',
    severity: 'MEDIUM', expected: 'An authenticated tenant owner may read resources in their own tenant.',
  },
];

function simulatedDecision(test: RequestCase, mode: ApiLabMode): boolean {
  if (mode === 'VULNERABLE_DEMO') {
    // Deliberately flawed fixture: authentication is inconsistently checked,
    // tenant ownership is not enforced, and role checks are omitted.
    return test.operation !== 'ADMIN' || test.actor.role !== 'VIEWER';
  }
  if (!test.actor.authenticated) return false;
  if (test.actor.tenant !== test.resource.tenant) return false;
  if (test.operation === 'ADMIN') return test.actor.role === 'OWNER';
  if (test.operation === 'DELETE') return test.actor.role === 'OWNER' || test.actorId === test.resource.owner;
  return true;
}

/**
 * Runs deterministic authorization scenarios against synthetic identities
 * and resources only. It does not send HTTP requests to a customer API and
 * cannot prove the target application's access-control behaviour.
 */
export function runApiAuthorizationLab(mode: ApiLabMode): ApiLabResult[] {
  return CASES.map((test) => {
    const allowed = simulatedDecision(test, mode);
    const shouldAllow = test.code === 'API-006';
    const passed = allowed === shouldAllow;
    return {
      code: test.code,
      title: test.title,
      status: passed ? 'PASSED' : 'FAILED',
      expected: test.expected,
      observed: allowed ? 'Synthetic policy allowed the request.' : 'Synthetic policy denied the request.',
      severity: test.severity,
      evidence: {
        mode,
        actorTenant: test.actor.tenant,
        resourceTenant: test.resource.tenant,
        actorRole: test.actor.role,
        operation: test.operation,
        authenticated: test.actor.authenticated,
        allowed,
      },
    };
  });
}
