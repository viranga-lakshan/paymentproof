import { prisma } from '@paymentproof/database';
import { ORG_ROLES, type OrgRole, type Permission } from '@paymentproof/shared-types';

/**
 * Role → permission resolution. The database (seeded from ROLE_DEFINITIONS) is
 * authoritative; results are cached briefly to avoid a query per request.
 */
const TTL_MS = 60_000;
let cache: { at: number; map: Map<string, ReadonlySet<Permission>> } | undefined;

export async function permissionsForRole(role: string): Promise<ReadonlySet<Permission>> {
  if (!cache || Date.now() - cache.at > TTL_MS) {
    const roles = await prisma.role.findMany({ include: { permissions: { include: { permission: true } } } });
    cache = {
      at: Date.now(),
      map: new Map(roles.map((r) => [r.key, new Set(r.permissions.map((rp) => rp.permission.key as Permission))])),
    };
  }
  return cache.map.get(role) ?? new Set();
}

export function isOrgRole(value: string): value is OrgRole {
  return (ORG_ROLES as readonly string[]).includes(value);
}

export async function isPrivilegedRole(role: string): Promise<boolean> {
  const r = await prisma.role.findUnique({ where: { key: role }, select: { privileged: true } });
  return Boolean(r?.privileged);
}

export function clearRbacCache(): void {
  cache = undefined;
}
