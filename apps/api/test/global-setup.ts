import { execSync } from 'node:child_process';
import path from 'node:path';

/** Migrates and seeds the dedicated test database once per run, then wipes tenant data. */
export default async function globalSetup() {
  const url = process.env.TEST_DATABASE_URL;
  if (!url) throw new Error('TEST_DATABASE_URL is not set (see .env.example)');
  const dbPkg = path.resolve(__dirname, '../../../packages/database');
  const env = { ...process.env, DATABASE_URL: url, PP_ENV_FILE: '__none__' };
  execSync('node scripts/prisma.mjs migrate deploy', { cwd: dbPkg, env, stdio: 'pipe' });
  execSync('node scripts/with-env.mjs tsx src/seed.ts', { cwd: dbPkg, env, stdio: 'pipe' });
  const { PrismaClient } = await import('@prisma/client');
  const prisma = new PrismaClient({ datasourceUrl: url });
  await prisma.$executeRawUnsafe(
    'TRUNCATE "AuditLog","Session","OrganizationMember","Organization","User" RESTART IDENTITY CASCADE',
  );
  await prisma.$disconnect();
}
