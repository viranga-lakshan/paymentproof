import { PrismaClient } from '@paymentproof/database';
import { config } from '../../config/env';

class SafeMetadataError extends Error {}

function connectionHost(connectionString: string): { host: string; port: string; protocol: string; sslmode: string | null } {
  let url: URL;
  try {
    url = new URL(connectionString);
  } catch {
    throw new SafeMetadataError('Database connection string is not a valid PostgreSQL URL');
  }
  return { host: url.hostname.toLowerCase(), port: url.port || '5432', protocol: url.protocol, sslmode: url.searchParams.get('sslmode') };
}

/**
 * Reads PostgreSQL catalog metadata only. The connection must be supplied by
 * the organization owner, encrypted at rest, use TLS and target an operator
 * allow-listed host. Every query runs in a read-only transaction.
 */
export async function runDatabaseMetadataReview(connectionString: string, timeoutMs = 5000) {
  const safeTimeoutMs = Math.min(15_000, Math.max(1_000, Math.trunc(timeoutMs)));
  const cfg = config();
  const parsed = connectionHost(connectionString);
  if (parsed.protocol !== 'postgresql:' && parsed.protocol !== 'postgres:') throw new Error('Only PostgreSQL connection strings are supported');
  if (!parsed.host || !cfg.DB_METADATA_ALLOWED_HOSTS.includes(parsed.host + ':' + parsed.port)) {
    throw new Error('Database host is not in DB_METADATA_ALLOWED_HOSTS');
  }
  if (parsed.sslmode !== 'require' && parsed.sslmode !== 'verify-ca' && parsed.sslmode !== 'verify-full') {
    throw new Error('Database connection must explicitly require TLS using sslmode=require or stronger');
  }

  const client = new PrismaClient({ datasources: { db: { url: connectionString } } });
  try {
    await client.$connect();
    const result = await client.$transaction(async (tx) => {
      await tx.$executeRawUnsafe('SET TRANSACTION READ ONLY');
      await tx.$executeRawUnsafe(`SET LOCAL statement_timeout = '${safeTimeoutMs}ms'`);
      const identity = await tx.$queryRawUnsafe<Array<{ database: string; username: string; server_version: string }>>(
        'SELECT current_database() AS database, current_user AS username, current_setting(\'server_version\') AS server_version',
      );
      const roles = await tx.$queryRawUnsafe<Array<{ rolname: string; rolsuper: boolean; rolcreatedb: boolean; rolcreaterole: boolean; rolreplication: boolean; rolbypassrls: boolean }>>(
        'SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls FROM pg_catalog.pg_roles WHERE rolcanlogin = TRUE ORDER BY rolname LIMIT 200',
      );
      const rls = await tx.$queryRawUnsafe<Array<{ schemaname: string; tablename: string; rowsecurity: boolean; force_row_security: boolean }>>(
        'SELECT n.nspname AS schemaname, c.relname AS tablename, c.relrowsecurity AS rowsecurity, c.relforcerowsecurity AS force_row_security FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN (\'r\',\'p\') AND n.nspname NOT IN (\'pg_catalog\',\'information_schema\') ORDER BY n.nspname,c.relname LIMIT 500',
      );
      const extensions = await tx.$queryRawUnsafe<Array<{ name: string; version: string }>>(
        'SELECT extname AS name, extversion AS version FROM pg_catalog.pg_extension ORDER BY extname',
      );
      const settings = await tx.$queryRawUnsafe<Array<{ name: string; setting: string }>>(
        'SELECT name, setting FROM pg_catalog.pg_settings WHERE name IN (\'ssl\',\'password_encryption\',\'log_connections\',\'log_disconnections\',\'log_statement\',\'row_security\')',
      );
      return { identity: identity[0] ?? null, roles, rls, extensions, settings };
    }, { timeout: 15000 });
    const findings: Array<{ code: string; severity: 'HIGH' | 'MEDIUM' | 'LOW'; title: string; description: string; recommendation: string; confidence: 'HIGH' | 'MEDIUM' | 'LOW'; evidence: Record<string, string | number | boolean> }> = [];
    const currentRole = result.roles.find((role) => role.rolname === result.identity?.username);
    if (!currentRole) throw new SafeMetadataError('Could not verify the configured database role');
    if (currentRole.rolsuper || currentRole.rolcreatedb || currentRole.rolcreaterole || currentRole.rolreplication || currentRole.rolbypassrls) {
      throw new SafeMetadataError('Database connector role has elevated privileges; use a dedicated least-privilege read-only role');
    }
    for (const role of result.roles) {
      if (role.rolsuper) findings.push({ code: 'DB_LOGIN_SUPERUSER', severity: 'HIGH', title: 'Login role has superuser privileges', description: `Login role "${role.rolname}" has PostgreSQL superuser privileges.`, recommendation: 'Use a dedicated least-privilege application role; reserve superuser for controlled administration.', confidence: 'HIGH', evidence: { role: role.rolname, superuser: role.rolsuper } });
      if (role.rolcreatedb || role.rolcreaterole || role.rolreplication || role.rolbypassrls) findings.push({ code: 'DB_LOGIN_ELEVATED_PRIVILEGE', severity: 'MEDIUM', title: 'Login role has elevated database privileges', description: `Login role "${role.rolname}" has database administration or row-security bypass privileges.`, recommendation: 'Remove unnecessary CREATEDB, CREATEROLE, REPLICATION and BYPASSRLS privileges.', confidence: 'HIGH', evidence: { role: role.rolname, createdb: role.rolcreatedb, createrole: role.rolcreaterole, replication: role.rolreplication, bypassRls: role.rolbypassrls } });
    }
    for (const table of result.rls) {
      if (!table.rowsecurity && !['public'].includes(table.schemaname)) continue;
      if (!table.rowsecurity) findings.push({ code: 'DB_TABLE_RLS_DISABLED', severity: 'LOW', title: 'Row-level security is not enabled on a table', description: `Table "${table.schemaname}.${table.tablename}" does not have row-level security enabled. This is only a review indicator; RLS is not required for every table.`, recommendation: 'For tables that store tenant-separated data, consider RLS policies and verify them with the application role.', confidence: 'LOW', evidence: { schema: table.schemaname, table: table.tablename, rowSecurity: table.rowsecurity } });
    }
    const ssl = result.settings.find((item) => item.name === 'ssl');
    if (ssl?.setting === 'off') findings.push({ code: 'DB_SSL_DISABLED', severity: 'HIGH', title: 'PostgreSQL server SSL is disabled', description: 'The server reports ssl=off.', recommendation: 'Enable TLS on PostgreSQL and require encrypted client connections.', confidence: 'HIGH', evidence: { ssl: ssl.setting } });
    const password = result.settings.find((item) => item.name === 'password_encryption');
    if (password?.setting && password.setting !== 'scram-sha-256') findings.push({ code: 'DB_PASSWORD_ENCRYPTION_WEAK', severity: 'MEDIUM', title: 'Password encryption setting is not SCRAM-SHA-256', description: `password_encryption is set to "${password.setting}".`, recommendation: 'Prefer scram-sha-256 for newly set PostgreSQL passwords and rotate legacy credentials.', confidence: 'MEDIUM', evidence: { passwordEncryption: password.setting } });
    return {
      module: 'database_metadata_readonly',
      summary: `Read-only PostgreSQL metadata review completed; ${findings.length} configuration indicator(s) observed.`,
      scopeNote: 'Only PostgreSQL system catalogs and settings were queried in a read-only transaction. No application table rows, customer records or secrets were read.',
      database: result.identity,
      roleCount: result.roles.length,
      tableCount: result.rls.length,
      extensionCount: result.extensions.length,
      settings: result.settings,
      findings,
    };
  } catch (error) {
    if (error instanceof SafeMetadataError) throw error;
    throw new Error('Database metadata review could not connect or complete its read-only catalog queries. Verify the allowlisted host:port, TLS settings and dedicated read-only role.');
  } finally {
    await client.$disconnect();
  }
}
