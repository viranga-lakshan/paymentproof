#!/usr/bin/env node
/**
 * Local PostgreSQL without Docker, using the `embedded-postgres` npm binaries.
 * Data persists in .data/postgres. Creates the dev and test databases.
 *
 *   npm run db:start          # foreground; Ctrl+C to stop
 *
 * Connection settings come from .env (PG_PORT, PG_USER, PG_PASSWORD).
 */
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import EmbeddedPostgres from 'embedded-postgres';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
if (existsSync(path.join(root, '.env'))) process.loadEnvFile(path.join(root, '.env'));

const port = Number(process.env.PG_PORT ?? 5433);
const user = process.env.PG_USER ?? 'paymentproof';
const password = process.env.PG_PASSWORD;
if (!password) {
  console.error('PG_PASSWORD is not set. Copy .env.example to .env and set it.');
  process.exit(1);
}
const databaseDir = path.join(root, '.data', 'postgres');

const pg = new EmbeddedPostgres({ databaseDir, port, user, password, persistent: true, onLog: () => {} });

if (!existsSync(path.join(databaseDir, 'PG_VERSION'))) {
  console.log(`Initialising cluster in ${databaseDir} …`);
  await pg.initialise();
}
await pg.start();
for (const db of ['paymentproof', 'paymentproof_test']) {
  try {
    await pg.createDatabase(db);
    console.log(`Created database ${db}`);
  } catch {
    /* already exists */
  }
}
console.log(`PostgreSQL ready on 127.0.0.1:${port} (user ${user}). Press Ctrl+C to stop.`);

let stopping = false;
const shutdown = async () => {
  if (stopping) return;
  stopping = true;
  console.log('Stopping PostgreSQL …');
  await pg.stop();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
setInterval(() => {}, 1 << 30);
