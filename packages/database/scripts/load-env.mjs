// Loads the repository-root .env (if present) without overriding real env vars.
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const envFile = process.env.PP_ENV_FILE ?? path.join(root, '.env');
if (existsSync(envFile)) process.loadEnvFile(envFile);

// Make hoisted workspace binaries (prisma, tsx, vitest, next) resolvable from child processes.
const bin = path.join(root, 'node_modules', '.bin');
const key = Object.keys(process.env).find((k) => k.toUpperCase() === 'PATH') ?? 'PATH';
process.env[key] = `${bin}${path.delimiter}${process.env[key] ?? ''}`;
