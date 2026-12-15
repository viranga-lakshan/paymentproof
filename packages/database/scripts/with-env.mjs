// Usage: node scripts/with-env.mjs <command> [...args]
import './load-env.mjs';
import { spawnSync } from 'node:child_process';

const [cmd, ...args] = process.argv.slice(2);
const res = spawnSync(cmd, args, { stdio: 'inherit', shell: process.platform === 'win32', env: process.env });
process.exit(res.status ?? 1);
