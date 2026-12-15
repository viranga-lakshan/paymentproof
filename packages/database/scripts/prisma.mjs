import './load-env.mjs';
import { spawnSync } from 'node:child_process';

const res = spawnSync('prisma', [...process.argv.slice(2), '--schema', 'prisma/schema.prisma'], {
  stdio: 'inherit',
  shell: process.platform === 'win32',
  env: process.env,
});
process.exit(res.status ?? 1);
