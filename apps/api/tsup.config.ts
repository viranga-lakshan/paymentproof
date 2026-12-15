import { defineConfig } from 'tsup';

export default defineConfig({
  entry: ['src/server.ts'],
  format: ['esm'],
  platform: 'node',
  target: 'node20',
  outDir: 'dist',
  clean: true,
  sourcemap: true,
  // Bundle internal workspace packages (shipped as TypeScript source).
  noExternal: [/^@paymentproof\//],
  // Prisma's generated client and native modules must be resolved at runtime.
  external: ['@prisma/client', '.prisma/client', '@node-rs/argon2'],
  // Bundled CommonJS dependencies call require(); provide it inside the ESM bundle.
  banner: { js: "import { createRequire as __ppCreateRequire } from 'node:module'; const require = __ppCreateRequire(import.meta.url);" },
});
