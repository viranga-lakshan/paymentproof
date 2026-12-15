# syntax=docker/dockerfile:1.7
# PaymentProof API — multi-stage build, non-root runtime.
FROM node:20.19-bookworm-slim AS build
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*
COPY . .
RUN npm ci --no-audit --no-fund \
 && npm run db:generate \
 && npm run build -w @paymentproof/api \
 && npm prune --omit=dev --workspaces --include-workspace-root

FROM node:20.19-bookworm-slim AS runtime
ENV NODE_ENV=production
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends openssl tini && rm -rf /var/lib/apt/lists/* \
 && groupadd --system pp && useradd --system --gid pp --home /app pp
COPY --from=build --chown=pp:pp /app/node_modules ./node_modules
COPY --from=build --chown=pp:pp /app/apps/api/dist ./apps/api/dist
COPY --from=build --chown=pp:pp /app/apps/api/package.json ./apps/api/package.json
COPY --from=build --chown=pp:pp /app/packages/database ./packages/database
USER pp
EXPOSE 4000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD node -e "fetch('http://127.0.0.1:4000/health/ready').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["node", "apps/api/dist/server.js"]
