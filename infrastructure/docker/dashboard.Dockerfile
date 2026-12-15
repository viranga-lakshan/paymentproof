# syntax=docker/dockerfile:1.7
# PaymentProof dashboard — Next.js standalone output, non-root runtime.
FROM node:20.19-bookworm-slim AS build
WORKDIR /app
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm ci --no-audit --no-fund && npm run build -w @paymentproof/dashboard

FROM node:20.19-bookworm-slim AS runtime
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0
WORKDIR /app
RUN groupadd --system pp && useradd --system --gid pp --home /app pp
COPY --from=build --chown=pp:pp /app/apps/dashboard/.next/standalone ./
COPY --from=build --chown=pp:pp /app/apps/dashboard/.next/static ./apps/dashboard/.next/static
USER pp
EXPOSE 3000
CMD ["node", "apps/dashboard/server.js"]
