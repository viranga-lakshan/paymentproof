# One-shot job: apply Prisma migrations and seed reference data.
FROM node:20.19-bookworm-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*
COPY . .
RUN npm ci --no-audit --no-fund && npm run db:generate
CMD ["sh", "-c", "npm run db:deploy && npm run db:seed"]
