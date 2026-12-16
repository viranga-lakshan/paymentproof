CREATE TABLE "SsrfCallbackToken" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "requestId" UUID NOT NULL,
  "tokenHash" TEXT NOT NULL,
  "expiresAt" TIMESTAMPTZ(3) NOT NULL,
  "hitCount" INTEGER NOT NULL DEFAULT 0,
  "firstSeenAt" TIMESTAMPTZ(3),
  "lastSeenAt" TIMESTAMPTZ(3),
  "lastMethod" VARCHAR(12),
  "lastUserAgent" VARCHAR(300),
  "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "SsrfCallbackToken_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "SsrfCallbackToken_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "SsrfCallbackToken_requestId_fkey" FOREIGN KEY ("requestId") REFERENCES "DeepScanRequest"("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE UNIQUE INDEX "SsrfCallbackToken_tokenHash_key" ON "SsrfCallbackToken"("tokenHash");
CREATE INDEX "SsrfCallbackToken_organizationId_createdAt_idx" ON "SsrfCallbackToken"("organizationId","createdAt");
CREATE INDEX "SsrfCallbackToken_requestId_expiresAt_idx" ON "SsrfCallbackToken"("requestId","expiresAt");
