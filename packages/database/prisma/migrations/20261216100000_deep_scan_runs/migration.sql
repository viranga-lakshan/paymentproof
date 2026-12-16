CREATE TABLE "DeepScanRun" (
  "id" UUID NOT NULL, "requestId" UUID NOT NULL, "organizationId" UUID NOT NULL,
  "status" VARCHAR(16) NOT NULL DEFAULT 'RUNNING', "results" JSONB, "error" TEXT,
  "startedAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "completedAt" TIMESTAMPTZ(3),
  CONSTRAINT "DeepScanRun_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "DeepScanRun_requestId_fkey" FOREIGN KEY ("requestId") REFERENCES "DeepScanRequest"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "DeepScanRun_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "DeepScanRun_organizationId_startedAt_idx" ON "DeepScanRun"("organizationId","startedAt");
CREATE INDEX "DeepScanRun_requestId_startedAt_idx" ON "DeepScanRun"("requestId","startedAt");