CREATE TABLE "DeepScanReport" (
  "id" UUID NOT NULL,
  "organizationId" UUID NOT NULL,
  "runId" UUID NOT NULL,
  "generatedById" UUID NOT NULL,
  "sha256" VARCHAR(64) NOT NULL,
  "contentBytes" BYTEA NOT NULL,
  "snapshot" JSONB NOT NULL,
  "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "DeepScanReport_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "DeepScanReport_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "DeepScanReport_runId_fkey" FOREIGN KEY ("runId") REFERENCES "DeepScanRun"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "DeepScanReport_generatedById_fkey" FOREIGN KEY ("generatedById") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE
);
CREATE INDEX "DeepScanReport_organizationId_createdAt_idx" ON "DeepScanReport"("organizationId","createdAt");
CREATE INDEX "DeepScanReport_runId_createdAt_idx" ON "DeepScanReport"("runId","createdAt");
