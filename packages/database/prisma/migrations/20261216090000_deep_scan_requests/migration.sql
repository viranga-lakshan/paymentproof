CREATE TABLE "DeepScanRequest" (
  "id" UUID NOT NULL, "organizationId" UUID NOT NULL, "requestedById" UUID NOT NULL,
  "companyName" VARCHAR(200) NOT NULL, "contactName" VARCHAR(150) NOT NULL, "contactEmail" VARCHAR(254) NOT NULL,
  "websiteUrl" VARCHAR(2048) NOT NULL, "websiteHost" VARCHAR(253) NOT NULL,
  "requestedScope" JSONB NOT NULL DEFAULT '[]'::jsonb, "requestedModules" JSONB NOT NULL DEFAULT '[]'::jsonb,
  "documentEmailSent" BOOLEAN NOT NULL DEFAULT FALSE, "documentReference" VARCHAR(500), "documentsReceived" BOOLEAN NOT NULL DEFAULT FALSE,
  "reviewNotes" TEXT, "status" VARCHAR(24) NOT NULL DEFAULT 'PENDING_REVIEW',
  "approvedScope" JSONB, "approvedModules" JSONB, "approvedById" UUID,
  "approvedAt" TIMESTAMPTZ(3), "expiresAt" TIMESTAMPTZ(3), "rejectedAt" TIMESTAMPTZ(3),
  "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "DeepScanRequest_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "DeepScanRequest_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "DeepScanRequest_requestedById_fkey" FOREIGN KEY ("requestedById") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT "DeepScanRequest_approvedById_fkey" FOREIGN KEY ("approvedById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE
);
CREATE INDEX "DeepScanRequest_organizationId_createdAt_idx" ON "DeepScanRequest"("organizationId", "createdAt");
CREATE INDEX "DeepScanRequest_status_createdAt_idx" ON "DeepScanRequest"("status", "createdAt");
CREATE INDEX "DeepScanRequest_websiteHost_idx" ON "DeepScanRequest"("websiteHost");