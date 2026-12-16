-- CreateTable
CREATE TABLE "WebsiteSecurityConfig" (
    "id" UUID NOT NULL,
    "requestId" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "passiveScanId" UUID,
    "sqlInjectionEnabled" BOOLEAN NOT NULL DEFAULT false,
    "xssReflectionEnabled" BOOLEAN NOT NULL DEFAULT false,
    "ssrfCallbackEnabled" BOOLEAN NOT NULL DEFAULT false,
    "apiAuthzEnabled" BOOLEAN NOT NULL DEFAULT false,
    "databaseMetadataEnabled" BOOLEAN NOT NULL DEFAULT false,
    "approvedScope" JSONB NOT NULL,
    "apiAuthzConfigEnc" TEXT,
    "apiAuthzConfigured" BOOLEAN NOT NULL DEFAULT false,
    "dbMetadataConfigEnc" TEXT,
    "dbMetadataConfigured" BOOLEAN NOT NULL DEFAULT false,
    "dbConnectionTimeoutMs" INTEGER NOT NULL DEFAULT 5000,
    "updatedById" UUID,
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "WebsiteSecurityConfig_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "WebsiteSecurityConfig_requestId_key" ON "WebsiteSecurityConfig"("requestId");

-- CreateIndex
CREATE INDEX "WebsiteSecurityConfig_organizationId_updatedAt_idx" ON "WebsiteSecurityConfig"("organizationId", "updatedAt");

-- AddForeignKey
ALTER TABLE "WebsiteSecurityConfig" ADD CONSTRAINT "WebsiteSecurityConfig_requestId_fkey" FOREIGN KEY ("requestId") REFERENCES "DeepScanRequest"("id") ON DELETE CASCADE ON UPDATE CASCADE;
