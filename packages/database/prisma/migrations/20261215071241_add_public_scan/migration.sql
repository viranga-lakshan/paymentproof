-- CreateEnum
CREATE TYPE "PublicScanStatus" AS ENUM ('RUNNING', 'COMPLETED', 'FAILED');

-- CreateTable
CREATE TABLE "PublicScan" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "createdById" UUID NOT NULL,
    "url" TEXT NOT NULL,
    "host" TEXT NOT NULL,
    "status" "PublicScanStatus" NOT NULL DEFAULT 'RUNNING',
    "modules" JSONB NOT NULL,
    "overallRiskScore" INTEGER,
    "error" TEXT,
    "startedAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "completedAt" TIMESTAMPTZ(3),

    CONSTRAINT "PublicScan_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "PublicScan_organizationId_startedAt_idx" ON "PublicScan"("organizationId", "startedAt");

-- AddForeignKey
ALTER TABLE "PublicScan" ADD CONSTRAINT "PublicScan_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "PublicScan" ADD CONSTRAINT "PublicScan_createdById_fkey" FOREIGN KEY ("createdById") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
