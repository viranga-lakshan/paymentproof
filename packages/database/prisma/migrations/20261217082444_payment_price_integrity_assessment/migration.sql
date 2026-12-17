-- DropIndex
DROP INDEX "DeepScanRun_queue_claim_idx";

-- AlterTable
ALTER TABLE "DeepScanRequest" ALTER COLUMN "requestedScope" DROP DEFAULT,
ALTER COLUMN "requestedModules" DROP DEFAULT,
ALTER COLUMN "updatedAt" DROP DEFAULT;

-- AlterTable
ALTER TABLE "WebsiteSecurityConfig" ADD COLUMN     "paymentPriceIntegrityApprovedAt" TIMESTAMPTZ(3),
ADD COLUMN     "paymentPriceIntegrityApprovedById" UUID,
ADD COLUMN     "paymentPriceIntegrityEnvironment" VARCHAR(12),
ADD COLUMN     "paymentPriceIntegrityExpiresAt" TIMESTAMPTZ(3),
ADD COLUMN     "paymentPriceIntegrityRejectedAt" TIMESTAMPTZ(3),
ADD COLUMN     "paymentPriceIntegrityRequested" BOOLEAN NOT NULL DEFAULT false,
ADD COLUMN     "paymentPriceIntegrityRequestedAt" TIMESTAMPTZ(3),
ADD COLUMN     "paymentPriceIntegrityReviewNotes" TEXT,
ADD COLUMN     "paymentPriceIntegrityStatus" VARCHAR(20) NOT NULL DEFAULT 'NOT_REQUESTED';

-- CreateIndex
CREATE INDEX "WebsiteSecurityConfig_paymentPriceIntegrityStatus_idx" ON "WebsiteSecurityConfig"("paymentPriceIntegrityStatus");

-- AddForeignKey
ALTER TABLE "WebsiteSecurityConfig" ADD CONSTRAINT "WebsiteSecurityConfig_paymentPriceIntegrityApprovedById_fkey" FOREIGN KEY ("paymentPriceIntegrityApprovedById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;
