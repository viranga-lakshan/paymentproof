-- DropForeignKey
ALTER TABLE "WebsiteSecurityConfig" DROP CONSTRAINT "WebsiteSecurityConfig_paymentPriceIntegrityApprovedById_fkey";

-- DropIndex
DROP INDEX "WebsiteSecurityConfig_paymentPriceIntegrityStatus_idx";

-- AlterTable
ALTER TABLE "WebsiteSecurityConfig" DROP COLUMN "paymentPriceIntegrityApprovedAt",
DROP COLUMN "paymentPriceIntegrityApprovedById",
DROP COLUMN "paymentPriceIntegrityEnvironment",
DROP COLUMN "paymentPriceIntegrityExpiresAt",
DROP COLUMN "paymentPriceIntegrityRejectedAt",
DROP COLUMN "paymentPriceIntegrityRequested",
DROP COLUMN "paymentPriceIntegrityRequestedAt",
DROP COLUMN "paymentPriceIntegrityReviewNotes",
DROP COLUMN "paymentPriceIntegrityStatus",
ADD COLUMN     "paymentPriceIntegrityEnabled" BOOLEAN NOT NULL DEFAULT false;
