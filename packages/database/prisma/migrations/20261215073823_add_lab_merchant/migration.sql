-- CreateEnum
CREATE TYPE "LabOrderStatus" AS ENUM ('PENDING', 'PAID', 'FAILED', 'CANCELLED', 'FULFILLED');

-- CreateTable
CREATE TABLE "LabMerchant" (
    "id" UUID NOT NULL,
    "organizationId" UUID NOT NULL,
    "targetId" UUID NOT NULL,
    "webhookSecret" TEXT NOT NULL,
    "insecureMode" BOOLEAN NOT NULL DEFAULT true,
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "LabMerchant_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "LabCustomer" (
    "id" UUID NOT NULL,
    "merchantId" UUID NOT NULL,
    "email" TEXT NOT NULL,
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "LabCustomer_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "LabOrder" (
    "id" UUID NOT NULL,
    "merchantId" UUID NOT NULL,
    "customerId" UUID NOT NULL,
    "amountCents" INTEGER NOT NULL,
    "currency" TEXT NOT NULL,
    "status" "LabOrderStatus" NOT NULL DEFAULT 'PENDING',
    "providerTxnId" TEXT,
    "fulfilledAt" TIMESTAMPTZ(3),
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMPTZ(3) NOT NULL,

    CONSTRAINT "LabOrder_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "LabWebhookEvent" (
    "id" UUID NOT NULL,
    "merchantId" UUID NOT NULL,
    "orderId" UUID,
    "eventId" TEXT NOT NULL,
    "type" TEXT NOT NULL,
    "payload" JSONB NOT NULL,
    "processedAt" TIMESTAMPTZ(3),
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "LabWebhookEvent_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "LabMerchant_targetId_key" ON "LabMerchant"("targetId");

-- CreateIndex
CREATE INDEX "LabCustomer_merchantId_idx" ON "LabCustomer"("merchantId");

-- CreateIndex
CREATE INDEX "LabOrder_merchantId_status_idx" ON "LabOrder"("merchantId", "status");

-- CreateIndex
CREATE INDEX "LabWebhookEvent_merchantId_idx" ON "LabWebhookEvent"("merchantId");

-- CreateIndex
CREATE UNIQUE INDEX "LabWebhookEvent_merchantId_eventId_key" ON "LabWebhookEvent"("merchantId", "eventId");

-- AddForeignKey
ALTER TABLE "LabMerchant" ADD CONSTRAINT "LabMerchant_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "LabMerchant" ADD CONSTRAINT "LabMerchant_targetId_fkey" FOREIGN KEY ("targetId") REFERENCES "Target"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "LabCustomer" ADD CONSTRAINT "LabCustomer_merchantId_fkey" FOREIGN KEY ("merchantId") REFERENCES "LabMerchant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "LabOrder" ADD CONSTRAINT "LabOrder_merchantId_fkey" FOREIGN KEY ("merchantId") REFERENCES "LabMerchant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "LabOrder" ADD CONSTRAINT "LabOrder_customerId_fkey" FOREIGN KEY ("customerId") REFERENCES "LabCustomer"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "LabWebhookEvent" ADD CONSTRAINT "LabWebhookEvent_merchantId_fkey" FOREIGN KEY ("merchantId") REFERENCES "LabMerchant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "LabWebhookEvent" ADD CONSTRAINT "LabWebhookEvent_orderId_fkey" FOREIGN KEY ("orderId") REFERENCES "LabOrder"("id") ON DELETE SET NULL ON UPDATE CASCADE;
