-- A provider transaction must never be attached to two orders for one merchant.
-- NULL providerTxnId values remain allowed for unpaid orders.
CREATE UNIQUE INDEX "LabOrder_merchantId_providerTxnId_key"
ON "LabOrder"("merchantId", "providerTxnId");
