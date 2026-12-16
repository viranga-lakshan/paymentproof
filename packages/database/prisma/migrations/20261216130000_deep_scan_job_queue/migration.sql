ALTER TABLE "DeepScanRun"
  ALTER COLUMN "status" SET DEFAULT 'QUEUED',
  ADD COLUMN "leaseExpiresAt" TIMESTAMPTZ(3),
  ADD COLUMN "leaseToken" UUID;

-- A request can have only one queued/running scan at a time, including
-- concurrent API requests and multiple API worker processes.
CREATE UNIQUE INDEX "DeepScanRun_one_active_per_request_key"
ON "DeepScanRun"("requestId")
WHERE "status" IN ('QUEUED', 'RUNNING');

CREATE INDEX "DeepScanRun_queue_claim_idx"
ON "DeepScanRun"("status", "startedAt", "leaseExpiresAt");
