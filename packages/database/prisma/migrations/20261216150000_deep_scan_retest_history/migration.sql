ALTER TABLE "DeepScanRun"
  ADD COLUMN "retestOfRunId" UUID;

ALTER TABLE "DeepScanRun"
  ADD CONSTRAINT "DeepScanRun_retestOfRunId_fkey"
  FOREIGN KEY ("retestOfRunId") REFERENCES "DeepScanRun"("id")
  ON DELETE SET NULL ON UPDATE CASCADE;

CREATE INDEX "DeepScanRun_retestOfRunId_idx"
  ON "DeepScanRun"("retestOfRunId");
