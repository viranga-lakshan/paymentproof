# Database

PostgreSQL 17 via Prisma 6 (`packages/database/prisma/schema.prisma`). All primary keys are UUIDs and all timestamps are `timestamptz(3)` in UTC. The initial migration is `prisma/migrations/*_init`.

## Model groups

| Group | Models | Notes |
|---|---|---|
| Identity | `User`, `Session` | Sessions store only `sha256(token)`. The MFA seed is AES-GCM encrypted. `mfaLastUsedStep` blocks TOTP replay. |
| Tenancy & RBAC | `Organization`, `OrganizationMember`, `Role`, `Permission`, `RolePermission` | Roles and permissions are seeded from `@paymentproof/shared-types`. Unique `(organizationId, userId)`. |
| Targets | `Target`, `DomainVerification`, `AuthorizationRecord` | Unique `(organizationId, domain, environment)`. The domain is stored as ASCII/punycode plus a display form. |
| Assessments | `Assessment`, `AssessmentScope`, `ScanJob`, `ScanResult` | `Assessment.authorizationRecordId` is unique (1:1). `ScanJob.dedupeKey` is unique. |
| Payment testing | `PaymentProvider`, `PaymentTest` | The provider registry is seeded with detection signatures (Phase 3 uses it). |
| Findings | `Vulnerability` (catalogue PP-001…PP-012), `Finding`, `Evidence`, `Report` | `Finding` separates severity, confidence, status and source (`PUBLIC_OBSERVATION` / `DEEP_TEST` / `RESEARCH_LAB`). `Evidence.sha256` + `previousHash` form a per-assessment hash chain. |
| Platform | `AuditLog`, `Notification`, `APIKey`, `Integration`, `Subscription` | `Subscription` has **no relation** to any payment-testing table, keeping customer billing separate. |

## Tenant isolation

Every tenant-owned table has `organizationId` (indexed, `ON DELETE CASCADE` from `Organization`). The API derives `organizationId` from the verified membership, never from request bodies. Lookups always combine `id` and `organizationId`.

## Indexes

Composite indexes match the dashboard queries:
* `Target(organizationId, status)`;
* `Assessment(organizationId, status)`;
* `Finding(organizationId, severity)` and `Finding(organizationId, status)`;
* `AuditLog(organizationId, createdAt)`;
* `Evidence(assessmentId, capturedAt)`.

## Commands

```bash
npm run db:migrate   # dev: create/apply migrations + generate client
npm run db:deploy    # CI/prod: apply committed migrations
npm run db:generate  # regenerate client only
npm run db:seed      # idempotent reference data
```
