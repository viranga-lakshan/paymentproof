# Deployment configuration checklist

This checklist prepares the existing Docker Compose deployment. It does not deploy the application or validate the configuration. Do not place provider secrets, database passwords, or encryption keys in source control or chat.

## 1. Required application environment

Copy `.env.example` to `.env` on the deployment host and configure:

- `NODE_ENV=production`
- `APP_ORIGIN=https://<your-dashboard-domain>`
- `SESSION_SECRET`: 32 random bytes encoded as Base64.
- `DATA_ENCRYPTION_KEY`: a separate 32 random bytes encoded as Base64.
- `PG_USER`, `PG_PASSWORD`: PostgreSQL application credentials.
- `REDIS_PASSWORD`: a strong Redis password.
- `ALLOW_LOCAL_LAB=false`
- `TRUST_PROXY_HOPS`: set to the actual trusted proxy hop count for the deployment (the supplied Compose file currently sets this to 2).

Generate independent application keys on the server with:

```bash
openssl rand -base64 32
openssl rand -base64 32
```

Keep the two generated values separate. Back them up securely; changing either key can invalidate sessions or make encrypted integration credentials unreadable.

## 2. Public callback and database metadata configuration

- `SSRF_CALLBACK_BASE_URL=https://<public-api-domain>/api/v1/ssrf-callback`
  - Must be publicly reachable over HTTPS.
  - The route must be reachable from the internet so an assessed website can call it.
  - Do not point it at a private, loopback, link-local, or metadata address.
- `DB_METADATA_ALLOWED_HOSTS=<db-hostname>:5432`
  - Use exact comma-separated `hostname:port` entries only.
  - Add only database servers explicitly approved by the platform operator.
  - The customer must provide a dedicated least-privilege PostgreSQL login with TLS and read-only access.

## 3. Optional payment provider sandboxes

Leave these variables empty if the corresponding sandbox is not enabled.

### Stripe test mode

- `STRIPE_SECRET_KEY=sk_test_...`
- `STRIPE_WEBHOOK_SECRET=whsec_...`
- Configure the Stripe test-mode webhook destination as:
  `https://<public-api-domain>/api/v1/payment-lab/webhooks/stripe`
- Subscribe to `checkout.session.completed` and `checkout.session.async_payment_succeeded`.

The application rejects non-test Stripe secret keys. Never configure a live `sk_live_` key.

### PayHere sandbox

- `PAYHERE_MERCHANT_ID=<sandbox-merchant-id>`
- `PAYHERE_MERCHANT_SECRET=<sandbox-merchant-secret>`
- `PAYHERE_NOTIFY_URL=https://<public-api-domain>/api/v1/payment-lab/webhooks/payhere`

Use PayHere's sandbox merchant credentials only. The checkout adapter is hard-coded to the PayHere sandbox endpoint.

## 4. Network, TLS and reverse proxy

1. Point the dashboard and API DNS names to the deployment host.
2. Install valid TLS certificates at the paths mounted by `docker-compose.yml` under `infrastructure/nginx/certs`.
3. Review `infrastructure/nginx/nginx.conf` and confirm it proxies dashboard/API paths correctly, including both public callback routes.
4. Keep PostgreSQL and Redis on the internal Docker network; do not publish their ports to the internet.
5. Restrict outbound traffic from the API container to the required target hosts and provider endpoints. Keep the scanner's existing host/scope restrictions enabled.

## 5. Database and release procedure

1. Take a restorable PostgreSQL backup before a release.
2. Review every new Prisma migration in `packages/database/prisma/migrations`.
3. Confirm the production database URL and credentials are correct.
4. Apply migrations through the repository's deployment procedure. The supplied Compose stack has a one-shot `migrate` service; understand that `docker compose up` may apply migrations automatically before the API starts.
5. Deploy the API and dashboard containers.
6. Confirm the health endpoints respond:
   - `/health/live`
   - `/health/ready`
7. Confirm API logs show a successful startup and that the deep-scan worker is polling. The worker currently runs inside the API process; it is not a separate Compose service.

Do not treat a successful health response as proof that payment webhooks, external callbacks, database metadata review, or scanner egress are configured correctly.

## 6. Validation still required before production use

The current feature branch has not been build-, typecheck-, migration-, or test-validated. Before enabling active assessments or sandbox checkouts, schedule a controlled staging validation that covers:

- dependency install, Prisma client generation and migration deployment;
- API/dashboard build and TypeScript checks;
- automated unit/integration tests;
- webhook signature verification and duplicate-event handling using provider sandboxes;
- callback reachability from an externally controlled staging target;
- API authorization checks using synthetic two-tenant test identities;
- database metadata review using a dedicated read-only test database;
- tenant isolation, audit logging, rate limits, backup/restore and reverse-proxy configuration.

Do not perform active checks against a live customer website unless the exact host, module, and time window have been approved by its owner. Do not use real payment credentials or real customer orders in this lab.
