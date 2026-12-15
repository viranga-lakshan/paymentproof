# Installation, configuration & local development

## Requirements

| Tool | Version | Notes |
|---|---|---|
| Node.js | ≥ 20.19 | Tested on 20.19.5 (Windows 11) |
| npm | ≥ 10 | Workspaces; `save-exact=true` pins versions, lockfile committed |
| PostgreSQL | 17 | **No install needed locally.** `npm run db:start` runs the `embedded-postgres` binaries. Any PostgreSQL ≥ 14 also works through `DATABASE_URL`. |
| Docker | optional | Only for the production-style Compose stack |

## 1. Install

```bash
git clone <repo> paymentproof && cd paymentproof
npm install
```

## 2. Configure `.env`

```bash
cp .env.example .env
```

| Variable | Purpose |
|---|---|
| `PG_PORT`, `PG_USER`, `PG_PASSWORD` | Embedded PostgreSQL settings (local only) |
| `DATABASE_URL` | Main database connection string |
| `TEST_DATABASE_URL` | Separate database used by integration tests (it is truncated on each run) |
| `SESSION_SECRET` | 32-byte base64. Signs CSRF tokens and keys IP hashing |
| `DATA_ENCRYPTION_KEY` | 32-byte base64. AES-256-GCM key for MFA seeds and integration secrets |
| `APP_ORIGIN` | Dashboard origin, used for CSRF Origin checks (`http://localhost:3000`) |
| `SESSION_TTL_HOURS` / `SESSION_IDLE_MINUTES` | Absolute and idle session lifetime (defaults 12 h and 120 min) |
| `REQUIRE_MFA_FOR_PRIVILEGED` | Gate approvals and team management behind MFA (default `true`) |
| `TRUST_PROXY_HOPS` | Number of reverse proxies in front of the API (0 locally, 2 behind Nginx + dashboard) |
| `ALLOW_LOCAL_LAB` / `LAB_ALLOWED_HOSTS` | Enables `LOCAL_LAB` targets on loopback/private hosts. **The API refuses to boot with lab mode on when `NODE_ENV=production`.** |
| `VERIFICATION_VALIDITY_DAYS` | How long a domain verification stays valid (default 90) |
| `API_INTERNAL_URL` | Where the dashboard proxies `/api/*` |

Generate each secret separately, and use different values per environment:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
```

## 3. Database

```bash
npm run db:start      # keep running; data in .data/postgres; creates paymentproof + paymentproof_test
npm run db:migrate    # first run: applies migrations and generates the Prisma client
npm run db:seed       # idempotent reference data
```

When the schema changes, run `npm run db:migrate` again (it prompts for a migration name). For CI and production, run `npm run db:deploy`.

## 4. Run the services

```bash
npm run dev:api        # http://127.0.0.1:4000  (tsx watch)
npm run dev:dashboard  # http://localhost:3000  (Next.js dev)
```

Health checks: `GET /health/live` and `GET /health/ready` (the second also checks the database).

## 5. First use

1. Open http://localhost:3000 → **Create an account** → name your organization.
2. **Settings → Multi-factor authentication.** Scan the QR code and confirm a code. This is required for approvals.
3. **Targets → Add target.** For a local lab site choose the *Local lab* environment with `http://127.0.0.1:<port>` or `http://localhost:<port>`.
4. **Start verification.** Publish the DNS TXT record, or serve the shown value at `/.well-known/paymentproof-verification.txt`, then click **Check now**.
5. **Approve** for passive (or deep) testing, then **New assessment** → approve → **Start**.

## 6. Tests

```bash
npm test -w @paymentproof/security-utils
npm test -w @paymentproof/api           # requires db:start (uses TEST_DATABASE_URL)
npm run typecheck
npx playwright install chromium         # once
npm run test:e2e                        # requires dev:api + dev:dashboard running
E2E_SCREENSHOT_DIR=./tests/e2e/.screenshots npm run test:e2e   # also saves screenshots
```

## 7. Production builds

```bash
npm run db:generate
npm run build                          # API bundle (apps/api/dist) + Next.js standalone build
node apps/api/dist/server.js           # needs env vars; NODE_ENV=production
```

## 8. Docker / Ubuntu VPS deployment

> The Compose stack, Dockerfiles and Nginx config are provided. They have **not** been executed in the development environment used so far (Docker was intentionally not used). Treat them as reviewed but unverified until Phase 9.

```bash
# Ubuntu 24.04 VPS
sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2
git clone <repo> /opt/paymentproof && cd /opt/paymentproof
cp .env.example .env   # NODE_ENV=production, ALLOW_LOCAL_LAB=false, strong secrets, REDIS_PASSWORD, APP_ORIGIN=https://your-domain
mkdir -p infrastructure/nginx/certs   # fullchain.pem + privkey.pem (e.g. from certbot)
docker compose up -d --build
docker compose logs -f api
```

Topology: Nginx (TLS, edge rate limits) → dashboard → API → PostgreSQL/Redis on an internal-only network. Only the API and Nginx join the egress network.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `403 CSRF_ORIGIN_MISMATCH` | Open the dashboard at the exact `APP_ORIGIN` (`localhost` ≠ `127.0.0.1`). |
| `Invalid environment configuration` on API start | A secret is missing or not 32 bytes base64; the message names the variable. |
| `MFA_REQUIRED` when approving | Enable MFA in Settings. Approvals, deep testing and team changes are privileged. |
| `LAB_HOST_NOT_ALLOWED` | Lab targets must use a host in `LAB_ALLOWED_HOSTS`, and `ALLOW_LOCAL_LAB=true` must be set. |
| Verification: "Request blocked by network policy" | The host resolved to a private or metadata address (public targets), or redirected outside the exact host. |
| `prisma` / `tsx` "not recognized" | Run scripts through `npm run …`. The wrappers add the hoisted `node_modules/.bin` to `PATH`. |
| Embedded Postgres won't start | Another process is using `PG_PORT`, or `.data/postgres` is from a different major version. Stop the other process or delete `.data/postgres` (destroys local data). |
| Playwright "Executable doesn't exist" | `npx playwright install chromium` |
