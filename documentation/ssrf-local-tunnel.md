# Local SSRF Callback Receiver & Cloudflare Quick Tunnel Guide

You do **not** need a domain, VPS, or paid hosting to run authorized SSRF Callback Verification during local development.

## 1. How It Works

- PaymentProof starts an isolated local HTTP callback receiver on `127.0.0.1:${SSRF_CALLBACK_PORT}` (default `4010`) when `npm run dev:api` runs.
- That local port exposes **only** `/api/v1/ssrf-callback/:token` and `/health` — your main API (`4000`) and dashboard (`3000`) are **not** exposed through the tunnel.
- Tokens are cryptographically random, single-use (replay-protected), HMAC-hashed when `SSRF_CALLBACK_SECRET` is set, and automatically expire after `SSRF_CALLBACK_TOKEN_TTL` seconds (default `900`).

## 2. Install `cloudflared`

- **Windows (winget):**
  ```powershell
  winget install --id Cloudflare.cloudflared
  ```
- **macOS (Homebrew):**
  ```bash
  brew install cloudflared
  ```
- **Linux (Debian/Ubuntu):**
  Follow Cloudflare's official package repository or download the `cloudflared` binary from `https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/`.

## 3. Start a Temporary Cloudflare Quick Tunnel

In a separate terminal, expose **only** the isolated callback receiver port (`4010`):

```powershell
cloudflared tunnel --url http://127.0.0.1:4010
```

`cloudflared` will print a temporary HTTPS URL such as:
`https://random-words-here.trycloudflare.com`

## 4. Configure `.env` and Restart the API

Add the tunnel URL (ending with `/api/v1/ssrf-callback`) to your local `.env`:

```env
SSRF_CALLBACK_BASE_URL=https://random-words-here.trycloudflare.com/api/v1/ssrf-callback
SSRF_CALLBACK_PORT=4010
SSRF_CALLBACK_TOKEN_TTL=900
SSRF_CALLBACK_SECRET=replace-with-random-32-byte-secret
```

Restart `npm run dev:api`. The SSRF module status in `/admin/deep-scans` will switch from `CONFIGURATION MISSING` to `READY`.

## 5. Module Status Meanings

- `CONFIGURATION_MISSING`: `SSRF_CALLBACK_BASE_URL` is not configured.
- `READY`: Valid HTTPS callback base URL is configured.
- `RUNNING`: Probes are currently executing.
- `COMPLETED`: A valid, unexpired single-use callback token was received and confirmed (`SSRF_CALLBACK_CONFIRMED`).
- `NOT_VERIFIED`: Probes ran within scope, but no matching callback was received (never falsely reported as passed).
- `ERROR`: Callback URL validation failed or probe execution errored.
