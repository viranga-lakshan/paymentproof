import { describe, expect, it } from 'vitest';
import { discoverLoginFlow } from '../src/modules/deep-scan-requests/login-flow-discovery';
import { startLabSite } from './helpers';

describe('generic login-flow discovery (works for any site by capturing what its own login form actually does)', () => {
  it('logs in through an SPA-style fetch() login form and derives path, field names and a nested token path', async () => {
    const site = await startLabSite((req, res) => {
      const url = req.url ?? '/';
      if (url === '/login') {
        res.writeHead(200, { 'content-type': 'text/html' }).end(`
          <html><body>
            <form id="f">
              <input type="email" name="user_email" />
              <input type="password" name="user_password" />
              <button type="submit">Log in</button>
            </form>
            <script>
              document.getElementById('f').addEventListener('submit', async (e) => {
                e.preventDefault();
                const email = document.querySelector('input[type=email]').value;
                const password = document.querySelector('input[type=password]').value;
                await fetch('/api/auth/login', {
                  method: 'POST',
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify({ user_email: email, user_password: password, client_id: 'web' }),
                });
              });
            </script>
          </body></html>
        `);
        return;
      }
      if (url === '/api/auth/login' && req.method === 'POST') {
        let raw = '';
        req.on('data', (c) => (raw += c));
        req.on('end', () => {
          const parsed = JSON.parse(raw) as Record<string, unknown>;
          if (parsed.user_email !== 'tester@example.test' || parsed.user_password !== 'correct-horse-9!') return res.writeHead(401).end();
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ data: { accessToken: 'captured-jwt-zzz111' } }));
        });
        return;
      }
      res.writeHead(404).end();
    });

    try {
      const result = await discoverLoginFlow({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        email: 'tester@example.test',
        password: 'correct-horse-9!',
        allowPrivateNetworks: true,
      });
      expect(result.success).toBe(true);
      expect(result.loginPath).toBe('/api/auth/login');
      expect(result.loginEmailField).toBe('user_email');
      expect(result.loginPasswordField).toBe('user_password');
      expect(result.loginTokenJsonPath).toBe('data.accessToken');
      expect(result.cookieBased).toBeFalsy();
    } finally {
      await site.close();
    }
  }, 30_000);

  it('detects a form-urlencoded, cookie-based login flow', async () => {
    const site = await startLabSite((req, res) => {
      const url = req.url ?? '/';
      if (url === '/login' && req.method !== 'POST') {
        res.writeHead(200, { 'content-type': 'text/html' }).end(`
          <html><body>
            <form method="POST" action="/login">
              <input type="email" name="email" />
              <input type="password" name="password" />
              <button type="submit">Log in</button>
            </form>
          </body></html>
        `);
        return;
      }
      if (url === '/login' && req.method === 'POST') {
        let raw = '';
        req.on('data', (c) => (raw += c));
        req.on('end', () => {
          res.writeHead(200, { 'content-type': 'text/html', 'set-cookie': 'session=cookie-session-value; HttpOnly' }).end('<html><body>Welcome</body></html>');
        });
        return;
      }
      res.writeHead(404).end();
    });

    try {
      const result = await discoverLoginFlow({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        email: 'tester@example.test',
        password: 'correct-horse-9!',
        allowPrivateNetworks: true,
      });
      expect(result.success).toBe(true);
      expect(result.loginPath).toBe('/login');
      expect(result.loginEmailField).toBe('email');
      expect(result.loginPasswordField).toBe('password');
      expect(result.cookieBased).toBe(true);
    } finally {
      await site.close();
    }
  }, 30_000);

  it('refuses to treat a checkout-named path as a login endpoint and fails safely instead of submitting there', async () => {
    const site = await startLabSite((req, res) => {
      const url = req.url ?? '/';
      if (url === '/checkout/login') {
        res.writeHead(200, { 'content-type': 'text/html' }).end(`
          <html><body>
            <form method="POST" action="/checkout/login">
              <input type="email" name="email" />
              <input type="password" name="password" />
            </form>
          </body></html>
        `);
        return;
      }
      res.writeHead(404).end();
    });

    try {
      const result = await discoverLoginFlow({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        email: 'tester@example.test',
        password: 'correct-horse-9!',
        allowPrivateNetworks: true,
        loginPageHint: '/checkout/login',
      });
      expect(result.success).toBe(false);
    } finally {
      await site.close();
    }
  }, 30_000);

  it('fails cleanly, listing the pages it tried, when no login form can be found', async () => {
    const site = await startLabSite((_req, res) => res.writeHead(404).end());
    try {
      const result = await discoverLoginFlow({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        email: 'tester@example.test',
        password: 'correct-horse-9!',
        allowPrivateNetworks: true,
        timeoutMs: 8_000,
      });
      expect(result.success).toBe(false);
      expect(result.triedPages?.length).toBeGreaterThan(0);
    } finally {
      await site.close();
    }
  }, 30_000);
});
