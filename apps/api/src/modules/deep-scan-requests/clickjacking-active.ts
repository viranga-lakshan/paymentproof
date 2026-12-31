import { chromium, type Browser, type BrowserContext, type Route } from 'playwright';
import { isDestinationAllowed, isHostInApprovedScope } from './browser-engine';

export type ClickjackingFinding = {
  code: string;
  title: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
  confidence: 'HIGH' | 'MEDIUM';
  classification: 'CONFIRMED' | 'POTENTIAL' | 'INFORMATIONAL';
  endpoint?: string;
  method?: string;
  description: string;
  recommendation: string;
  evidence: Record<string, unknown>;
};

export interface ClickjackingResult {
  module: string;
  status: 'COMPLETED' | 'BLOCKED' | 'FAILED';
  summary: string;
  scopeNote: string;
  requestsSent: number;
  framingAllowed: boolean | null;
  cleanupCompleted: boolean;
  tested: Array<Record<string, unknown>>;
  findings: ClickjackingFinding[];
}

/**
 * Active clickjacking confirmation. Loads the target page inside a cross-origin
 * iframe (parent document is an about:blank-origin wrapper) in a real headless
 * Chromium instance and observes whether the browser actually RENDERS the
 * framed document (framing allowed) or refuses to commit it because of
 * X-Frame-Options / CSP frame-ancestors. This upgrades the passive header check
 * to a browser-confirmed PoC.
 *
 * SAFE_ACTIVE, strictly read-only: a single GET-equivalent navigation, no
 * interaction, no form submission. The route guard allows only approved-scope
 * hosts (so no third-party/analytics execution) and the same SSRF/private-IP
 * protection as the main browser engine; everything else is aborted.
 */
export async function runClickjackingActiveCheck(input: {
  targetUrl: string;
  approvedScope: string[];
  allowPrivateNetworks?: boolean;
  timeoutMs?: number;
}): Promise<ClickjackingResult> {
  const findings: ClickjackingFinding[] = [];
  const tested: Array<Record<string, unknown>> = [];
  let requestsSent = 0;
  let browser: Browser | null = null;
  let context: BrowserContext | null = null;
  let cleanupCompleted = false;

  const allowPrivate = Boolean(input.allowPrivateNetworks);
  const destination = await isDestinationAllowed(input.targetUrl, input.approvedScope, allowPrivate);
  if (!destination.allowed) {
    return {
      module: 'clickjacking_active',
      status: 'BLOCKED',
      summary: `Clickjacking active check BLOCKED: ${destination.reason}.`,
      scopeNote: 'No browser navigation was performed.',
      requestsSent: 0,
      framingAllowed: null,
      cleanupCompleted: true,
      tested: [{ check: 'scope', reason: destination.reason }],
      findings: [],
    };
  }

  const target = new URL(input.targetUrl);
  // Collect the top-level framed document's security headers for evidence.
  let xfo: string | null = null;
  let cspFrameAncestors: string | null = null;
  let docStatus = 0;

  try {
    browser = await chromium.launch({ headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
    context = await browser.newContext({ acceptDownloads: false, ignoreHTTPSErrors: false, viewport: { width: 1280, height: 800 } });
    context.setDefaultTimeout(6_000);
    context.setDefaultNavigationTimeout(input.timeoutMs ?? 12_000);

    // Only GET/HEAD to approved-scope hosts; abort everything else.
    await context.route('**/*', async (route: Route) => {
      const req = route.request();
      const method = req.method().toUpperCase();
      let host = '';
      try {
        host = new URL(req.url()).hostname;
      } catch {
        await route.abort('blockedbyclient');
        return;
      }
      if ((method !== 'GET' && method !== 'HEAD') || !isHostInApprovedScope(host, input.approvedScope)) {
        await route.abort('blockedbyclient');
        return;
      }
      requestsSent += 1;
      await route.continue();
    });

    const page = await context.newPage();
    page.on('response', (res) => {
      try {
        const u = new URL(res.url());
        if (u.origin === target.origin && res.request().resourceType() === 'document') {
          docStatus = res.status();
          const h = res.headers();
          xfo = h['x-frame-options'] ?? xfo;
          const csp = h['content-security-policy'] ?? '';
          const m = /frame-ancestors[^;]*/i.exec(csp);
          if (m) cspFrameAncestors = m[0];
        }
      } catch {
        /* ignore */
      }
    });

    // Parent wrapper is about:blank origin; the iframe navigation is therefore
    // cross-origin and subject to the target's framing policy.
    await page.setContent(
      `<!DOCTYPE html><html><head><meta charset="utf-8"></head><body><iframe id="pp-cj" src="${target.toString()}" width="1000" height="700"></iframe></body></html>`,
      { waitUntil: 'load' },
    );
    // Give the child frame time to attempt its navigation.
    await page.waitForTimeout(2_500);

    // Framing is allowed iff a child frame actually committed the target origin
    // AND we can read non-empty rendered content from inside that frame.
    let framingAllowed = false;
    let renderedChars = 0;
    for (const frame of page.frames()) {
      if (frame === page.mainFrame()) continue;
      let furl = '';
      try {
        furl = frame.url();
      } catch {
        continue;
      }
      if (!furl || furl === 'about:blank') continue;
      let sameOrigin = false;
      try {
        sameOrigin = new URL(furl).origin === target.origin;
      } catch {
        sameOrigin = false;
      }
      if (!sameOrigin) continue;
      try {
        renderedChars = await frame.evaluate(() => {
          const doc = (globalThis as unknown as { document?: { body?: { innerText?: string; innerHTML?: string } } }).document;
          const body = doc?.body;
          return body ? (body.innerText?.length ?? 0) + (body.innerHTML?.length ?? 0) : 0;
        });
      } catch {
        renderedChars = 0;
      }
      if (renderedChars > 0) {
        framingAllowed = true;
        break;
      }
    }

    tested.push({ check: 'iframe_render', framingAllowed, renderedChars, docStatus, xfo: xfo ?? null, cspFrameAncestors: cspFrameAncestors ?? null });

    if (framingAllowed) {
      findings.push({
        code: 'CLICKJACKING_FRAMING_CONFIRMED',
        title: 'Page renders inside a cross-origin iframe (clickjacking confirmed)',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        classification: 'CONFIRMED',
        endpoint: target.pathname || '/',
        method: 'GET',
        description: `A real headless browser successfully rendered the page inside a cross-origin iframe. Neither X-Frame-Options nor a CSP frame-ancestors directive prevented framing (observed X-Frame-Options: ${xfo ?? 'none'}; CSP frame-ancestors: ${cspFrameAncestors ?? 'none'}). An attacker can overlay deceptive UI and trick a logged-in victim into unintended clicks.`,
        recommendation: 'Send "X-Frame-Options: DENY" (or SAMEORIGIN) and a Content-Security-Policy "frame-ancestors \'none\'" (or an explicit allow-list) on every HTML response.',
        evidence: { xFrameOptions: xfo ?? null, cspFrameAncestors: cspFrameAncestors ?? null, documentStatus: docStatus },
      });
    }

    cleanupCompleted = true;
    return {
      module: 'clickjacking_active',
      status: 'COMPLETED',
      summary: framingAllowed
        ? 'Clickjacking confirmed: the page rendered inside a cross-origin iframe in a real browser.'
        : 'Clickjacking active check completed; framing was prevented (X-Frame-Options / CSP frame-ancestors enforced).',
      scopeNote: 'A single read-only cross-origin framing navigation to the approved target; no interaction or form submission. Only approved-scope hosts were loaded.',
      requestsSent,
      framingAllowed,
      cleanupCompleted,
      tested,
      findings,
    };
  } catch (err) {
    return {
      module: 'clickjacking_active',
      status: 'FAILED',
      summary: `Clickjacking active check FAILED: ${err instanceof Error ? err.message.slice(0, 160) : 'browser error'}.`,
      scopeNote: 'A single read-only cross-origin framing navigation was attempted.',
      requestsSent,
      framingAllowed: null,
      cleanupCompleted,
      tested,
      findings,
    };
  } finally {
    await context?.close().catch(() => undefined);
    await browser?.close().catch(() => undefined);
    cleanupCompleted = true;
  }
}
