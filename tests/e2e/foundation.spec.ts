import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { expect, test, type Page } from '@playwright/test';
import { generateTotp } from '../../packages/security-utils/src/totp';

const SHOTS = process.env.E2E_SCREENSHOT_DIR;
const shot = async (page: Page, name: string) => {
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage: true });
};

/**
 * Phase 1–2 acceptance flow: sign-up → organization → MFA → lab target →
 * HTTP-file ownership verification → approval → assessment → approval → start.
 */
test('foundation workflow', async ({ page }) => {
  // Local "lab website" that will serve the ownership token once we know it.
  let wellKnown = '';
  const site = http.createServer((req, res) => {
    if (req.url === '/.well-known/paymentproof-verification.txt' && wellKnown) {
      res.writeHead(200, { 'content-type': 'text/plain' });
      return res.end(`${wellKnown}\n`);
    }
    res.writeHead(404).end();
  });
  await new Promise<void>((r) => site.listen(0, '127.0.0.1', r));
  const siteUrl = `http://127.0.0.1:${(site.address() as AddressInfo).port}`;

  try {
    const email = `e2e-${Date.now()}@example.test`;

    // 1. Register → onboarding
    await page.goto('/register');
    await page.getByLabel('Full name').fill('Erin Example');
    await page.getByLabel('Work email').fill(email);
    await page.getByLabel('Password').fill('e2e-password-12345');
    await shot(page, '01-register');
    await page.getByRole('button', { name: 'Create account' }).click();
    await expect(page).toHaveURL(/\/onboarding/);

    // 2. Organization
    await page.getByLabel('Organization name').fill('E2E Security Ltd');
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page).toHaveURL(/\/overview/);
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
    await expect(page.getByText('Get started')).toBeVisible();
    await shot(page, '02-overview-empty');

    // 3. MFA enrolment (needed for approvals)
    await page.goto('/settings');
    await page.getByRole('button', { name: 'Set up authenticator app' }).click();
    const secret = (await page.locator('#mfa code').first().innerText()).replace(/\s+/g, '');
    await expect(page.getByAltText('QR code for your authenticator app')).toBeVisible();
    await shot(page, '03-mfa-setup');
    await page.getByLabel('Enter the 6-digit code to confirm').fill(generateTotp(secret));
    await page.getByRole('button', { name: 'Enable MFA' }).click();
    await expect(page.locator('#mfa').getByText('Enabled', { exact: true })).toBeVisible();

    // 4. Register a local-lab target
    await page.goto('/targets/new');
    await page.getByLabel('Website URL').fill(siteUrl);
    await page.getByLabel('Business name').fill('Lab Demo Store');
    await page.getByLabel('Testing environment').selectOption('LOCAL_LAB');
    await page.getByLabel('Payment provider').fill('Mock gateway');
    await page.getByLabel('Owner / authorizer name').fill('Erin Example');
    await page.getByLabel('Authorizer title').fill('Security Lead');
    await page.getByLabel('Assessment contact').fill('Erin Example');
    await page.getByLabel('Contact email').fill('erin@example.test');
    await page.getByRole('checkbox').check();
    await shot(page, '04-target-form');
    await page.getByRole('button', { name: 'Register target' }).click();
    await expect(page).toHaveURL(/\/targets\/[0-9a-f-]{36}$/);
    await expect(page.getByText('Pending verification')).toBeVisible();

    // 5. Ownership verification via well-known file
    await page.getByLabel('Verification method').selectOption('HTTP_FILE');
    await page.getByRole('button', { name: 'Start verification' }).click();
    const expected = (await page.locator('code').filter({ hasText: 'paymentproof-verification=' }).innerText()).trim();
    await shot(page, '05-verification-instructions');
    await page.getByRole('button', { name: 'Check now' }).click();
    await expect(page.getByText('Verification not yet successful')).toBeVisible();
    wellKnown = expected;
    await page.getByRole('button', { name: 'Check now' }).click();
    await expect(page.getByText('Ownership verified', { exact: true })).toBeVisible();

    // 6. Approve for passive scanning
    await page.getByLabel('Attestation statement').fill('The owner authorizes PaymentProof passive testing of this lab website.');
    await page.getByRole('button', { name: 'Approve', exact: true }).click();
    await expect(page.getByText('Approved · passive').first()).toBeVisible();
    await shot(page, '06-target-approved');

    // 7. Create, approve and start an assessment
    await page.getByRole('link', { name: 'New assessment' }).click();
    await expect(page).toHaveURL(/\/assessments\/new/);
    await page.getByLabel('Assessment name').fill('Lab passive baseline');
    await shot(page, '07-assessment-form');
    await page.getByRole('button', { name: 'Submit for approval' }).click();
    await expect(page).toHaveURL(/\/assessments\/[0-9a-f-]{36}$/);
    await expect(page.getByText('Pending approval').first()).toBeVisible();
    await page.getByLabel('Approval statement').fill('Scope, methods and window reviewed and approved.');
    await page.getByRole('button', { name: 'Approve assessment' }).click();
    await expect(page.getByText('Authorization record')).toBeVisible();
    await page.getByRole('button', { name: 'Start' }).click();
    await expect(page.getByText('Running').first()).toBeVisible();
    await expect(page.getByText('Jobs queued')).toBeVisible();
    await shot(page, '08-assessment-running');

    // 8. Dashboard reflects real data
    await page.goto('/overview');
    const card = (label: string) => page.locator('div', { has: page.getByText(label, { exact: true }) }).locator('p.tabular').first();
    await expect(card('Registered targets')).toHaveText('1');
    await expect(card('Verified domains')).toHaveText('1');
    await expect(card('Active assessments')).toHaveText('1');
    await shot(page, '09-overview-populated');

    // 9. Audit trail
    await page.goto('/audit-logs');
    await expect(page.getByText('assessment.started')).toBeVisible();
    await expect(page.getByText('target.verification.succeeded')).toBeVisible();
    await shot(page, '10-audit-log');

    // 10. Light theme renders
    await page.getByRole('button', { name: /Switch to light theme/ }).click();
    await page.goto('/targets');
    await expect(page.getByRole('link', { name: '127.0.0.1' })).toBeVisible();
    await shot(page, '11-targets-light');
  } finally {
    await new Promise<void>((r) => site.close(() => r()));
  }
});
