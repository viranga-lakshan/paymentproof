import { describe, expect, it } from 'vitest';
import { classifyProductionRequest } from '../src/modules/deep-scan-requests/production-safety-guard';

describe('ProductionSafetyGuard — Phase 8 purposes', () => {
  it('stored_xss_probe allows a content-write path but blocks payment/account-destroying paths', () => {
    expect(classifyProductionRequest('/profile/update', 'POST', { purpose: 'stored_xss_probe' }).allowed).toBe(true);
    expect(classifyProductionRequest('/reviews', 'POST', { purpose: 'stored_xss_probe' }).allowed).toBe(true);
    expect(classifyProductionRequest('/checkout/pay', 'POST', { purpose: 'stored_xss_probe' }).allowed).toBe(false);
    expect(classifyProductionRequest('/account/delete', 'POST', { purpose: 'stored_xss_probe' }).allowed).toBe(false);
    expect(classifyProductionRequest('/auth/reset-password', 'POST', { purpose: 'stored_xss_probe' }).allowed).toBe(false);
  });

  it('sqli_post_probe allows a search/query path but blocks payment paths', () => {
    expect(classifyProductionRequest('/api/search', 'POST', { purpose: 'sqli_post_probe' }).allowed).toBe(true);
    expect(classifyProductionRequest('/payment/capture', 'POST', { purpose: 'sqli_post_probe' }).allowed).toBe(false);
  });

  it('authorized_refund_abuse_test allows only a refund/return/RMA path and blocks checkout/charge/capture', () => {
    const ok = classifyProductionRequest('/refunds', 'POST', { purpose: 'authorized_refund_abuse_test' });
    expect(ok.allowed).toBe(true);
    expect(ok.classification).toBe('AUTHORIZED_ACTIVE_MUTATION');
    expect(classifyProductionRequest('/returns/create', 'POST', { purpose: 'authorized_refund_abuse_test' }).allowed).toBe(true);
    expect(classifyProductionRequest('/payment/capture', 'POST', { purpose: 'authorized_refund_abuse_test' }).allowed).toBe(false);
    expect(classifyProductionRequest('/checkout', 'POST', { purpose: 'authorized_refund_abuse_test' }).allowed).toBe(false);
    // A non-refund path is also not allowed under this purpose.
    expect(classifyProductionRequest('/account/update', 'POST', { purpose: 'authorized_refund_abuse_test' }).allowed).toBe(false);
  });

  it('authorized_workflow_bypass_test allows an intermediate step but hard-blocks money-movement', () => {
    const ok = classifyProductionRequest('/checkout/review', 'POST', { purpose: 'authorized_workflow_bypass_test' });
    expect(ok.allowed).toBe(true);
    expect(ok.classification).toBe('AUTHORIZED_ACTIVE_MUTATION');
    expect(classifyProductionRequest('/order/confirm-shipping', 'PUT', { purpose: 'authorized_workflow_bypass_test' }).allowed).toBe(true);
    expect(classifyProductionRequest('/payment/charge', 'POST', { purpose: 'authorized_workflow_bypass_test' }).allowed).toBe(false);
    expect(classifyProductionRequest('/refund', 'POST', { purpose: 'authorized_workflow_bypass_test' }).allowed).toBe(false);
    expect(classifyProductionRequest('/webhooks/stripe', 'POST', { purpose: 'authorized_workflow_bypass_test' }).allowed).toBe(false);
  });

  it('new purposes still block GET-less unsupported methods and unknown purposes default closed', () => {
    expect(classifyProductionRequest('/anything', 'POST', {}).allowed).toBe(false);
    expect(classifyProductionRequest('/anything', 'DELETE', { purpose: 'stored_xss_probe' }).allowed).toBe(false);
  });
});
