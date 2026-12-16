'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CreditCard } from 'lucide-react';
import * as React from 'react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { EmptyState, ErrorState, FormError, PageHeader } from '@/components/ui/feedback';
import { useSession } from '@/hooks/session';
import { api } from '@/lib/api';

type Mode = 'VULNERABLE_DEMO' | 'SECURE';
type Result = {
  testCode: string; name: string; status: 'PASSED' | 'FAILED' | 'SKIPPED';
  expectedResult: string; observedResult: string; severity?: string; evidence: Record<string, unknown>;
};
type Run = { mode: Mode; syntheticOnly: boolean; completedAt: string; summary: { total: number; passed: number; failed: number; skipped: number }; results: Result[] };

export default function PaymentSecurityLabPage() {
  const { org, can } = useSession();
  const qc = useQueryClient();
  const [returnedOrderId, setReturnedOrderId] = React.useState<string | null>(null);
  const [returnedPayment, setReturnedPayment] = React.useState<string | null>(null);
  React.useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    setReturnedOrderId(params.get('order'));
    setReturnedPayment(params.get('payment'));
  }, []);
  const [run, setRun] = React.useState<Run | null>(null);
  const [providerCheckout, setProviderCheckout] = React.useState<{ provider: string; checkoutUrl: string; fields?: Record<string, string> } | null>(null);
  const lab = useQuery({
    queryKey: ['payment-lab', org.id],
    queryFn: () => api<{ lab: { id: string; mode: Mode; syntheticOnly: boolean; orderCount: number; eventCount: number; testCodes: string[] } }>('/payment-lab'),
  });
  const returnedOrder = useQuery({
    queryKey: ['payment-lab-order', org.id, returnedOrderId],
    queryFn: () => api<{ order: { id: string; status: string; amountCents: number; currency: string; createdAt: string; fulfilledAt: string | null } }>(`/payment-lab/orders/${returnedOrderId}`),
    enabled: Boolean(returnedOrderId),
    refetchInterval: (query) => query.state.data?.order.status === 'PENDING' ? 2500 : false,
  });
  const execute = useMutation({
    mutationFn: () => api<{ run: Run }>('/payment-lab/run', { method: 'POST', body: { resetFixtures: true } }),
    onSuccess: ({ run: result }) => setRun(result),
  });
  const createProviderCheckout = useMutation({
    mutationFn: (provider: 'stripe' | 'payhere') => api<{ checkout: { provider: string; checkoutUrl: string; fields?: Record<string, string> } }>(`/payment-lab/providers/${provider}/checkout`, {
      method: 'POST',
      body: { amountCents: 1000, currency: provider === 'payhere' ? 'LKR' : 'USD' },
    }),
    onSuccess: ({ checkout }) => setProviderCheckout(checkout),
  });
  const changeMode = useMutation({
    mutationFn: (mode: Mode) => api<{ mode: Mode }>('/payment-lab/mode', { method: 'PATCH', body: { mode } }),
    onSuccess: async () => { setRun(null); await qc.invalidateQueries({ queryKey: ['payment-lab', org.id] }); },
  });
  const reset = useMutation({
    mutationFn: () => api<void>('/payment-lab/reset', { method: 'POST' }),
    onSuccess: async () => { setRun(null); await qc.invalidateQueries({ queryKey: ['payment-lab', org.id] }); },
  });
  const mode = lab.data?.lab.mode ?? 'SECURE';

  return (
    <>
      <PageHeader title="Payment Security Lab" description="Run synthetic payment-integrity scenarios and optional Stripe / PayHere sandbox checkout flows. Production payment credentials are not accepted by these adapters." />
      <Card className="mb-4 border-info/30">
        <CardContent className="flex items-start gap-3 pt-5">
          <Badge tone="info">Synthetic lab only</Badge>
          <p className="text-sm text-muted">All scenarios run against PaymentProof-owned fixture records. Vulnerable Demo deliberately reproduces insecure logic; Secure mode enforces signature, amount, event-idempotency and order-state checks. Never connect this lab to a real checkout.</p>
        </CardContent>
      </Card>
      {lab.isLoading ? <Card><CardContent className="py-8 text-sm text-muted">Loading payment lab…</CardContent></Card>
        : lab.isError ? <ErrorState error={lab.error} onRetry={() => lab.refetch()} />
        : !lab.data ? <EmptyState icon={CreditCard} title="Payment lab unavailable" description="Could not load the synthetic lab." />
        : <>
          <div className="grid gap-4 lg:grid-cols-[1fr_1fr]">
            <Card>
              <CardHeader><CardTitle>Lab configuration</CardTitle><CardDescription>Organization-scoped synthetic merchant fixture.</CardDescription></CardHeader>
              <CardContent className="space-y-3">
                <div className="flex items-center justify-between"><span className="text-sm text-muted">Current mode</span><Badge tone={mode === 'SECURE' ? 'ok' : 'warn'}>{mode === 'SECURE' ? 'Secure' : 'Vulnerable demo'}</Badge></div>
                <div className="grid grid-cols-2 gap-3 text-sm">
                  <div className="rounded-lg bg-surface-2 p-3"><p className="text-muted">Synthetic orders</p><p className="mt-1 text-xl font-semibold">{lab.data.lab.orderCount}</p></div>
                  <div className="rounded-lg bg-surface-2 p-3"><p className="text-muted">Mock events</p><p className="mt-1 text-xl font-semibold">{lab.data.lab.eventCount}</p></div>
                </div>
                <p className="text-xs text-muted">The demo mode intentionally fails selected security scenarios to demonstrate the impact of missing controls.</p>
                {can('labmerchant.manage') && <div className="flex flex-wrap gap-2">
                  <Button size="sm" variant={mode === 'SECURE' ? 'primary' : 'secondary'} loading={changeMode.isPending} onClick={() => changeMode.mutate('SECURE')}>Use secure mode</Button>
                  <Button size="sm" variant={mode === 'VULNERABLE_DEMO' ? 'primary' : 'secondary'} loading={changeMode.isPending} onClick={() => changeMode.mutate('VULNERABLE_DEMO')}>Use vulnerable demo</Button>
                  <Button size="sm" variant="ghost" loading={reset.isPending} onClick={() => reset.mutate()}>Reset fixtures</Button>
                </div>}
                <FormError error={changeMode.error ?? reset.error} />
              </CardContent>
            </Card>
            <Card>
              <CardHeader><CardTitle>Payment integrity assessment</CardTitle><CardDescription>Runs the PP-001…PP-012 synthetic scenario catalogue.</CardDescription></CardHeader>
              <CardContent className="space-y-3">
                <ul className="space-y-2 text-sm text-muted">
                  <li>• Client redirect cannot mark an order paid.</li>
                  <li>• Webhook signatures, amounts and currencies are verified.</li>
                  <li>• Duplicate events and reused transaction IDs are rejected.</li>
                  <li>• Invalid order transitions and unpaid fulfilment are blocked.</li>
                  <li>• Reconciliation checks paid orders against mock event history.</li>
                </ul>
                <Button onClick={() => execute.mutate()} loading={execute.isPending} disabled={!can('labmerchant.view')}>Run synthetic payment tests</Button>
                <FormError error={execute.error} />
              </CardContent>
            </Card>
          </div>
          {returnedOrderId && <Card className="mt-4">
            <CardHeader><CardTitle>Sandbox payment result</CardTitle><CardDescription>{returnedPayment === 'success' ? 'Returned from the provider checkout; waiting for the verified webhook if still pending.' : 'Returned from provider checkout.'}</CardDescription></CardHeader>
            <CardContent className="space-y-2 text-sm">
              <FormError error={returnedOrder.error} />
              {returnedOrder.data && <><p>Order: <span className="font-mono">{returnedOrder.data.order.id}</span></p><p>Status: <Badge tone={returnedOrder.data.order.status === 'PAID' || returnedOrder.data.order.status === 'FULFILLED' ? 'ok' : returnedOrder.data.order.status === 'PENDING' ? 'warn' : 'danger'}>{returnedOrder.data.order.status}</Badge></p><p>Amount: {(returnedOrder.data.order.amountCents / 100).toFixed(2)} {returnedOrder.data.order.currency}</p></>}
            </CardContent>
          </Card>}
          <Card className="mt-4">
            <CardHeader><CardTitle>Provider sandbox integrations</CardTitle><CardDescription>Optional external sandbox checkout. These buttons never use production credentials or charge real money.</CardDescription></CardHeader>
            <CardContent className="space-y-3">
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="secondary" loading={createProviderCheckout.isPending && createProviderCheckout.variables === 'stripe'} onClick={() => createProviderCheckout.mutate('stripe')}>Create Stripe test checkout · USD 10</Button>
                <Button size="sm" variant="secondary" loading={createProviderCheckout.isPending && createProviderCheckout.variables === 'payhere'} onClick={() => createProviderCheckout.mutate('payhere')}>Create PayHere sandbox checkout · LKR 10</Button>
              </div>
              <FormError error={createProviderCheckout.error} />
              {providerCheckout?.provider === 'STRIPE_SANDBOX' && <a className="text-sm font-medium text-accent underline" href={providerCheckout.checkoutUrl}>Continue to Stripe test checkout</a>}
              {providerCheckout?.provider === 'PAYHERE_SANDBOX' && providerCheckout.fields && (
                <form action={providerCheckout.checkoutUrl} method="POST" className="space-y-2">
                  {Object.entries(providerCheckout.fields).map(([key, value]) => <input key={key} type="hidden" name={key} value={value} />)}
                  <Button size="sm" type="submit">Continue to PayHere sandbox checkout</Button>
                </form>
              )}
              <p className="text-xs text-muted">Webhook callbacks are signature-verified and settle only the matching synthetic lab order. Configure sandbox-only secrets in deployment environment variables; never paste credentials into the dashboard or source code.</p>
            </CardContent>
          </Card>
          {run && <Card className="mt-4">
            <CardHeader>
              <div className="flex w-full flex-wrap items-center justify-between gap-2">
                <div><CardTitle>Latest run · {run.mode === 'SECURE' ? 'Secure mode' : 'Vulnerable demo'}</CardTitle><CardDescription>{new Date(run.completedAt).toLocaleString()}</CardDescription></div>
                <Badge tone={run.summary.failed ? 'danger' : 'ok'}>{run.summary.failed} failed</Badge>
              </div>
            </CardHeader>
            <CardContent>
              <div className="mb-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
                {([['Total', run.summary.total], ['Passed', run.summary.passed], ['Failed', run.summary.failed], ['Skipped', run.summary.skipped]] as const).map(([label, value]) => <div key={label} className="rounded-lg bg-surface-2 p-3"><p className="text-xs text-muted">{label}</p><p className="mt-1 text-xl font-semibold">{value}</p></div>)}
              </div>
              <div className="space-y-3">
                {run.results.map((result) => <article key={result.testCode} className="border-t border-border pt-3">
                  <div className="flex flex-wrap items-center gap-2"><Badge tone={result.status === 'PASSED' ? 'ok' : result.status === 'FAILED' ? 'danger' : 'neutral'}>{result.status}</Badge><span className="text-xs font-mono text-muted">{result.testCode}</span><span className="text-sm font-medium">{result.name}</span></div>
                  <p className="mt-2 text-xs text-muted"><strong>Expected:</strong> {result.expectedResult}</p>
                  <p className="mt-1 text-xs text-muted"><strong>Observed:</strong> {result.observedResult}</p>
                  <details className="mt-2"><summary className="cursor-pointer text-xs text-muted">Synthetic evidence</summary><pre className="mt-2 overflow-x-auto whitespace-pre-wrap rounded bg-surface-2 p-2 text-[11px]">{JSON.stringify(result.evidence, null, 2)}</pre></details>
                </article>)}
              </div>
              <p className="mt-4 text-xs text-muted">PP-010 now runs a synthetic server-side subscription price/interval policy scenario; PP-011 runs a synthetic privileged-configuration governance scenario. These are policy simulations only: they do not call Stripe/PayHere or modify real subscription settings. A lab pass is not evidence that a real merchant is secure.</p>
            </CardContent>
          </Card>}
        </>}
    </>
  );
}
