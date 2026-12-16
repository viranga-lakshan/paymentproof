'use client';

import { useMutation } from '@tanstack/react-query';
import * as React from 'react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { FormError, PageHeader } from '@/components/ui/feedback';
import { useSession } from '@/hooks/session';
import { api } from '@/lib/api';

type Mode = 'VULNERABLE_DEMO' | 'SECURE';
type Result = {
  code: string; title: string; status: 'PASSED' | 'FAILED'; expected: string; observed: string;
  severity: string; evidence: Record<string, string | boolean>;
};
type Run = { mode: Mode; syntheticOnly: boolean; completedAt: string; summary: { total: number; passed: number; failed: number }; results: Result[] };

export default function ApiSecurityLabPage() {
  const { org, can } = useSession();
  const [mode, setMode] = React.useState<Mode>('SECURE');
  const [run, setRun] = React.useState<Run | null>(null);
  const execute = useMutation({
    mutationFn: () => api<{ run: Run }>('/api-security-lab/run', { method: 'POST', body: { mode } }),
    onSuccess: ({ run: result }) => setRun(result),
  });

  return (
    <>
      <PageHeader title="API Authentication & IDOR Lab" description="Explore authentication, tenant isolation, object ownership and role authorization using synthetic users and resources. No customer API is called." />
      <Card className="mb-4 border-info/30">
        <CardContent className="flex flex-wrap items-start gap-3 pt-5">
          <Badge tone="info">Synthetic scenarios only</Badge>
          <p className="min-w-0 flex-1 text-sm text-muted">This lab demonstrates how broken access control behaves. It does not log in to a target, enumerate real identifiers, or test a live API. Real API assessment needs owner-provided test accounts, explicit endpoint scope and synthetic records in staging.</p>
        </CardContent>
      </Card>
      <Card>
        <CardHeader><CardTitle>Authorization policy scenarios</CardTitle><CardDescription>Compare a deliberately flawed policy with a secure tenant- and role-aware policy.</CardDescription></CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="flex cursor-pointer gap-3 rounded-lg border border-border p-3">
              <input type="radio" name="api-lab-mode" checked={mode === 'SECURE'} onChange={() => setMode('SECURE')} />
              <span><span className="block text-sm font-medium">Secure policy</span><span className="block text-xs text-muted">Requires authentication, tenant isolation and role checks.</span></span>
            </label>
            <label className="flex cursor-pointer gap-3 rounded-lg border border-border p-3">
              <input type="radio" name="api-lab-mode" checked={mode === 'VULNERABLE_DEMO'} onChange={() => setMode('VULNERABLE_DEMO')} />
              <span><span className="block text-sm font-medium">Vulnerable demo</span><span className="block text-xs text-muted">Simulates missing session, tenant and object-level checks.</span></span>
            </label>
          </div>
          <Button onClick={() => execute.mutate()} loading={execute.isPending} disabled={!can('labmerchant.view')}>Run API authorization scenarios</Button>
          <FormError error={execute.error} />
        </CardContent>
      </Card>
      {run && <Card className="mt-4">
        <CardHeader><div className="flex w-full flex-wrap items-center justify-between gap-2"><div><CardTitle>Latest API lab run</CardTitle><CardDescription>{run.mode} · {new Date(run.completedAt).toLocaleString()}</CardDescription></div><Badge tone={run.summary.failed ? 'danger' : 'ok'}>{run.summary.failed} failed</Badge></div></CardHeader>
        <CardContent>
          <div className="mb-4 grid grid-cols-3 gap-2">
            {([['Total', run.summary.total], ['Passed', run.summary.passed], ['Failed', run.summary.failed]] as const).map(([label, value]) => <div key={label} className="rounded-lg bg-surface-2 p-3"><p className="text-xs text-muted">{label}</p><p className="mt-1 text-xl font-semibold">{value}</p></div>)}
          </div>
          <div className="space-y-3">
            {run.results.map((result) => <article key={result.code} className="border-t border-border pt-3">
              <div className="flex flex-wrap items-center gap-2"><Badge tone={result.status === 'PASSED' ? 'ok' : 'danger'}>{result.status}</Badge><span className="font-mono text-xs text-muted">{result.code}</span><span className="text-sm font-medium">{result.title}</span><Badge tone={result.severity === 'CRITICAL' ? 'danger' : 'warn'}>{result.severity}</Badge></div>
              <p className="mt-2 text-xs text-muted"><strong>Expected:</strong> {result.expected}</p>
              <p className="mt-1 text-xs text-muted"><strong>Observed:</strong> {result.observed}</p>
              <details className="mt-2"><summary className="cursor-pointer text-xs text-muted">Synthetic evidence</summary><pre className="mt-2 overflow-x-auto whitespace-pre-wrap rounded bg-surface-2 p-2 text-[11px]">{JSON.stringify(result.evidence, null, 2)}</pre></details>
            </article>)}
          </div>
          <p className="mt-4 text-xs text-muted">A successful synthetic scenario confirms only the fixture's policy implementation. It does not confirm that any real API endpoint enforces equivalent controls.</p>
        </CardContent>
      </Card>}
    </>
  );
}
