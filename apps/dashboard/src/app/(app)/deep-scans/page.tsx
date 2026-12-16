'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { FileCheck2, ShieldCheck } from 'lucide-react';
import * as React from 'react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Alert, EmptyState, FormError, PageHeader } from '@/components/ui/feedback';
import { Field, Input, Textarea } from '@/components/ui/form';
import { useSession } from '@/hooks/session';
import { api } from '@/lib/api';
import { formatDateTime } from '@/lib/format';

const MODULES = [
  ['SQL_INJECTION_SAFE', 'SQL injection checks', 'Controlled, non-destructive SQLi indicators and verification.'],
  ['API_SECURITY', 'API security (planned)', 'The module is planned and cannot be approved for execution yet.'],
  ['AUTHENTICATION', 'Authentication review (planned)', 'The module is planned and cannot be approved for execution yet.'],
  ['CONFIGURATION', 'Backend configuration (planned)', 'The module is planned and cannot be approved for execution yet.'],
  ['TLS_HEADERS', 'TLS and security headers (planned)', 'Use the existing passive website scanner for current TLS/header observations.'],
  ['WEBSITE_CRAWL', 'Website and endpoint discovery (planned)', 'The deep-scan module is planned; public crawl observations are available in Website Scanner.'],
] as const;

type RequestItem = {
  id: string; companyName: string; websiteUrl: string; websiteHost: string; status: string;
  requestedModules: string[]; approvedModules?: string[] | null; createdAt: string; expiresAt: string | null; reviewNotes: string | null;
};


function DeepScanRequestCard({ item, timeZone }: { item: RequestItem; timeZone: string }) {
  const qc = useQueryClient();
  const runs = useQuery({
    queryKey: ['deep-scan-runs', item.id],
    queryFn: () => api<{ items: Array<{id:string;status:string;results?: {summary?:string;testedParameters?:number;requestsSent?:number;findings?:Array<{code:string;title:string;severity:string;description:string;recommendation:string;evidence:Record<string,unknown>}>};error?:string}> }>(`/deep-scan-requests/${item.id}/runs`),
    refetchInterval: (q) => q.state.data?.items.some((r) => r.status === 'RUNNING') ? 2000 : false,
  });
  const run = useMutation({
    mutationFn: () => api(`/deep-scan-requests/${item.id}/run`, { method: 'POST' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['deep-scan-runs', item.id] }),
  });
  return (
    <div className="rounded-lg border border-border p-3">
      <div className="flex items-center justify-between gap-2"><span className="font-medium text-fg">{item.companyName}</span><Badge tone={item.status === 'APPROVED' ? 'ok' : item.status === 'REJECTED' ? 'danger' : 'warn'}>{item.status.replaceAll('_', ' ')}</Badge></div>
      <p className="mt-1 break-all font-mono text-xs text-muted">{item.websiteUrl}</p>
      <p className="mt-2 text-xs text-muted">{item.requestedModules.length} modules · Submitted {formatDateTime(item.createdAt, timeZone)}</p>
      {item.expiresAt && <p className="text-xs text-muted">Access expires {formatDateTime(item.expiresAt, timeZone)}</p>}
      {item.reviewNotes && <p className="mt-2 text-sm text-muted">{item.reviewNotes}</p>}
      {item.status === 'APPROVED' && item.approvedModules?.includes('SQL_INJECTION_SAFE') && (
        <div className="mt-3 border-t border-border pt-3">
          <Button size="sm" onClick={() => run.mutate()} loading={run.isPending} disabled={run.isPending || runs.data?.items.some((r) => r.status === 'RUNNING')}>Run approved SQL injection checks</Button>
          <FormError error={run.error} />
          {runs.data?.items.map((r) => (
            <div key={r.id} className="mt-3 rounded-lg bg-surface-2 p-3">
              <div className="flex items-center justify-between"><span className="text-xs font-medium">SQL injection assessment</span><Badge tone={r.status === 'COMPLETED' ? 'ok' : r.status === 'FAILED' ? 'danger' : 'warn'}>{r.status}</Badge></div>
              {r.error && <p className="mt-2 text-xs text-danger">{r.error}</p>}
              {r.results && <>
                <p className="mt-2 text-xs text-muted">{r.results.summary} · {r.results.testedParameters ?? 0} parameters · {r.results.requestsSent ?? 0} requests</p>
                {r.results.findings?.length ? r.results.findings.map((finding, i) => <div key={finding.code + i} className="mt-2 border-t border-border pt-2"><div className="flex flex-wrap items-center gap-2"><Badge tone={finding.severity === 'HIGH' ? 'danger' : 'warn'}>{finding.severity}</Badge><span className="text-sm font-medium">{finding.title}</span></div><p className="mt-1 text-xs text-muted">{finding.description}</p><p className="mt-1 text-xs"><strong>Fix:</strong> {finding.recommendation}</p><pre className="mt-1 overflow-x-auto whitespace-pre-wrap text-[11px] text-faint">{JSON.stringify(finding.evidence, null, 2)}</pre></div>) : <p className="mt-2 text-xs text-muted">No SQL injection indicators were detected in the tested public GET parameters. This does not prove all backend inputs are safe.</p>}
              </>}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default function DeepScanAccessPage() {
  const { org, timeZone } = useSession();
  const qc = useQueryClient();
  const [companyName, setCompanyName] = React.useState('');
  const [contactName, setContactName] = React.useState('');
  const [contactEmail, setContactEmail] = React.useState('');
  const [websiteUrl, setWebsiteUrl] = React.useState('');
  const [scope, setScope] = React.useState('');
  const [selected, setSelected] = React.useState<string[]>(['SQL_INJECTION_SAFE']);
  const [documentReference, setDocumentReference] = React.useState('');
  const [notes, setNotes] = React.useState('');
  const [documentsSent, setDocumentsSent] = React.useState(false);

  const requests = useQuery({
    queryKey: ['deep-scan-requests', org.id],
    queryFn: () => api<{ items: RequestItem[] }>('/deep-scan-requests'),
  });
  const submit = useMutation({
    mutationFn: () => api<{ request: RequestItem }>('/deep-scan-requests', {
      method: 'POST',
      body: {
        companyName, contactName, contactEmail, websiteUrl,
        requestedScope: scope.split(',').map((s) => s.trim()).filter(Boolean),
        requestedModules: selected, documentEmailSent: documentsSent,
        documentReference: documentReference || undefined, notes: notes || undefined,
      },
    }),
    onSuccess: async () => {
      setCompanyName(''); setContactName(''); setContactEmail(''); setWebsiteUrl('');
      setScope(''); setDocumentReference(''); setNotes(''); setDocumentsSent(false);
      await qc.invalidateQueries({ queryKey: ['deep-scan-requests', org.id] });
    },
  });

  return (
    <>
      <PageHeader title="Deep Scan Access" description="Submit your company website and requested testing scope. The PaymentProof review team checks the documents you send by email and manually enables testing." />
      <div className="grid gap-4 xl:grid-cols-[1.1fr_0.9fr]">
        <Card>
          <CardHeader>
            <CardTitle>Request deep testing</CardTitle>
            <CardDescription>Send your company documents to the review team using the contact email supplied by PaymentProof. No DNS or website file verification is used in this process.</CardDescription>
          </CardHeader>
          <CardContent>
            <form className="grid gap-4" onSubmit={(e) => { e.preventDefault(); submit.mutate(); }}>
              <FormError error={submit.error} />
              {submit.isSuccess && <Alert tone="success" title="Request submitted">Your request is waiting for manual review. Deep testing remains disabled until it is approved.</Alert>}
              <div className="grid gap-3 sm:grid-cols-2">
                <Field id="company" label="Company name"><Input value={companyName} onChange={(e) => setCompanyName(e.target.value)} required /></Field>
                <Field id="contact" label="Contact person"><Input value={contactName} onChange={(e) => setContactName(e.target.value)} required /></Field>
                <Field id="contact-email" label="Business email"><Input type="email" value={contactEmail} onChange={(e) => setContactEmail(e.target.value)} required /></Field>
                <Field id="website" label="Live website URL"><Input type="url" placeholder="https://example.com" value={websiteUrl} onChange={(e) => setWebsiteUrl(e.target.value)} required /></Field>
              </div>
              <Field id="scope" label="Requested domain scope" hint="Comma-separated hosts. Example: example.com, api.example.com">
                <Input value={scope} onChange={(e) => setScope(e.target.value)} placeholder="example.com, api.example.com" required />
              </Field>
              <div>
                <p className="mb-2 text-sm font-medium text-fg">Testing modules requested</p><p className="mb-2 text-xs text-muted">SQL injection checks are currently available for approved deep scans. Other deep modules are shown as the roadmap and cannot be selected yet.</p>
                <div className="grid gap-2 sm:grid-cols-2">
                  {MODULES.map(([key, label, desc]) => (
                    <label key={key} className="flex cursor-pointer gap-2 rounded-lg border border-border p-3">
                      <input type="checkbox" checked={selected.includes(key)} disabled={key !== 'SQL_INJECTION_SAFE'} onChange={(e) => setSelected((old) => e.target.checked ? [...old, key] : old.filter((x) => x !== key))} />
                      <span><span className="block text-sm font-medium text-fg">{label}</span><span className="block text-xs text-muted">{desc}</span></span>
                    </label>
                  ))}
                </div>
              </div>
              <Field id="doc-ref" label="Email subject / document reference" hint="Optional reference to help the review team locate your email.">
                <Input value={documentReference} onChange={(e) => setDocumentReference(e.target.value)} />
              </Field>
              <Field id="notes" label="Additional notes"><Textarea rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} /></Field>
              <label className="flex items-start gap-2 text-sm text-fg">
                <input type="checkbox" checked={documentsSent} onChange={(e) => setDocumentsSent(e.target.checked)} />
                I have emailed the company testing permission documents to the PaymentProof review team.
              </label>
              <Button type="submit" loading={submit.isPending} disabled={!documentsSent || selected.length === 0}>Submit for manual review</Button>
            </form>
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle className="flex items-center gap-2"><ShieldCheck className="size-4" /> Your requests</CardTitle><CardDescription>Approval is linked to the exact website scope, selected modules and expiry date.</CardDescription></CardHeader>
          <CardContent className="space-y-3">
            {requests.isLoading ? <p className="text-sm text-muted">Loading requests…</p> : requests.isError ? <FormError error={requests.error} /> : !requests.data?.items.length ? <EmptyState icon={FileCheck2} title="No requests yet" description="Submit your first deep scan request." /> : requests.data.items.map((item) => <DeepScanRequestCard key={item.id} item={item} timeZone={timeZone} />)}
          </CardContent>
        </Card>
      </div>
    </>
  );
}
