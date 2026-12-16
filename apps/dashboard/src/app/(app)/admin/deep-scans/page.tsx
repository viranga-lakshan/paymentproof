'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ClipboardCheck, Plus } from 'lucide-react';
import * as React from 'react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { EmptyState, FormError, PageHeader } from '@/components/ui/feedback';
import { Field, Input, Textarea } from '@/components/ui/form';
import { api } from '@/lib/api';

type OrganizationItem = { id: string; name: string };
type ReviewItem = {
  id: string; organizationId: string; organizationName?: string; companyName: string; contactName: string;
  contactEmail: string; websiteUrl: string; websiteHost: string; requestedScope: string[];
  requestedModules: string[]; documentEmailSent: boolean; documentReference: string | null;
  documentsReceived: boolean; status: string; reviewNotes: string | null; createdAt: string;
};
const MODULE_LABELS: Record<string,string> = {
  PASSIVE_WEBSITE_SCAN: 'Passive website scan',
  SQL_INJECTION_SAFE: 'Bounded SQL injection checks',
  XSS_REFLECTION_SAFE: 'Safe reflected XSS checks (inert payload only)',
  SSRF_CALLBACK_SAFE: 'SSRF callback verification (external callback only)',
  API_SECURITY: 'Read-only API authentication and IDOR checks (test accounts required)',
  DATABASE_METADATA: 'Read-only PostgreSQL metadata review (TLS + operator allowlist)',
  AUTHENTICATION: 'Authentication (not implemented)',
  CONFIGURATION: 'Backend configuration (not implemented)',
  TLS_HEADERS: 'TLS and headers (covered by passive scan)',
  WEBSITE_CRAWL: 'Website crawl (covered by passive scan)',
};

export default function DeepScanAdminPage() {
  const qc = useQueryClient();
  const [organizationId, setOrganizationId] = React.useState('');
  const [companyName, setCompanyName] = React.useState('');
  const [contactName, setContactName] = React.useState('');
  const [contactEmail, setContactEmail] = React.useState('');
  const [websiteUrl, setWebsiteUrl] = React.useState('');
  const [documentReference, setDocumentReference] = React.useState('');
  const [includeSqlInjection, setIncludeSqlInjection] = React.useState(false);
  const [includeReflectedXss, setIncludeReflectedXss] = React.useState(false);
  const [includeSsrfCallback, setIncludeSsrfCallback] = React.useState(false);
  const [includeApiSecurity, setIncludeApiSecurity] = React.useState(false);
  const [includeDatabaseMetadata, setIncludeDatabaseMetadata] = React.useState(false);
  const [notes, setNotes] = React.useState<Record<string,string>>({});
  const [scope, setScope] = React.useState<Record<string,string>>({});
  const [received, setReceived] = React.useState<Record<string,boolean>>({});

  const organizations = useQuery({
    queryKey: ['platform-organizations-for-intake'],
    queryFn: () => api<{items: OrganizationItem[]}>('/deep-scan-requests/admin/organizations', { org: false }),
  });
  const query = useQuery({
    queryKey: ['platform-deep-scan-requests'],
    queryFn: () => api<{items: ReviewItem[]}>('/deep-scan-requests/admin', { org: false }),
  });
  React.useEffect(() => {
    if (!organizationId && organizations.data?.items.length) setOrganizationId(organizations.data.items[0]!.id);
  }, [organizationId, organizations.data]);

  const addWebsite = useMutation({
    mutationFn: () => api('/deep-scan-requests/admin', {
      method: 'POST', org: false,
      body: { organizationId, companyName, contactName, contactEmail, websiteUrl, documentReference: documentReference || undefined, includeSqlInjection, includeReflectedXss, includeSsrfCallback, includeApiSecurity, includeDatabaseMetadata },
    }),
    onSuccess: async () => {
      setCompanyName(''); setContactName(''); setContactEmail(''); setWebsiteUrl(''); setDocumentReference(''); setIncludeSqlInjection(false); setIncludeReflectedXss(false); setIncludeSsrfCallback(false); setIncludeApiSecurity(false); setIncludeDatabaseMetadata(false);
      await qc.invalidateQueries({ queryKey: ['platform-deep-scan-requests'] });
    },
  });
  const approve = useMutation({
    mutationFn: ({item, reviewNotes}: {item: ReviewItem; reviewNotes: string}) => api('/deep-scan-requests/admin/' + item.id + '/approve', {
      method: 'POST', org: false, body: {
        documentsReceived: received[item.id] === true,
        approvedScope: (scope[item.id] || item.websiteHost).split(',').map((x) => x.trim()).filter(Boolean),
        approvedModules: item.requestedModules.filter((m) => ['PASSIVE_WEBSITE_SCAN', 'SQL_INJECTION_SAFE', 'XSS_REFLECTION_SAFE', 'SSRF_CALLBACK_SAFE', 'API_SECURITY', 'DATABASE_METADATA'].includes(m)),
        reviewNotes, validityDays: 7,
      },
    }),
    onSuccess: () => qc.invalidateQueries({queryKey: ['platform-deep-scan-requests']}),
  });
  const reject = useMutation({
    mutationFn: (item: ReviewItem) => api('/deep-scan-requests/admin/' + item.id + '/reject', {method:'POST',org:false,body:{reviewNotes:notes[item.id] || 'Request rejected after manual review.'}}),
    onSuccess: () => qc.invalidateQueries({queryKey: ['platform-deep-scan-requests']}),
  });

  return (
    <>
      <PageHeader title="Website Intake & Authorization Review" description="Clients send website details and signed authorization documents by email. Platform administrators add the website here, review the documents, and approve the exact scope before any scan can run." />
      <Card className="mb-4">
        <CardHeader><CardTitle className="flex items-center gap-2"><Plus className="size-4"/> Add website from client email</CardTitle><CardDescription>Use this form only after receiving the client's email. Adding a website creates a pending review record; it does not authorize or start a scan.</CardDescription></CardHeader>
        <CardContent>
          <form className="grid gap-3 md:grid-cols-2" onSubmit={(e)=>{e.preventDefault();addWebsite.mutate();}}>
            <FormError error={organizations.error}/>
            <FormError error={addWebsite.error}/>
            <Field id="intake-org" label="Client organization">
              <select className="h-10 w-full rounded-md border border-border bg-bg px-3 text-sm" value={organizationId} onChange={(e)=>setOrganizationId(e.target.value)} required>
                <option value="">Select organization</option>
                {organizations.data?.items.map((org)=><option key={org.id} value={org.id}>{org.name}</option>)}
              </select>
            </Field>
            <Field id="intake-company" label="Company name"><Input value={companyName} onChange={(e)=>setCompanyName(e.target.value)} required/></Field>
            <Field id="intake-contact" label="Contact person"><Input value={contactName} onChange={(e)=>setContactName(e.target.value)} required/></Field>
            <Field id="intake-email" label="Business email"><Input type="email" value={contactEmail} onChange={(e)=>setContactEmail(e.target.value)} required/></Field>
            <Field id="intake-url" label="Website URL"><Input type="url" placeholder="https://example.com" value={websiteUrl} onChange={(e)=>setWebsiteUrl(e.target.value)} required/></Field>
            <Field id="intake-reference" label="Email / authorization document reference" hint="Email subject, received date or internal reference; do not store sensitive document contents here."><Input value={documentReference} onChange={(e)=>setDocumentReference(e.target.value)}/></Field>
            <label className="flex items-center gap-2 text-sm text-fg md:col-span-2"><input type="checkbox" checked={includeSqlInjection} onChange={(e)=>setIncludeSqlInjection(e.target.checked)}/> Also request the currently available bounded SQL injection assessment (requires separate scope approval).</label>
            <label className="flex items-center gap-2 text-sm text-fg md:col-span-2"><input type="checkbox" checked={includeReflectedXss} onChange={(e)=>setIncludeReflectedXss(e.target.checked)}/> Also request safe reflected-input / HTML-context checks (inert non-executable payload only; requires separate scope approval).</label>
            <label className="flex items-center gap-2 text-sm text-fg md:col-span-2"><input type="checkbox" checked={includeSsrfCallback} onChange={(e)=>setIncludeSsrfCallback(e.target.checked)}/> Also request SSRF callback verification (GET-only URL parameters; sends only to our configured public HTTPS callback receiver; no internal/private address probing).</label>
            <label className="flex items-center gap-2 text-sm text-fg md:col-span-2"><input type="checkbox" checked={includeApiSecurity} onChange={(e)=>setIncludeApiSecurity(e.target.checked)}/> Also request read-only API authentication/IDOR checks (requires two owner-provided least-privilege test identities and synthetic staging resource paths).</label>
            <label className="flex items-center gap-2 text-sm text-fg md:col-span-2"><input type="checkbox" checked={includeDatabaseMetadata} onChange={(e)=>setIncludeDatabaseMetadata(e.target.checked)}/> Also request read-only PostgreSQL metadata review (requires a dedicated read-only DB role, TLS connection and operator-allowlisted database host).</label>
            <div className="flex justify-end md:col-span-2"><Button type="submit" loading={addWebsite.isPending} disabled={!organizationId || !companyName.trim() || !contactName.trim() || !contactEmail.trim() || !websiteUrl.trim()}>Add to review queue</Button></div>
          </form>
        </CardContent>
      </Card>
      <FormError error={query.error} />
      <div className="space-y-4">
        {query.data?.items.length === 0 && <Card><EmptyState icon={ClipboardCheck} title="No websites awaiting review" description="Add a website after receiving a client's email and authorization document." /></Card>}
        {query.data?.items.map((item) => (
          <Card key={item.id}>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div><CardTitle>{item.companyName}</CardTitle><CardDescription>{item.organizationName} · {item.contactName} · {item.contactEmail}</CardDescription></div>
                <Badge tone={item.status === 'PENDING_REVIEW' ? 'warn' : item.status === 'APPROVED' ? 'ok' : 'danger'}>{item.status.replaceAll('_',' ')}</Badge>
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              <p className="break-all font-mono text-sm">{item.websiteUrl}</p>
              <p className="text-xs text-muted">Requested scope: {item.requestedScope.join(', ')}</p>
              <div className="flex flex-wrap gap-2">{item.requestedModules.map((m) => <Badge key={m}>{MODULE_LABELS[m] ?? m}</Badge>)}</div>
              <p className="text-xs text-muted">Email document reference: {item.documentReference || 'Not supplied'} · Document receipt must be confirmed manually.</p>
              {item.status === 'PENDING_REVIEW' && (
                <div className="grid gap-3 border-t border-border pt-3 md:grid-cols-2">
                  <Field id={item.id+'-scope'} label="Approved scope"><Input value={scope[item.id] ?? item.websiteHost} onChange={(e)=>setScope((s)=>({...s,[item.id]:e.target.value}))}/></Field>
                  <Field id={item.id+'-notes'} label="Manual review notes"><Textarea rows={2} value={notes[item.id] ?? ''} onChange={(e)=>setNotes((s)=>({...s,[item.id]:e.target.value}))}/></Field>
                  <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={received[item.id] ?? false} onChange={(e)=>setReceived((s)=>({...s,[item.id]:e.target.checked}))}/> Authorization document received and manually reviewed</label>
                  <div className="flex flex-wrap justify-end gap-2 md:col-span-2">
                    <Button variant="secondary" onClick={()=>reject.mutate(item)} loading={reject.isPending}>Reject</Button>
                    <Button onClick={()=>approve.mutate({item,reviewNotes:notes[item.id] || ''})} loading={approve.isPending} disabled={!received[item.id] || !item.requestedModules.some((m)=>['PASSIVE_WEBSITE_SCAN','SQL_INJECTION_SAFE','XSS_REFLECTION_SAFE'].includes(m)) || (notes[item.id] || '').trim().length < 5}>Approve scope</Button>
                  </div>
                </div>
              )}
              {item.status !== 'PENDING_REVIEW' && item.reviewNotes && <p className="text-sm text-muted">{item.reviewNotes}</p>}
            </CardContent>
          </Card>
        ))}
      </div>
    </>
  );
}
