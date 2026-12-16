'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ClipboardCheck } from 'lucide-react';
import * as React from 'react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { EmptyState, FormError, PageHeader } from '@/components/ui/feedback';
import { Field, Input, Textarea } from '@/components/ui/form';
import { api } from '@/lib/api';

type ReviewItem = {
  id: string; organizationId: string; organizationName?: string; companyName: string; contactName: string;
  contactEmail: string; websiteUrl: string; websiteHost: string; requestedScope: string[];
  requestedModules: string[]; documentEmailSent: boolean; documentReference: string | null;
  documentsReceived: boolean; status: string; reviewNotes: string | null; createdAt: string;
};
const MODULE_LABELS: Record<string,string> = {
  SQL_INJECTION_SAFE: 'SQL injection checks', API_SECURITY: 'API security (planned)', AUTHENTICATION: 'Authentication (planned)',
  CONFIGURATION: 'Backend configuration (planned)', TLS_HEADERS: 'TLS and headers (planned)', WEBSITE_CRAWL: 'Website crawl (planned)',
};

export default function DeepScanAdminPage() {
  const qc = useQueryClient();
  const [notes, setNotes] = React.useState<Record<string,string>>({});
  const [scope, setScope] = React.useState<Record<string,string>>({});
  const [received, setReceived] = React.useState<Record<string,boolean>>({});
  const query = useQuery({
    queryKey: ['platform-deep-scan-requests'],
    queryFn: () => api<{items: ReviewItem[]}>('/deep-scan-requests/admin', { org: false }),
  });
  const approve = useMutation({
    mutationFn: ({item, reviewNotes}: {item: ReviewItem; reviewNotes: string}) => api('/deep-scan-requests/admin/' + item.id + '/approve', {
      method: 'POST', org: false, body: {
        documentsReceived: received[item.id] === true,
        approvedScope: (scope[item.id] || item.websiteHost).split(',').map((x) => x.trim()).filter(Boolean),
        approvedModules: item.requestedModules.filter((m) => m === 'SQL_INJECTION_SAFE'), reviewNotes, validityDays: 7,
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
      <PageHeader title="Deep Scan Review Queue" description="Platform administrator workspace. Verify the emailed company documents manually before granting scoped testing access." />
      <FormError error={query.error} />
      <div className="space-y-4">
        {query.data?.items.length === 0 && <Card><EmptyState icon={ClipboardCheck} title="No review requests" description="New company requests will appear here." /></Card>}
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
              <p className="text-xs text-muted">Email sent: {item.documentEmailSent ? 'Yes' : 'No'} · Reference: {item.documentReference || 'Not supplied'}</p>
              {item.status === 'PENDING_REVIEW' && (
                <div className="grid gap-3 border-t border-border pt-3 md:grid-cols-2">
                  <Field id={item.id+'-scope'} label="Approved scope"><Input value={scope[item.id] ?? item.websiteHost} onChange={(e)=>setScope((s)=>({...s,[item.id]:e.target.value}))}/></Field>
                  <Field id={item.id+'-notes'} label="Manual review notes"><Textarea rows={2} value={notes[item.id] ?? ''} onChange={(e)=>setNotes((s)=>({...s,[item.id]:e.target.value}))}/></Field>
                  <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={received[item.id] ?? false} onChange={(e)=>setReceived((s)=>({...s,[item.id]:e.target.checked}))}/> Documents received and manually reviewed</label>
                  {!item.requestedModules.includes('SQL_INJECTION_SAFE') && <p className="text-xs text-warn">This request contains no currently runnable module. Reject or ask the company to resubmit when the relevant engine is available.</p>}
                  <div className="flex flex-wrap justify-end gap-2">
                    <Button variant="secondary" onClick={()=>reject.mutate(item)} loading={reject.isPending}>Reject</Button>
                    <Button onClick={()=>approve.mutate({item,reviewNotes:notes[item.id] || ''})} loading={approve.isPending} disabled={!received[item.id] || !item.requestedModules.includes('SQL_INJECTION_SAFE') || (notes[item.id] || '').trim().length < 5}>Approve access</Button>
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
