'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Building2, Check } from 'lucide-react';
import * as React from 'react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Alert, ErrorState, FormError, LoadingRows, PageHeader } from '@/components/ui/feedback';
import { Field, Input } from '@/components/ui/form';
import { useSession } from '@/hooks/session';
import { api } from '@/lib/api';
import { formatDate } from '@/lib/format';

interface OrgDetail {
  id: string;
  name: string;
  slug: string;
  plan: string;
  dataRetentionDays: number;
  createdAt: string;
  subscription: { plan: string; status: string } | null;
  counts: { members: number; targets: number; assessments: number };
  role: string;
}

export default function OrganizationsPage() {
  const { me, org, can, switchOrg, timeZone } = useSession();
  const qc = useQueryClient();
  const detail = useQuery({ queryKey: ['org', org.id], queryFn: () => api<{ organization: OrgDetail }>(`/organizations/${org.id}`) });
  const [name, setName] = React.useState('');
  const [retention, setRetention] = React.useState<number | ''>('');
  const [newOrg, setNewOrg] = React.useState('');
  React.useEffect(() => {
    if (detail.data) {
      setName(detail.data.organization.name);
      setRetention(detail.data.organization.dataRetentionDays);
    }
  }, [detail.data]);

  const save = useMutation({
    mutationFn: () => api(`/organizations/${org.id}`, { method: 'PATCH', body: { name, dataRetentionDays: Number(retention) } }),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['org', org.id] });
      await qc.invalidateQueries({ queryKey: ['me'] });
    },
  });
  const create = useMutation({
    mutationFn: () => api<{ organization: { id: string } }>('/organizations', { method: 'POST', body: { name: newOrg }, org: false }),
    onSuccess: async (res) => {
      setNewOrg('');
      await qc.invalidateQueries({ queryKey: ['me'] });
      switchOrg(res.organization.id);
    },
  });

  return (
    <>
      <PageHeader title="Organizations" description="Each organization is an isolated tenant: its targets, assessments and evidence are invisible to other organizations." />
      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader>
            <div>
              <CardTitle>{org.name}</CardTitle>
              <CardDescription>Active organization settings.</CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            {detail.isLoading ? (
              <LoadingRows rows={3} />
            ) : detail.isError ? (
              <ErrorState error={detail.error} onRetry={() => detail.refetch()} />
            ) : (
              <>
                <div className="mb-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
                  {[
                    ['Members', detail.data!.organization.counts.members],
                    ['Targets', detail.data!.organization.counts.targets],
                    ['Assessments', detail.data!.organization.counts.assessments],
                    ['Plan', `${detail.data!.organization.plan.toLowerCase()} (${detail.data!.organization.subscription?.status.toLowerCase() ?? '—'})`],
                  ].map(([k, v]) => (
                    <div key={k as string} className="rounded-lg bg-surface-2 p-3">
                      <p className="text-xs text-faint">{k}</p>
                      <p className="tabular mt-1 font-semibold capitalize text-fg">{v}</p>
                    </div>
                  ))}
                </div>
                {can('org.settings.manage') ? (
                  <form
                    className="grid gap-4 md:grid-cols-2"
                    onSubmit={(e) => {
                      e.preventDefault();
                      save.mutate();
                    }}
                  >
                    <div className="md:col-span-2">
                      <FormError error={save.error} />
                      {save.isSuccess && <Alert tone="success" title="Settings saved" />}
                    </div>
                    <Field id="org-name" label="Organization name">
                      <Input value={name} onChange={(e) => setName(e.target.value)} />
                    </Field>
                    <Field id="retention" label="Evidence retention (days)" hint="30–3650. Applies to evidence and reports (Phase 6).">
                      <Input type="number" min={30} max={3650} value={retention} onChange={(e) => setRetention(e.target.value === '' ? '' : Number(e.target.value))} />
                    </Field>
                    <div className="flex justify-end md:col-span-2">
                      <Button type="submit" loading={save.isPending}>
                        Save changes
                      </Button>
                    </div>
                  </form>
                ) : (
                  <p className="text-sm text-muted">Only organization owners can change these settings.</p>
                )}
                <p className="mt-4 text-xs text-faint">Created {formatDate(detail.data!.organization.createdAt, timeZone)} · slug {detail.data!.organization.slug}</p>
              </>
            )}
          </CardContent>
        </Card>
        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Your organizations</CardTitle>
            </CardHeader>
            <CardContent>
              <ul className="space-y-1">
                {me.organizations.map((o) => (
                  <li key={o.id}>
                    <button
                      onClick={() => switchOrg(o.id)}
                      className="flex w-full items-center justify-between gap-2 rounded-lg px-3 py-2 text-left text-sm hover:bg-surface-2"
                      aria-current={o.id === org.id ? 'true' : undefined}
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        <Building2 className="size-4 shrink-0 text-faint" aria-hidden />
                        <span className="truncate text-fg">{o.name}</span>
                      </span>
                      {o.id === org.id ? <Check className="size-4 text-accent" aria-label="Active" /> : <Badge>{o.role.replace('_', ' ').toLowerCase()}</Badge>}
                    </button>
                  </li>
                ))}
              </ul>
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>New organization</CardTitle>
            </CardHeader>
            <CardContent>
              <form
                className="space-y-3"
                onSubmit={(e) => {
                  e.preventDefault();
                  create.mutate();
                }}
              >
                <FormError error={create.error} />
                <Field id="new-org" label="Name">
                  <Input value={newOrg} onChange={(e) => setNewOrg(e.target.value)} />
                </Field>
                <Button type="submit" className="w-full" loading={create.isPending} disabled={newOrg.trim().length < 2}>
                  Create organization
                </Button>
              </form>
            </CardContent>
          </Card>
        </div>
      </div>
    </>
  );
}
