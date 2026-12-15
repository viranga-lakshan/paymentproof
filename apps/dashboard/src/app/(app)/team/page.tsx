'use client';

import { ORG_ROLES, ROLE_DEFINITIONS, type OrgRole } from '@paymentproof/shared-types';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ShieldCheck, ShieldOff, UserPlus } from 'lucide-react';
import * as React from 'react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Alert, ErrorState, FormError, LoadingRows, PageHeader } from '@/components/ui/feedback';
import { Field, Input, Select } from '@/components/ui/form';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { useSession } from '@/hooks/session';
import { api } from '@/lib/api';
import { relativeTime } from '@/lib/format';

interface Member {
  id: string;
  role: OrgRole;
  roleName: string;
  joinedAt: string;
  user: { id: string; name: string; email: string; mfaEnabled: boolean; lastLoginAt: string | null };
}

export default function TeamPage() {
  const { org, can, me } = useSession();
  const qc = useQueryClient();
  const key = ['members', org.id];
  const q = useQuery({ queryKey: key, queryFn: () => api<{ items: Member[] }>(`/organizations/${org.id}/members`) });
  const [email, setEmail] = React.useState('');
  const [role, setRole] = React.useState<OrgRole>('SECURITY_RESEARCHER');
  const add = useMutation({
    mutationFn: () => api(`/organizations/${org.id}/members`, { method: 'POST', body: { email, role } }),
    onSuccess: async () => {
      setEmail('');
      await qc.invalidateQueries({ queryKey: key });
    },
  });
  const update = useMutation({
    mutationFn: (v: { id: string; role: OrgRole }) => api(`/organizations/${org.id}/members/${v.id}`, { method: 'PATCH', body: { role: v.role } }),
    onSuccess: () => qc.invalidateQueries({ queryKey: key }),
  });
  const remove = useMutation({
    mutationFn: (id: string) => api(`/organizations/${org.id}/members/${id}`, { method: 'DELETE' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: key }),
  });
  const manage = can('team.manage');

  return (
    <>
      <PageHeader title="Team members" description={`People with access to ${org.name}. Roles determine what each member can see and do.`} />
      {manage && (
        <Card className="mb-4">
          <CardHeader>
            <div>
              <CardTitle>Add a member</CardTitle>
              <CardDescription>The person needs an existing PaymentProof account. Email invitations arrive with the notification service.</CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            {!me.user.mfaEnabled && (
              <Alert tone="warning" className="mb-3" title="MFA required for team changes" />
            )}
            <form
              className="flex flex-col gap-3 md:flex-row md:items-end"
              onSubmit={(e) => {
                e.preventDefault();
                add.mutate();
              }}
            >
              <Field id="member-email" label="Email" className="flex-1">
                <Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
              </Field>
              <Field id="member-role" label="Role" className="md:w-64">
                <Select value={role} onChange={(e) => setRole(e.target.value as OrgRole)}>
                  {ORG_ROLES.filter((r) => r !== 'OWNER' || org.role === 'OWNER').map((r) => (
                    <option key={r} value={r}>
                      {ROLE_DEFINITIONS[r].name}
                    </option>
                  ))}
                </Select>
              </Field>
              <Button type="submit" loading={add.isPending} disabled={!email || !me.user.mfaEnabled}>
                <UserPlus /> Add
              </Button>
            </form>
            <div className="mt-3">
              <FormError error={add.error} />
            </div>
          </CardContent>
        </Card>
      )}
      <Card>
        <FormError error={update.error ?? remove.error} />
        {q.isLoading ? (
          <LoadingRows />
        ) : q.isError ? (
          <ErrorState error={q.error} onRetry={() => q.refetch()} />
        ) : (
          <Table>
            <THead>
              <TR>
                <TH>Member</TH>
                <TH>Role</TH>
                <TH>MFA</TH>
                <TH className="hidden md:table-cell">Last sign-in</TH>
                {manage && (
                  <TH>
                    <span className="sr-only">Actions</span>
                  </TH>
                )}
              </TR>
            </THead>
            <TBody>
              {q.data!.items.map((m) => (
                <TR key={m.id}>
                  <TD>
                    <p className="font-medium text-fg">
                      {m.user.name}
                      {m.user.id === me.user.id && <span className="ml-1.5 text-xs text-faint">(you)</span>}
                    </p>
                    <p className="text-xs text-muted">{m.user.email}</p>
                  </TD>
                  <TD>
                    {manage && m.user.id !== me.user.id ? (
                      <Select
                        aria-label={`Role for ${m.user.name}`}
                        className="h-8 w-56"
                        value={m.role}
                        disabled={update.isPending}
                        onChange={(e) => update.mutate({ id: m.id, role: e.target.value as OrgRole })}
                      >
                        {ORG_ROLES.map((r) => (
                          <option key={r} value={r}>
                            {ROLE_DEFINITIONS[r].name}
                          </option>
                        ))}
                      </Select>
                    ) : (
                      <span className="text-fg">{m.roleName}</span>
                    )}
                  </TD>
                  <TD>
                    {m.user.mfaEnabled ? (
                      <Badge tone="ok">
                        <ShieldCheck className="size-3" aria-hidden /> Enabled
                      </Badge>
                    ) : (
                      <Badge tone="warn">
                        <ShieldOff className="size-3" aria-hidden /> Off
                      </Badge>
                    )}
                  </TD>
                  <TD className="hidden text-muted md:table-cell">{m.user.lastLoginAt ? relativeTime(m.user.lastLoginAt) : 'Never'}</TD>
                  {manage && (
                    <TD className="text-right">
                      {m.user.id !== me.user.id && (
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => {
                            if (window.confirm(`Remove ${m.user.name} from ${org.name}?`)) remove.mutate(m.id);
                          }}
                        >
                          Remove
                        </Button>
                      )}
                    </TD>
                  )}
                </TR>
              ))}
            </TBody>
          </Table>
        )}
      </Card>
      <Card className="mt-4">
        <CardHeader>
          <CardTitle>Roles</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-3 md:grid-cols-2">
          {ORG_ROLES.map((r) => (
            <div key={r} className="rounded-lg bg-surface-2 p-3 text-sm">
              <p className="font-medium text-fg">{ROLE_DEFINITIONS[r].name}</p>
              <p className="mt-0.5 text-muted">{ROLE_DEFINITIONS[r].description}</p>
            </div>
          ))}
        </CardContent>
      </Card>
    </>
  );
}
