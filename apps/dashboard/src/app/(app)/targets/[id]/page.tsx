'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, Check, ClipboardCheck, Copy, KeyRound, PauseCircle, PlayCircle, RefreshCw, ShieldCheck } from 'lucide-react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import * as React from 'react';
import { EnvBadge, TargetStatusBadge, VerificationStatusBadge } from '@/components/ui/badge';
import { Button, buttonVariants } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Alert, ErrorState, FormError, LoadingRows, PageHeader } from '@/components/ui/feedback';
import { Field, Input, Select, Textarea } from '@/components/ui/form';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { useSession } from '@/hooks/session';
import { api, ApiError } from '@/lib/api';
import { formatDate, formatDateTime, humanize, toLocalInput } from '@/lib/format';
import type { Target, TargetDetail, VerificationInstructions } from '@/types/api';

export default function TargetDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { org, can, timeZone } = useSession();
  const qc = useQueryClient();
  const key = ['target', org.id, id];
  const q = useQuery({ queryKey: key, queryFn: () => api<{ target: TargetDetail }>(`/targets/${id}`) });
  const refresh = () => Promise.all([qc.invalidateQueries({ queryKey: key }), qc.invalidateQueries({ queryKey: ['targets', org.id] })]);

  if (q.isLoading) return <LoadingRows rows={6} />;
  if (q.isError) return <Card><ErrorState error={q.error} onRetry={() => q.refetch()} /></Card>;
  const t = q.data!.target;
  const verified = ['VERIFIED', 'APPROVED_PASSIVE', 'APPROVED_DEEP'].includes(t.status);
  const approved = t.status === 'APPROVED_PASSIVE' || t.status === 'APPROVED_DEEP';

  return (
    <>
      <Link href="/targets" className="mb-4 inline-flex items-center gap-1.5 text-sm text-muted hover:text-fg">
        <ArrowLeft className="size-4" aria-hidden /> Targets
      </Link>
      <PageHeader
        title={t.displayDomain}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <TargetStatusBadge status={t.status} />
            <EnvBadge env={t.environment} />
            <span>{t.businessName}</span>
            {t.displayDomain !== t.domain && <span className="font-mono text-xs text-faint">{t.domain}</span>}
          </span>
        }
        actions={
          <>
            {approved && can('assessment.create') && (
              <Link href={`/assessments/new?targetId=${t.id}`} className={buttonVariants()}>
                <ClipboardCheck /> New assessment
              </Link>
            )}
            <LifecycleButton target={t} onDone={refresh} />
          </>
        }
      />

      <div className="grid gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          {t.status !== 'SUSPENDED' && can('target.verify') && <VerificationPanel target={t} onDone={refresh} />}
          {verified && can('target.approve') && <ApprovalPanel target={t} onDone={refresh} />}
          <AuthorizationHistory target={t} timeZone={timeZone} />
        </div>
        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Details</CardTitle>
            </CardHeader>
            <CardContent>
              <dl className="grid gap-3 text-sm">
                {[
                  ['URL', <span key="u" className="break-all font-mono text-[13px]">{t.url}</span>],
                  ['Approved scope', <span key="s" className="font-mono text-[13px]">{t.approvedScope.join(', ')}</span>],
                  ['Platform', t.websitePlatform ?? '—'],
                  ['E-commerce', t.ecommercePlatform ?? '—'],
                  ['Payment provider', t.paymentProvider ?? '—'],
                  ['Authorizer', `${t.ownerAuthorizerName} (${t.ownerAuthorizerTitle})`],
                  ['Assessment contact', `${t.assessmentContactName} · ${t.assessmentContactEmail}`],
                  ['Verified', t.verifiedAt ? formatDateTime(t.verifiedAt, timeZone) : 'Not yet'],
                  ['Verification valid until', formatDate(t.verificationExpiresAt, timeZone)],
                  ['Assessments', String(t.assessmentCount)],
                ].map(([k, v]) => (
                  <div key={k as string}>
                    <dt className="text-xs text-faint">{k}</dt>
                    <dd className="mt-0.5 text-fg">{v}</dd>
                  </div>
                ))}
              </dl>
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>Verification history</CardTitle>
            </CardHeader>
            <CardContent>
              {t.verifications.length === 0 ? (
                <p className="text-sm text-muted">No verification attempts yet.</p>
              ) : (
                <ul className="space-y-3 text-sm">
                  {t.verifications.map((v) => (
                    <li key={v.id} className="flex items-start justify-between gap-3">
                      <div>
                        <p className="font-medium text-fg">{v.method === 'DNS_TXT' ? 'DNS TXT record' : 'Well-known file'}</p>
                        <p className="text-xs text-muted">
                          {formatDateTime(v.createdAt, timeZone)} · {v.attempts} check{v.attempts === 1 ? '' : 's'}
                        </p>
                        {v.failureReason && v.status !== 'VERIFIED' && <p className="mt-0.5 text-xs text-danger">{v.failureReason}</p>}
                      </div>
                      <VerificationStatusBadge status={v.status} />
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </>
  );
}

function CopyValue({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = React.useState(false);
  return (
    <div>
      <p className="mb-1 text-xs font-medium text-muted">{label}</p>
      <div className="flex items-center gap-2 rounded-lg border border-border bg-surface-2 py-1 pl-3 pr-1">
        <code className="min-w-0 flex-1 break-all font-mono text-[13px] text-fg">{value}</code>
        <Button
          type="button"
          variant="ghost"
          size="icon"
          className="size-8"
          aria-label={`Copy ${label}`}
          onClick={async () => {
            await navigator.clipboard.writeText(value);
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          }}
        >
          {copied ? <Check /> : <Copy />}
        </Button>
      </div>
    </div>
  );
}

function Instructions({ i }: { i: VerificationInstructions }) {
  return i.method === 'DNS_TXT' ? (
    <div className="space-y-3">
      <p className="text-sm text-muted">Add this TXT record at your DNS provider, wait for it to propagate, then run the check.</p>
      <CopyValue label="Record name (host)" value={i.dnsRecordName!} />
      <CopyValue label="Record value" value={i.expectedValue} />
    </div>
  ) : (
    <div className="space-y-3">
      <p className="text-sm text-muted">Publish a plain-text file at this exact URL containing the value on its own line. Redirects to other hosts are not followed.</p>
      <CopyValue label="File URL" value={i.fileUrl!} />
      <CopyValue label="File contents" value={i.expectedValue} />
    </div>
  );
}

function VerificationPanel({ target, onDone }: { target: TargetDetail; onDone: () => Promise<unknown> }) {
  const { timeZone } = useSession();
  const [method, setMethod] = React.useState<'DNS_TXT' | 'HTTP_FILE'>(target.environment === 'LOCAL_LAB' ? 'HTTP_FILE' : 'DNS_TXT');
  const [result, setResult] = React.useState<{ verified: boolean; reason?: string } | null>(null);
  const start = useMutation({
    mutationFn: () => api(`/targets/${target.id}/verify`, { method: 'POST', body: { method } }),
    onSuccess: async () => {
      setResult(null);
      await onDone();
    },
  });
  const check = useMutation({
    mutationFn: () => api<{ verified: boolean; reason?: string }>(`/targets/${target.id}/verify/check`, { method: 'POST' }),
    onSuccess: async (r) => {
      setResult(r);
      await onDone();
    },
  });
  const pending = target.pendingVerification;
  const verified = ['VERIFIED', 'APPROVED_PASSIVE', 'APPROVED_DEEP'].includes(target.status);

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle className="flex items-center gap-2">
            <ShieldCheck className="size-4 text-accent" aria-hidden /> Domain ownership
          </CardTitle>
          <CardDescription>
            {verified && !pending
              ? `Ownership verified. Re-verify before ${formatDate(target.verificationExpiresAt, timeZone)} to keep approvals active.`
              : 'Prove control of the domain before any testing can be approved.'}
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        {result && (result.verified ? <Alert tone="success" title="Ownership verified" /> : <Alert tone="error" title="Verification not yet successful">{result.reason}</Alert>)}
        <FormError error={start.error ?? check.error} />
        {pending ? (
          <>
            <Instructions i={pending.instructions} />
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-4">
              <p className="text-xs text-muted">
                Challenge expires {formatDateTime(pending.instructions.expiresAt, timeZone)} · {pending.attempts} check{pending.attempts === 1 ? '' : 's'} so far
              </p>
              <div className="flex gap-2">
                <Button variant="secondary" onClick={() => start.mutate()} loading={start.isPending}>
                  New challenge
                </Button>
                <Button onClick={() => check.mutate()} loading={check.isPending}>
                  <RefreshCw /> Check now
                </Button>
              </div>
            </div>
          </>
        ) : (
          <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
            <Field id="verify-method" label="Verification method" className="flex-1">
              <Select value={method} onChange={(e) => setMethod(e.target.value as typeof method)}>
                <option value="DNS_TXT">DNS TXT record (covers sub-domains)</option>
                <option value="HTTP_FILE">Well-known HTTP file (exact host only)</option>
              </Select>
            </Field>
            <Button onClick={() => start.mutate()} loading={start.isPending}>
              <KeyRound /> {verified ? 'Re-verify' : 'Start verification'}
            </Button>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function ApprovalPanel({ target, onDone }: { target: TargetDetail; onDone: () => Promise<unknown> }) {
  const { me } = useSession();
  const [level, setLevel] = React.useState<'PASSIVE' | 'DEEP'>(target.status === 'APPROVED_DEEP' ? 'DEEP' : 'PASSIVE');
  const [name, setName] = React.useState(target.ownerAuthorizerName);
  const [title, setTitle] = React.useState(target.ownerAuthorizerTitle);
  const [text, setText] = React.useState('');
  const [until, setUntil] = React.useState(() => toLocalInput(new Date(Date.now() + 90 * 86400_000)));
  const [open, setOpen] = React.useState(target.status === 'VERIFIED');
  const approve = useMutation({
    mutationFn: () =>
      api(`/targets/${target.id}/approve`, {
        method: 'POST',
        body: { level, authorizerName: name, authorizerTitle: title, attestationText: text, validUntil: new Date(until).toISOString() },
      }),
    onSuccess: async () => {
      setOpen(false);
      setText('');
      await onDone();
    },
  });
  const mfaMissing = !me.user.mfaEnabled;

  if (!open) {
    return (
      <Card>
        <CardHeader className="pb-5">
          <div>
            <CardTitle>Testing approval</CardTitle>
            <CardDescription>Approved for {target.status === 'APPROVED_DEEP' ? 'deep testing' : 'passive scanning'}. A new approval supersedes the current one.</CardDescription>
          </div>
          <Button variant="secondary" size="sm" onClick={() => setOpen(true)}>
            Change approval
          </Button>
        </CardHeader>
      </Card>
    );
  }
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Approve for testing</CardTitle>
          <CardDescription>Creates a signed authorization record (SHA-256 attested). Requires MFA.</CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <form
          className="grid gap-4 md:grid-cols-2"
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            approve.mutate();
          }}
        >
          {mfaMissing && (
            <Alert tone="warning" className="md:col-span-2" title="MFA required">
              Approvals are privileged actions. <Link className="font-medium underline" href="/settings#mfa">Enable multi-factor authentication</Link> first.
            </Alert>
          )}
          <div className="md:col-span-2">
            <FormError error={approve.error} />
          </div>
          <Field id="level" label="Approval level">
            <Select value={level} onChange={(e) => setLevel(e.target.value as typeof level)}>
              <option value="PASSIVE">Passive scanning (non-destructive public inspection)</option>
              <option value="DEEP">Deep testing (sandbox / staging / lab payment tests)</option>
            </Select>
          </Field>
          <Field id="validUntil" label="Authorization valid until" hint="Maximum one year.">
            <Input type="datetime-local" value={until} onChange={(e) => setUntil(e.target.value)} />
          </Field>
          <Field id="authName" label="Authorizer name">
            <Input value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field id="authTitle" label="Authorizer title">
            <Input value={title} onChange={(e) => setTitle(e.target.value)} />
          </Field>
          <Field id="attestation" label="Attestation statement" hint="At least 20 characters. Stored verbatim and hashed." className="md:col-span-2">
            <Textarea
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder="I confirm the owner has authorized PaymentProof testing of this website within the approved scope and window."
            />
          </Field>
          {level === 'DEEP' && target.environment === 'PRODUCTION' && (
            <Alert tone="warning" className="md:col-span-2" title="Production target">
              Deep approval on production still excludes state-changing tests; only non-destructive methods can be scheduled.
            </Alert>
          )}
          <div className="flex justify-end gap-2 md:col-span-2">
            {target.status !== 'VERIFIED' && (
              <Button type="button" variant="ghost" onClick={() => setOpen(false)}>
                Cancel
              </Button>
            )}
            <Button type="submit" loading={approve.isPending} disabled={mfaMissing || text.trim().length < 20}>
              Approve
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

function LifecycleButton({ target, onDone }: { target: Target; onDone: () => Promise<unknown> }) {
  const { can } = useSession();
  const suspend = useMutation({ mutationFn: () => api(`/targets/${target.id}/suspend`, { method: 'POST' }), onSuccess: onDone });
  const reinstate = useMutation({ mutationFn: () => api(`/targets/${target.id}/reinstate`, { method: 'POST' }), onSuccess: onDone });
  if (!can('target.approve')) return null;
  const err = suspend.error ?? reinstate.error;
  return (
    <>
      {target.status === 'SUSPENDED' ? (
        <Button variant="secondary" onClick={() => reinstate.mutate()} loading={reinstate.isPending}>
          <PlayCircle /> Reinstate
        </Button>
      ) : (
        <Button
          variant="secondary"
          loading={suspend.isPending}
          onClick={() => {
            if (window.confirm('Suspend this target? Active assessments are cancelled and all authorizations revoked.')) suspend.mutate();
          }}
        >
          <PauseCircle /> Suspend
        </Button>
      )}
      {err instanceof ApiError && <span className="self-center text-xs text-danger">{err.message}</span>}
    </>
  );
}

function AuthorizationHistory({ target, timeZone }: { target: TargetDetail; timeZone: string }) {
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Authorization records</CardTitle>
          <CardDescription>Immutable owner approvals with their attestation hash.</CardDescription>
        </div>
      </CardHeader>
      {target.authorizations.length === 0 ? (
        <CardContent>
          <p className="text-sm text-muted">No approvals recorded.</p>
        </CardContent>
      ) : (
        <Table>
          <THead>
            <TR>
              <TH>Kind</TH>
              <TH>Approved by</TH>
              <TH>Valid</TH>
              <TH>Attestation SHA-256</TH>
            </TR>
          </THead>
          <TBody>
            {target.authorizations.map((a) => (
              <TR key={a.id}>
                <TD>
                  {humanize(a.kind)}
                  {a.revokedAt && <span className="ml-2 text-xs text-faint">(revoked)</span>}
                </TD>
                <TD className="text-muted">
                  {a.approvedBy}
                  <p className="text-xs">for {a.authorizerName}, {a.authorizerTitle}</p>
                </TD>
                <TD className="text-muted">
                  {formatDate(a.validFrom, timeZone)} → {formatDate(a.validUntil, timeZone)}
                </TD>
                <TD>
                  <code className="font-mono text-xs text-muted" title={a.attestationHash}>
                    {a.attestationHash.slice(0, 16)}…
                  </code>
                </TD>
              </TR>
            ))}
          </TBody>
        </Table>
      )}
    </Card>
  );
}
