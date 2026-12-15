'use client';

import { TEST_METHOD_INFO, TEST_METHODS, type TestMethod } from '@paymentproof/shared-types';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, Target as TargetIcon } from 'lucide-react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import * as React from 'react';
import { Button, buttonVariants } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Alert, EmptyState, FormError, LoadingRows, PageHeader } from '@/components/ui/feedback';
import { Field, Input, Select, Textarea } from '@/components/ui/form';
import { useSession } from '@/hooks/session';
import { api } from '@/lib/api';
import { toLocalInput } from '@/lib/format';
import { cn } from '@/lib/utils';
import type { AssessmentDetail, Paginated, Target } from '@/types/api';

export default function NewAssessmentPage() {
  return (
    <React.Suspense fallback={<LoadingRows rows={6} />}>
      <NewAssessmentForm />
    </React.Suspense>
  );
}

const splitHosts = (v: string) => v.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);

function NewAssessmentForm() {
  const router = useRouter();
  const params = useSearchParams();
  const qc = useQueryClient();
  const { org } = useSession();

  // Approved targets only — the API enforces this too.
  const targets = useQuery({
    queryKey: ['targets', org.id, 'approved'],
    queryFn: async () => {
      const [p, d] = await Promise.all([
        api<Paginated<Target>>('/targets', { query: { status: 'APPROVED_PASSIVE', pageSize: 100 } }),
        api<Paginated<Target>>('/targets', { query: { status: 'APPROVED_DEEP', pageSize: 100 } }),
      ]);
      return [...d.items, ...p.items];
    },
  });

  const [targetId, setTargetId] = React.useState(params.get('targetId') ?? '');
  const target = targets.data?.find((t) => t.id === targetId);
  const [name, setName] = React.useState('');
  const [mode, setMode] = React.useState<'PASSIVE' | 'DEEP'>('PASSIVE');
  const [methods, setMethods] = React.useState<TestMethod[]>(['PASSIVE_HTTP', 'TLS_INSPECTION', 'SECURITY_HEADERS', 'COOKIE_INSPECTION', 'WEBSITE_CRAWL']);
  const [include, setInclude] = React.useState('');
  const [exclude, setExclude] = React.useState('');
  const [startsAt, setStartsAt] = React.useState(() => toLocalInput(new Date()));
  const [expiresAt, setExpiresAt] = React.useState(() => toLocalInput(new Date(Date.now() + 7 * 86400_000)));
  const [rate, setRate] = React.useState(30);
  const [notes, setNotes] = React.useState('');

  React.useEffect(() => {
    if (!targets.data?.length) return;
    if (!targetId || !targets.data.some((t) => t.id === targetId)) setTargetId(targets.data[0]!.id);
  }, [targets.data, targetId]);
  React.useEffect(() => {
    if (!target) return;
    setInclude(target.domain);
    if (target.status !== 'APPROVED_DEEP') setMode('PASSIVE');
    if (target.environment === 'PRODUCTION') setRate((r) => Math.min(r, 60));
  }, [target]);

  const isProd = target?.environment === 'PRODUCTION';
  const available = TEST_METHODS.filter((m) => (mode === 'DEEP' || TEST_METHOD_INFO[m].requires === 'PASSIVE') && !(isProd && TEST_METHOD_INFO[m].stateChanging));
  React.useEffect(() => setMethods((cur) => cur.filter((m) => available.includes(m))), [mode, isProd]); // eslint-disable-line react-hooks/exhaustive-deps

  const create = useMutation({
    mutationFn: () =>
      api<{ assessment: AssessmentDetail }>('/assessments', {
        method: 'POST',
        body: {
          targetId,
          name,
          mode,
          allowedMethods: methods,
          includeScope: splitHosts(include),
          excludeScope: splitHosts(exclude),
          startsAt: new Date(startsAt).toISOString(),
          expiresAt: new Date(expiresAt).toISOString(),
          rateLimitPerMinute: rate,
          notes: notes || undefined,
        },
      }),
    onSuccess: async ({ assessment }) => {
      await qc.invalidateQueries({ queryKey: ['assessments', org.id] });
      router.push(`/assessments/${assessment.id}`);
    },
  });

  if (targets.isLoading) return <LoadingRows rows={6} />;
  if (!targets.data?.length) {
    return (
      <>
        <PageHeader title="New assessment" />
        <Card>
          <EmptyState
            icon={TargetIcon}
            title="No approved targets"
            description="A target must be ownership-verified and approved before an assessment can be scheduled."
            action={
              <Link href="/targets" className={buttonVariants()}>
                Go to targets
              </Link>
            }
          />
        </Card>
      </>
    );
  }

  const nameError = name.trim().length > 0 && name.trim().length < 3 ? 'Use at least 3 characters' : undefined;
  const canSubmit = name.trim().length >= 3 && methods.length > 0 && splitHosts(include).length > 0;

  return (
    <>
      <Link href="/assessments" className="mb-4 inline-flex items-center gap-1.5 text-sm text-muted hover:text-fg">
        <ArrowLeft className="size-4" aria-hidden /> Assessments
      </Link>
      <PageHeader title="New assessment" description="Define exactly what may be tested, where, and when. An approver with MFA must sign off before it can start." />
      <form
        className="grid max-w-4xl gap-4"
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <FormError error={create.error} />
        <Card>
          <CardHeader>
            <CardTitle>Target & mode</CardTitle>
          </CardHeader>
          <CardContent className="grid gap-4 md:grid-cols-2">
            <Field id="target" label="Target">
              <Select value={targetId} onChange={(e) => setTargetId(e.target.value)}>
                {targets.data.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.displayDomain} · {t.environment.toLowerCase().replace('_', ' ')} · {t.status === 'APPROVED_DEEP' ? 'deep' : 'passive'}
                  </option>
                ))}
              </Select>
            </Field>
            <Field id="name" label="Assessment name" error={nameError}>
              <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Q1 checkout review" />
            </Field>
            <fieldset className="md:col-span-2">
              <legend className="mb-1.5 text-[13px] font-medium text-fg">Mode</legend>
              <div className="grid gap-2 sm:grid-cols-2">
                {(['PASSIVE', 'DEEP'] as const).map((m) => {
                  const disabled = m === 'DEEP' && target?.status !== 'APPROVED_DEEP';
                  return (
                    <label
                      key={m}
                      className={cn(
                        'flex cursor-pointer gap-3 rounded-lg border p-3 text-sm',
                        mode === m ? 'border-accent bg-accent-soft' : 'border-border',
                        disabled && 'cursor-not-allowed opacity-50',
                      )}
                    >
                      <input type="radio" name="mode" className="mt-0.5 accent-[var(--accent)]" checked={mode === m} disabled={disabled} onChange={() => setMode(m)} />
                      <span>
                        <span className="block font-medium text-fg">{m === 'PASSIVE' ? 'Passive scan' : 'Deep payment testing'}</span>
                        <span className="text-muted">
                          {m === 'PASSIVE' ? 'Non-destructive public inspection.' : disabled ? 'Requires a deep-testing approval on the target.' : 'Sandbox, staging or lab payment logic tests.'}
                        </span>
                      </span>
                    </label>
                  );
                })}
              </div>
            </fieldset>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Allowed test methods</CardTitle>
              <CardDescription>
                {isProd ? 'Production target: state-changing methods are unavailable.' : 'Only selected methods may run.'} Engines for these methods ship in phases 3–5; until then jobs remain queued.
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent className="grid gap-2 sm:grid-cols-2">
            {available.map((m) => (
              <label key={m} className="flex cursor-pointer gap-3 rounded-lg border border-border p-3 text-sm hover:bg-surface-2">
                <input
                  type="checkbox"
                  className="mt-0.5 size-4 accent-[var(--accent)]"
                  checked={methods.includes(m)}
                  onChange={(e) => setMethods((cur) => (e.target.checked ? [...cur, m] : cur.filter((x) => x !== m)))}
                />
                <span>
                  <span className="block font-medium text-fg">{TEST_METHOD_INFO[m].label}</span>
                  <span className="text-muted">{TEST_METHOD_INFO[m].description}</span>
                </span>
              </label>
            ))}
            {methods.length === 0 && <p className="text-xs font-medium text-danger sm:col-span-2">Select at least one method.</p>}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Scope, window & limits</CardTitle>
              <CardDescription>Hosts must fall inside the target’s approved scope ({target?.approvedScope.join(', ')}).</CardDescription>
            </div>
          </CardHeader>
          <CardContent className="grid gap-4 md:grid-cols-2">
            <Field id="include" label="In scope" hint="One host per line.">
              <Textarea rows={3} className="font-mono text-[13px]" value={include} onChange={(e) => setInclude(e.target.value)} />
            </Field>
            <Field id="exclude" label="Explicitly excluded" hint="Optional. Exclusions win over inclusions.">
              <Textarea rows={3} className="font-mono text-[13px]" value={exclude} onChange={(e) => setExclude(e.target.value)} placeholder="admin.example.com" />
            </Field>
            <Field id="startsAt" label="Window starts">
              <Input type="datetime-local" value={startsAt} onChange={(e) => setStartsAt(e.target.value)} />
            </Field>
            <Field id="expiresAt" label="Window ends" hint="Max 90 days; must end before the owner authorization expires.">
              <Input type="datetime-local" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} />
            </Field>
            <Field id="rate" label="Rate limit (requests / minute)" hint={isProd ? 'Production maximum: 60.' : 'Maximum: 600.'}>
              <Input type="number" min={1} max={isProd ? 60 : 600} value={rate} onChange={(e) => setRate(Number(e.target.value))} />
            </Field>
            <Field id="notes" label="Notes" hint="Optional context for the approver.">
              <Textarea rows={2} value={notes} onChange={(e) => setNotes(e.target.value)} />
            </Field>
            {mode === 'DEEP' && (
              <Alert tone="info" className="md:col-span-2" title="Deep testing safeguards">
                Use sandbox credentials, synthetic accounts and test orders only. Real purchases, live payment credentials and real shipments are never part of an automated test.
              </Alert>
            )}
          </CardContent>
        </Card>
        <div className="flex justify-end gap-2">
          <Link href="/assessments" className={buttonVariants({ variant: 'ghost' })}>
            Cancel
          </Link>
          <Button type="submit" loading={create.isPending} disabled={!canSubmit}>
            Submit for approval
          </Button>
        </div>
      </form>
    </>
  );
}
