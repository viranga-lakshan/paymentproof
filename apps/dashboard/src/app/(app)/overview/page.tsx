'use client';

import { useQuery } from '@tanstack/react-query';
import { ArrowRight, CheckCircle2, Circle } from 'lucide-react';
import Link from 'next/link';
import { MeterList, SeverityBarChart, WeeklyActivityChart } from '@/components/charts/charts';
import { buttonVariants } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { ErrorState, PageHeader, Skeleton } from '@/components/ui/feedback';
import { useSession } from '@/hooks/session';
import { api } from '@/lib/api';
import { humanize, relativeTime } from '@/lib/format';
import { cn } from '@/lib/utils';
import type { Overview } from '@/types/api';

const CARDS: Array<{ key: keyof Overview['cards']; label: string; hint: string; emphasis?: boolean }> = [
  { key: 'totalTargets', label: 'Registered targets', hint: 'All environments' },
  { key: 'verifiedDomains', label: 'Verified domains', hint: 'Ownership proven & current' },
  { key: 'activeAssessments', label: 'Active assessments', hint: 'Currently running' },
  { key: 'completedAssessments', label: 'Completed assessments', hint: 'All time' },
  { key: 'confirmedVulnerabilities', label: 'Confirmed vulnerabilities', hint: 'Evidence-backed only', emphasis: true },
  { key: 'criticalFindings', label: 'Critical findings', hint: 'Excludes false positives', emphasis: true },
  { key: 'unresolvedFindings', label: 'Unresolved findings', hint: 'Confirmed, suspected or in review' },
  { key: 'generatedReports', label: 'Generated reports', hint: 'PDF, JSON & CSV' },
];

const FINDING_STATUS_ORDER = ['CONFIRMED', 'SUSPECTED', 'NEEDS_MANUAL_REVIEW', 'FIXED', 'RETEST_PASSED', 'FALSE_POSITIVE', 'NOT_TESTED'];
const TARGET_STATUS_ORDER = ['PENDING_VERIFICATION', 'VERIFICATION_REQUIRED', 'VERIFIED', 'APPROVED_PASSIVE', 'APPROVED_DEEP', 'EXPIRED', 'SUSPENDED'];

export default function OverviewPage() {
  const { org } = useSession();
  const q = useQuery({ queryKey: ['overview', org.id], queryFn: () => api<Overview>('/dashboard/overview') });

  return (
    <>
      <PageHeader title="Overview" description={`Security posture for ${org.name}. Every figure is computed live from your organization’s data.`} />
      {q.isError ? (
        <Card>
          <ErrorState error={q.error} onRetry={() => q.refetch()} />
        </Card>
      ) : (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            {CARDS.map((c) => (
              <Card key={c.key} className="px-5 py-4">
                <p className="text-[13px] font-medium text-muted">{c.label}</p>
                {q.data ? (
                  <p className={cn('tabular mt-2 text-[30px] font-semibold leading-none tracking-tight', c.emphasis && q.data.cards[c.key] > 0 ? 'text-danger' : 'text-fg')}>
                    {q.data.cards[c.key]}
                  </p>
                ) : (
                  <Skeleton className="mt-2 h-8 w-16" />
                )}
                <p className="mt-2 text-xs text-faint">{c.hint}</p>
              </Card>
            ))}
          </div>

          {q.data && q.data.cards.totalTargets === 0 && <GettingStarted />}

          <div className="mt-6 grid gap-4 xl:grid-cols-3">
            <Card className="xl:col-span-2">
              <CardHeader>
                <div>
                  <CardTitle>Findings by severity</CardTitle>
                  <CardDescription>Open and resolved findings, excluding false positives.</CardDescription>
                </div>
              </CardHeader>
              <CardContent>
                {!q.data ? (
                  <Skeleton className="h-56" />
                ) : q.data.findingsBySeverity.length === 0 ? (
                  <EmptyChart text="No findings recorded yet. Findings appear once scanners and payment tests run against approved assessments." />
                ) : (
                  <SeverityBarChart data={q.data.findingsBySeverity} />
                )}
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Remediation progress</CardTitle>
                  <CardDescription>Findings by status.</CardDescription>
                </div>
              </CardHeader>
              <CardContent>
                {!q.data ? (
                  <Skeleton className="h-56" />
                ) : (
                  <MeterList
                    emptyLabel="Nothing to remediate yet."
                    rows={FINDING_STATUS_ORDER.map((s) => ({ key: s, label: humanize(s), count: q.data.findingsByStatus.find((r) => r.status === s)?.count ?? 0 })).filter((r) => r.count > 0)}
                  />
                )}
              </CardContent>
            </Card>
          </div>

          <div className="mt-4 grid gap-4 xl:grid-cols-3">
            <Card className="xl:col-span-2">
              <CardHeader>
                <div>
                  <CardTitle>Assessment activity</CardTitle>
                  <CardDescription>Assessments created per week (UTC), last 12 weeks.</CardDescription>
                </div>
              </CardHeader>
              <CardContent>
                {!q.data ? (
                  <Skeleton className="h-56" />
                ) : q.data.assessmentActivity.every((w) => w.created === 0) ? (
                  <EmptyChart text="No assessments in the last 12 weeks." />
                ) : (
                  <WeeklyActivityChart data={q.data.assessmentActivity} />
                )}
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Targets by status</CardTitle>
                  <CardDescription>Verification and approval state.</CardDescription>
                </div>
              </CardHeader>
              <CardContent>
                {!q.data ? (
                  <Skeleton className="h-56" />
                ) : (
                  <MeterList
                    emptyLabel="No targets registered."
                    rows={TARGET_STATUS_ORDER.map((s) => ({ key: s, label: humanize(s), count: q.data.targetsByStatus.find((r) => r.status === s)?.count ?? 0 })).filter((r) => r.count > 0)}
                  />
                )}
              </CardContent>
            </Card>
          </div>

          {q.data && q.data.recentActivity.length > 0 && (
            <Card className="mt-4">
              <CardHeader>
                <CardTitle>Recent activity</CardTitle>
                <Link href="/audit-logs" className="inline-flex items-center gap-1 text-sm font-medium text-accent hover:underline">
                  Audit log <ArrowRight className="size-3.5" aria-hidden />
                </Link>
              </CardHeader>
              <CardContent>
                <ul className="divide-y divide-border">
                  {q.data.recentActivity.map((a) => (
                    <li key={a.id} className="flex items-center justify-between gap-4 py-2.5 text-sm">
                      <span className="min-w-0 truncate">
                        <span className="font-mono text-[13px] text-fg">{a.action}</span>
                        <span className="text-muted"> · {a.actor?.name ?? 'System'}</span>
                      </span>
                      <span className="shrink-0 text-xs text-faint">{relativeTime(a.createdAt)}</span>
                    </li>
                  ))}
                </ul>
              </CardContent>
            </Card>
          )}
        </>
      )}
    </>
  );
}

function EmptyChart({ text }: { text: string }) {
  return (
    <div className="grid h-56 place-items-center rounded-lg border border-dashed border-border px-6 text-center text-sm text-muted">
      <p className="max-w-sm">{text}</p>
    </div>
  );
}

function GettingStarted() {
  const { me } = useSession();
  const intakeHref = me.user.platformRole === 'SUPER_ADMIN' ? '/admin/deep-scans' : '/deep-scans';
  const steps = [
    { done: true, label: 'Create your organization' },
    { done: me.user.mfaEnabled, label: 'Enable multi-factor authentication', href: '/settings#mfa' },
    { done: false, label: 'Submit a website you own or are authorized to test', href: intakeHref },
    { done: false, label: 'Complete manual authorization and scope review' },
    { done: false, label: 'Run approved passive or deep security checks', href: '/scanner' },
  ];
  return (
    <Card className="mt-6">
      <CardHeader>
        <div>
          <CardTitle>Get started</CardTitle>
          <CardDescription>PaymentProof only tests websites whose authorization and scope have been reviewed and approved.</CardDescription>
        </div>
        <Link href={intakeHref} className={buttonVariants({ size: 'sm' })}>
          {me.user.platformRole === 'SUPER_ADMIN' ? 'Website intake' : 'View scope'}
        </Link>
      </CardHeader>
      <CardContent>
        <ol className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
          {steps.map((s, i) => (
            <li key={s.label} className="flex gap-2.5 rounded-lg bg-surface-2 p-3 text-sm">
              {s.done ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-ok" aria-label="Done" /> : <Circle className="mt-0.5 size-4 shrink-0 text-faint" aria-label="To do" />}
              <span className={cn(s.done ? 'text-muted line-through' : 'text-fg')}>
                <span className="sr-only">Step {i + 1}: </span>
                {s.href && !s.done ? (
                  <Link href={s.href} className="hover:underline">
                    {s.label}
                  </Link>
                ) : (
                  s.label
                )}
              </span>
            </li>
          ))}
        </ol>
      </CardContent>
    </Card>
  );
}
