'use client';

import { TEST_METHOD_INFO } from '@paymentproof/shared-types';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, Ban, CheckCircle2, Play } from 'lucide-react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import * as React from 'react';
import { CrawlReportViewer, SeverityBadge } from '@/components/scans/crawl-report-viewer';
import { AssessmentStatusBadge, EnvBadge, JobStatusBadge, TargetStatusBadge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Alert, ErrorState, FormError, LoadingRows, PageHeader } from '@/components/ui/feedback';
import { Field, Textarea } from '@/components/ui/form';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { useSession } from '@/hooks/session';
import { api } from '@/lib/api';
import { formatDateTime } from '@/lib/format';
import type { AssessmentDetail, AssessmentResultsPayload, WebsiteCrawlReport } from '@/types/api';

export default function AssessmentDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { org, can, me, timeZone } = useSession();
  const qc = useQueryClient();
  const key = ['assessment', org.id, id];
  const q = useQuery({
    queryKey: key,
    queryFn: () => api<{ assessment: AssessmentDetail }>(`/assessments/${id}`),
    // Poll while jobs are in flight so the dashboard reflects real job status.
    refetchInterval: (query) => (query.state.data?.assessment.status === 'RUNNING' ? 5000 : false),
  });
  const resultsQuery = useQuery({
    queryKey: ['assessment-results', org.id, id, q.data?.assessment.status],
    queryFn: () => api<AssessmentResultsPayload>(`/assessments/${id}/results`),
    enabled: Boolean(q.data?.assessment && ['RUNNING', 'COMPLETED'].includes(q.data.assessment.status)),
    refetchInterval: q.data?.assessment.status === 'RUNNING' ? 5000 : false,
  });
  const done = async (data?: { assessment: AssessmentDetail }) => {
    if (data) qc.setQueryData(key, data);
    await qc.invalidateQueries({ queryKey: ['assessments', org.id] });
    await qc.invalidateQueries({ queryKey: ['overview', org.id] });
  };
  const start = useMutation({ mutationFn: () => api<{ assessment: AssessmentDetail }>(`/assessments/${id}/start`, { method: 'POST' }), onSuccess: done });
  const cancel = useMutation({ mutationFn: () => api<{ assessment: AssessmentDetail }>(`/assessments/${id}/cancel`, { method: 'POST' }), onSuccess: done });

  if (q.isLoading) return <LoadingRows rows={6} />;
  if (q.isError) return <Card><ErrorState error={q.error} onRetry={() => q.refetch()} /></Card>;
  const a = q.data!.assessment;
  const include = a.scopeRules.filter((r) => r.type === 'INCLUDE');
  const exclude = a.scopeRules.filter((r) => r.type === 'EXCLUDE');
  const active = ['PENDING_APPROVAL', 'APPROVED', 'RUNNING'].includes(a.status);
  const notYetOpen = new Date(a.startsAt) > new Date();

  const timeline: Array<[string, string | null]> = [
    ['Created', a.createdAt],
    ['Approved', a.approvedAt],
    ['Started', a.startedAt],
    [a.status === 'COMPLETED' ? 'Completed' : a.status === 'CANCELLED' ? 'Cancelled' : a.status === 'EXPIRED' ? 'Expired' : 'Finished', a.completedAt],
  ];

  return (
    <>
      <Link href="/assessments" className="mb-4 inline-flex items-center gap-1.5 text-sm text-muted hover:text-fg">
        <ArrowLeft className="size-4" aria-hidden /> Assessments
      </Link>
      <PageHeader
        title={a.name}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs">{a.reference}</span>
            <AssessmentStatusBadge status={a.status} />
            <span>{a.mode === 'DEEP' ? 'Deep testing' : 'Passive scan'}</span>
          </span>
        }
        actions={
          <>
            {a.status === 'APPROVED' && can('assessment.execute') && (
              <Button onClick={() => start.mutate()} loading={start.isPending} disabled={notYetOpen} title={notYetOpen ? 'The approved window has not opened yet' : undefined}>
                <Play /> Start
              </Button>
            )}
            {active && can('assessment.execute') && (
              <Button
                variant="secondary"
                loading={cancel.isPending}
                onClick={() => {
                  if (window.confirm('Cancel this assessment? Queued and running jobs are stopped.')) cancel.mutate();
                }}
              >
                <Ban /> Cancel
              </Button>
            )}
          </>
        }
      />
      <div className="mb-4 space-y-3">
        <FormError error={start.error ?? cancel.error} />
        {a.status === 'RUNNING' && a.scanJobs.every((j) => j.status === 'QUEUED') && (
          <Alert tone="info" title="Jobs queued">
            Scan jobs are recorded and waiting for a scanner worker. The scanning engines arrive in implementation phase 3; until then jobs remain queued and no requests are sent
            to the target.
          </Alert>
        )}
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          {a.status === 'PENDING_APPROVAL' && can('assessment.approve') && <ApprovePanel assessment={a} onDone={done} mfaEnabled={me.user.mfaEnabled} />}
          <Card>
            <CardHeader>
              <div>
                <CardTitle>Scan jobs</CardTitle>
                <CardDescription>One job per approved method. Status is live from the job table.</CardDescription>
              </div>
            </CardHeader>
            {a.scanJobs.length === 0 ? (
              <CardContent>
                <p className="text-sm text-muted">Jobs are created when the assessment starts.</p>
              </CardContent>
            ) : (
              <Table>
                <THead>
                  <TR>
                    <TH>Method</TH>
                    <TH>Status</TH>
                    <TH>Progress</TH>
                    <TH className="hidden md:table-cell">Finished</TH>
                  </TR>
                </THead>
                <TBody>
                  {a.scanJobs.map((j) => (
                    <TR key={j.id}>
                      <TD>{TEST_METHOD_INFO[j.method].label}</TD>
                      <TD>
                        <JobStatusBadge status={j.status} />
                        {j.error && <p className="mt-1 text-xs text-danger">{j.error}</p>}
                      </TD>
                      <TD className="tabular text-muted">{j.progress}%</TD>
                      <TD className="hidden text-muted md:table-cell">{formatDateTime(j.finishedAt, timeZone)}</TD>
                    </TR>
                  ))}
                </TBody>
              </Table>
            )}
          </Card>
          {(() => {
            const crawlRes = resultsQuery.data?.results.find((r) => r.module === 'website_crawl');
            const crawlData = crawlRes?.data?.data as unknown as WebsiteCrawlReport | undefined;
            return crawlData && crawlData.pages ? <CrawlReportViewer report={crawlData} /> : null;
          })()}
          {resultsQuery.data && resultsQuery.data.findings.length > 0 && (
            <Card>
              <CardHeader>
                <div>
                  <CardTitle>Observed findings ({resultsQuery.data.findings.length})</CardTitle>
                  <CardDescription>Confirmed observations recorded across all executed scan modules.</CardDescription>
                </div>
              </CardHeader>
              <Table>
                <THead>
                  <TR>
                    <TH>Finding</TH>
                    <TH>Severity</TH>
                    <TH className="hidden md:table-cell">Recommendation</TH>
                  </TR>
                </THead>
                <TBody>
                  {resultsQuery.data.findings.map((f) => (
                    <TR key={f.id}>
                      <TD>
                        <p className="font-medium text-fg">{f.title}</p>
                        <p className="mt-0.5 text-xs text-muted">{f.description}</p>
                      </TD>
                      <TD>
                        <SeverityBadge severity={f.severity} />
                      </TD>
                      <TD className="hidden text-xs text-muted md:table-cell">{f.recommendation}</TD>
                    </TR>
                  ))}
                </TBody>
              </Table>
            </Card>
          )}
          <Card>
            <CardHeader>
              <CardTitle>Authorized scope</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-4 text-sm md:grid-cols-2">
              <div>
                <p className="mb-1.5 text-xs font-medium text-muted">In scope</p>
                <ul className="space-y-1 font-mono text-[13px]">
                  {include.map((r) => (
                    <li key={r.id}>{r.hostPattern}</li>
                  ))}
                </ul>
              </div>
              <div>
                <p className="mb-1.5 text-xs font-medium text-muted">Excluded</p>
                {exclude.length ? (
                  <ul className="space-y-1 font-mono text-[13px]">
                    {exclude.map((r) => (
                      <li key={r.id}>{r.hostPattern}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-muted">None</p>
                )}
              </div>
              <div className="md:col-span-2">
                <p className="mb-1.5 text-xs font-medium text-muted">Allowed methods</p>
                <div className="flex flex-wrap gap-1.5">
                  {a.allowedMethods.map((m) => (
                    <span key={m} className="rounded-md bg-surface-2 px-2 py-0.5 text-xs text-fg">
                      {TEST_METHOD_INFO[m].label}
                    </span>
                  ))}
                </div>
              </div>
            </CardContent>
          </Card>
        </div>

        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Summary</CardTitle>
            </CardHeader>
            <CardContent>
              <dl className="grid gap-3 text-sm">
                <div>
                  <dt className="text-xs text-faint">Target</dt>
                  <dd className="mt-0.5">
                    <Link href={`/targets/${a.target.id}`} className="font-medium text-fg hover:text-accent">
                      {a.target.displayDomain}
                    </Link>
                    <span className="mt-1 flex gap-1.5">
                      <EnvBadge env={a.target.environment} />
                      <TargetStatusBadge status={a.target.status} />
                    </span>
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-faint">Window</dt>
                  <dd className="mt-0.5 text-fg">
                    {formatDateTime(a.startsAt, timeZone)}
                    <br />→ {formatDateTime(a.expiresAt, timeZone)}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-faint">Limits</dt>
                  <dd className="mt-0.5 text-fg">
                    {a.rateLimitPerMinute} req/min · concurrency {a.maxConcurrency}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-faint">Owner</dt>
                  <dd className="mt-0.5 text-fg">{a.owner.name}</dd>
                </div>
                {a.notes && (
                  <div>
                    <dt className="text-xs text-faint">Notes</dt>
                    <dd className="mt-0.5 whitespace-pre-wrap text-fg">{a.notes}</dd>
                  </div>
                )}
              </dl>
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>Timeline</CardTitle>
            </CardHeader>
            <CardContent>
              <ol className="relative space-y-4 border-l border-border pl-5 text-sm">
                {timeline.map(([label, at]) => (
                  <li key={label} className="relative">
                    <span className={`absolute -left-[25px] top-1 size-2.5 rounded-full ${at ? 'bg-accent' : 'bg-surface-3'}`} aria-hidden />
                    <p className={at ? 'font-medium text-fg' : 'text-faint'}>{label}</p>
                    <p className="text-xs text-muted">{at ? formatDateTime(at, timeZone) : 'Pending'}</p>
                  </li>
                ))}
              </ol>
            </CardContent>
          </Card>
          {a.authorizationRecord && (
            <Card>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <CheckCircle2 className="size-4 text-ok" aria-hidden /> Authorization record
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-2 text-sm">
                <p className="text-fg">
                  Approved by {a.approvedBy?.name} ({a.authorizationRecord.authorizerTitle.toLowerCase().replace('_', ' ')})
                </p>
                <p className="text-xs text-muted">{formatDateTime(a.approvedAt, timeZone)}</p>
                <p className="text-xs text-faint">Attestation SHA-256</p>
                <code className="block break-all font-mono text-xs text-muted">{a.authorizationRecord.attestationHash}</code>
              </CardContent>
            </Card>
          )}
        </div>
      </div>
    </>
  );
}

function ApprovePanel({ assessment, onDone, mfaEnabled }: { assessment: AssessmentDetail; onDone: (d: { assessment: AssessmentDetail }) => Promise<void>; mfaEnabled: boolean }) {
  const [text, setText] = React.useState('');
  const approve = useMutation({
    mutationFn: () => api<{ assessment: AssessmentDetail }>(`/assessments/${assessment.id}/approve`, { method: 'POST', body: { attestationText: text } }),
    onSuccess: onDone,
  });
  return (
    <Card className="border-warn/40">
      <CardHeader>
        <div>
          <CardTitle>Approval required</CardTitle>
          <CardDescription>Review scope, methods and window. Approval creates an immutable, hashed authorization record.</CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            approve.mutate();
          }}
        >
          {!mfaEnabled && (
            <Alert tone="warning" title="MFA required">
              <Link className="font-medium underline" href="/settings#mfa">
                Enable multi-factor authentication
              </Link>{' '}
              to approve assessments.
            </Alert>
          )}
          <FormError error={approve.error} />
          <Field id="approval-attestation" label="Approval statement" hint="At least 20 characters.">
            <Textarea value={text} onChange={(e) => setText(e.target.value)} placeholder="Scope, methods and window reviewed; testing approved as specified." />
          </Field>
          <div className="flex justify-end">
            <Button type="submit" loading={approve.isPending} disabled={!mfaEnabled || text.trim().length < 20}>
              Approve assessment
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
