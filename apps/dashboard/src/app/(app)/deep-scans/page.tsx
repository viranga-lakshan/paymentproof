'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Clock3, Play, ShieldCheck } from 'lucide-react';
import * as React from 'react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { EmptyState, FormError, PageHeader } from '@/components/ui/feedback';
import { useSession } from '@/hooks/session';
import { ApiError, api } from '@/lib/api';

type DeepScanRequest = {
  id: string;
  companyName: string;
  websiteUrl: string;
  websiteHost: string;
  status: string;
  approvedModules: string[] | null;
  expiresAt: string | null;
};

type SqlFinding = {
  code: string;
  title: string;
  severity: string;
  confidence: string;
  classification?: 'CONFIRMED' | 'POTENTIAL' | 'INFORMATIONAL' | string;
  description: string;
  recommendation: string;
  attackerNarrative?: string;
  evidence: Record<string, string | number | boolean>;
};

type ModuleStatusItem = {
  module: string;
  label: string;
  status: 'COMPLETED' | 'CONFIGURATION_MISSING' | 'NOT_TESTED' | 'FAILED' | string;
  summary: string;
  findingCount: number;
};

type SqlRunResult = {
  module: string;
  summary: string;
  scopeNote: string;
  testedParameters: number;
  requestsSent: number;
  tested: Array<Record<string, string | number>>;
  moduleStatuses?: ModuleStatusItem[];
  findings: SqlFinding[];
  callbackIds?: string[];
  findingDelta?: { new: string[]; persistent: string[]; resolved: string[] };
  riskRating?: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'MINIMAL' | string;
  postureScore?: number;
  executiveNarrative?: string;
  tokenCapabilities?: Array<{ path: string; withTokenReachable: boolean; withoutTokenReachable: boolean; sensitive: boolean }>;
};

type DeepScanRun = {
  id: string;
  requestId: string;
  status: 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED' | string;
  results: SqlRunResult | null;
  error: string | null;
  startedAt: string;
  completedAt: string | null;
  retestOfRunId?: string | null;
  ssrfCallbacks?: Array<{ id: string; hitCount: number; firstSeenAt: string | null; lastSeenAt: string | null; expiresAt: string }>;
};

function moduleStatusTone(status: string): 'ok' | 'danger' | 'warn' | 'neutral' {
  if (status === 'COMPLETED' || status === 'READY') return 'ok';
  if (status === 'FAILED' || status === 'ERROR') return 'danger';
  if (status === 'CONFIGURATION_MISSING' || status === 'NOT_VERIFIED' || status === 'RUNNING') return 'warn';
  return 'neutral';
}
function statusTone(status: string): 'ok' | 'warn' | 'danger' | 'accent' {
  if (status === 'COMPLETED') return 'ok';
  if (status === 'FAILED') return 'danger';
  if (status === 'QUEUED' || status === 'RUNNING') return 'warn';
  return 'accent';
}
function riskRatingTone(rating: string): 'ok' | 'warn' | 'danger' | 'neutral' {
  if (rating === 'CRITICAL' || rating === 'HIGH') return 'danger';
  if (rating === 'MEDIUM') return 'warn';
  if (rating === 'LOW' || rating === 'MINIMAL') return 'ok';
  return 'neutral';
}

function findingTone(severity: string): 'danger' | 'warn' | 'info' | 'neutral' {
  if (severity === 'CRITICAL' || severity === 'HIGH') return 'danger';
  if (severity === 'MEDIUM') return 'warn';
  if (severity === 'LOW') return 'info';
  return 'neutral';
}

function DatabaseMetadataPanel({ requestId, orgId, retestOfRunId }: { requestId: string; orgId: string; retestOfRunId?: string }) {
  const qc = useQueryClient();
  const [connectionString, setConnectionString] = React.useState('');
  const [saved, setSaved] = React.useState(false);
  const [result, setResult] = React.useState<{ summary: string; findings: Array<{ code: string; title: string; severity: string; description: string; recommendation: string }> } | null>(null);
  const save = useMutation({
    mutationFn: () => api(`/deep-scan-requests/${requestId}/database-metadata-config`, { method: 'POST', body: { connectionString } }),
    onSuccess: () => { setConnectionString(''); setSaved(true); },
  });
  const run = useMutation({
    mutationFn: () => api<{ run: { results: NonNullable<typeof result> } }>(`/deep-scan-requests/${requestId}/database-metadata-review`, { method: 'POST', body: { retestOfRunId } }),
    onSuccess: async (response) => { setResult(response.run.results); await qc.invalidateQueries({ queryKey: ['deep-scan-runs', orgId] }); },
  });
  return (
    <div className="space-y-3 rounded-lg border border-border p-3">
      <div><h3 className="text-sm font-semibold">Read-only PostgreSQL metadata review</h3><p className="text-xs text-muted">Use a dedicated read-only database role and TLS connection. The hostname must be allow-listed by the PaymentProof operator. The connector queries PostgreSQL catalogs only and does not read application rows.</p></div>
      <label className="block text-xs">Read-only PostgreSQL connection string<input type="password" autoComplete="off" className="mt-1 h-9 w-full rounded-md border border-border bg-bg px-2 text-sm" placeholder="postgresql://readonly:***@db.example.com:5432/app?sslmode=require" value={connectionString} onChange={(e)=>setConnectionString(e.target.value)} /></label>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="secondary" onClick={()=>save.mutate()} loading={save.isPending} disabled={!connectionString.startsWith('postgres')}>Encrypt and save connector</Button>
        <Button size="sm" onClick={()=>run.mutate()} loading={run.isPending} disabled={run.isPending}>{retestOfRunId ? 'Retest latest database review' : 'Run metadata review'}</Button>
      </div>
      <FormError error={save.error ?? run.error} />
      {saved && <p className="text-xs text-muted">Connector saved encrypted at rest. The connection string was cleared from this form.</p>}
      {result && <div className="space-y-2 text-xs"><strong>{result.summary}</strong>{result.findings.map((finding)=><div key={finding.code+finding.title} className="rounded bg-surface-2 p-2"><strong>{finding.severity} · {finding.title}</strong><p className="mt-1">{finding.description}</p><p className="mt-1">Fix: {finding.recommendation}</p></div>)}</div>}
    </div>
  );
}

function ApiAuthzTestPanel({ requestId, orgId, retestOfRunId }: { requestId: string; orgId: string; retestOfRunId?: string }) {
  const qc = useQueryClient();
  const [unauthenticatedPath, setUnauthenticatedPath] = React.useState('/api/me');
  const [ownerResourcePath, setOwnerResourcePath] = React.useState('');
  const [crossTenantResourcePath, setCrossTenantResourcePath] = React.useState('');
  const [ownerBearerToken, setOwnerBearerToken] = React.useState('');
  const [otherTenantBearerToken, setOtherTenantBearerToken] = React.useState('');
  const [result, setResult] = React.useState<{ summary: string; scopeNote: string; findings: Array<{ code: string; title: string; severity: string; description: string }> } | null>(null);
  const run = useMutation({
    mutationFn: () => api<{ run: { results: NonNullable<typeof result> } }>(`/deep-scan-requests/${requestId}/api-authz-test`, {
      method: 'POST',
      body: { unauthenticatedPath, ownerResourcePath, crossTenantResourcePath, ownerBearerToken, otherTenantBearerToken, retestOfRunId },
    }),
    onSuccess: async (response) => { setResult(response.run.results); setOwnerBearerToken(''); setOtherTenantBearerToken(''); await qc.invalidateQueries({ queryKey: ['deep-scan-runs', orgId] }); },
  });
  return (
    <div className="space-y-3 rounded-lg border border-border p-3">
      <div><h3 className="text-sm font-semibold">Read-only API authentication / IDOR check</h3><p className="text-xs text-muted">Use only owner-provided least-privilege test accounts and synthetic staging records. Tokens are sent for this request only and are not stored.</p></div>
      <div className="grid gap-2 md:grid-cols-2">
        <label className="text-xs">Protected unauthenticated GET path<input className="mt-1 h-9 w-full rounded-md border border-border bg-bg px-2 text-sm" value={unauthenticatedPath} onChange={(e)=>setUnauthenticatedPath(e.target.value)} /></label>
        <label className="text-xs">Owner's own resource GET path<input className="mt-1 h-9 w-full rounded-md border border-border bg-bg px-2 text-sm" placeholder="/api/tenants/A/records/TEST-1" value={ownerResourcePath} onChange={(e)=>setOwnerResourcePath(e.target.value)} /></label>
        <label className="text-xs">Other tenant's synthetic resource GET path<input className="mt-1 h-9 w-full rounded-md border border-border bg-bg px-2 text-sm" placeholder="/api/tenants/A/records/TEST-2" value={crossTenantResourcePath} onChange={(e)=>setCrossTenantResourcePath(e.target.value)} /></label>
        <label className="text-xs">Tenant A test bearer token<input type="password" autoComplete="off" className="mt-1 h-9 w-full rounded-md border border-border bg-bg px-2 text-sm" value={ownerBearerToken} onChange={(e)=>setOwnerBearerToken(e.target.value)} /></label>
        <label className="text-xs">Tenant B test bearer token<input type="password" autoComplete="off" className="mt-1 h-9 w-full rounded-md border border-border bg-bg px-2 text-sm" value={otherTenantBearerToken} onChange={(e)=>setOtherTenantBearerToken(e.target.value)} /></label>
      </div>
      <Button size="sm" onClick={()=>run.mutate()} loading={run.isPending} disabled={!ownerResourcePath.startsWith('/') || !crossTenantResourcePath.startsWith('/') || !ownerBearerToken || !otherTenantBearerToken}>{retestOfRunId ? 'Retest latest API assessment' : 'Run three read-only GET checks'}</Button>
      <FormError error={run.error} />
      {result && <div className="space-y-2 text-xs"><p>{result.summary}</p><p className="text-muted">{result.scopeNote}</p>{result.findings.map((finding)=><div key={finding.code} className="rounded bg-surface-2 p-2"><strong>{finding.severity} · {finding.title}</strong><p className="mt-1">{finding.description}</p></div>)}</div>}
    </div>
  );
}

export default function DeepScanAccessPage() {
  const { org } = useSession();
  const qc = useQueryClient();
  const [reportIds, setReportIds] = React.useState<Record<string, string>>({});
  const requests = useQuery({
    queryKey: ['deep-scan-requests', org.id],
    queryFn: () => api<{ items: DeepScanRequest[] }>('/deep-scan-requests'),
  });
  const runs = useQuery({
    queryKey: ['deep-scan-runs', org.id],
    queryFn: () => api<{ items: DeepScanRun[] }>('/deep-scan-requests/runs'),
    refetchInterval: (query) =>
      query.state.data?.items.some((item) => item.status === 'QUEUED' || item.status === 'RUNNING') ? 2500 : false,
  });

  const startRun = useMutation({
    mutationFn: (requestId: string) =>
      api<{ run: { id: string; status: string } }>(`/deep-scan-requests/${requestId}/run`, { method: 'POST', body: {} }),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['deep-scan-runs', org.id] });
    },
  });

  const generateReport = useMutation({
    mutationFn: (runId: string) => api<{ report: { id: string; sha256: string } }>(`/deep-scan-requests/runs/${runId}/reports`, { method: 'POST', body: {} }),
    onSuccess: (response, runId) => setReportIds((current) => ({ ...current, [runId]: response.report.id })),
  });

  const downloadReport = useMutation({
    mutationFn: async (reportId: string) => {
      const res = await fetch(`/api/v1/deep-scan-requests/reports/${reportId}.pdf`, {
        credentials: 'same-origin',
        headers: { 'x-organization-id': org.id },
      });
      if (!res.ok) {
        const text = await res.text();
        const err = (text ? (JSON.parse(text) as { error?: { code?: string; message?: string } }) : undefined)?.error;
        throw new ApiError(res.status, err?.code ?? 'HTTP_ERROR', err?.message ?? `Download failed (${res.status})`);
      }
      const blob = await res.blob();
      const objectUrl = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = objectUrl;
      link.download = `paymentproof-report-${reportId}.pdf`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(objectUrl);
    },
  });

  const retestRun = useMutation({
    mutationFn: (runId: string) =>
      api<{ run: { id: string; status: string; retestOfRunId: string } }>(`/deep-scan-requests/runs/${runId}/retest`, { method: 'POST', body: {} }),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['deep-scan-runs', org.id] });
    },
  });

  const approved = requests.data?.items.filter(
    (item) => item.status === 'APPROVED' && Boolean(item.expiresAt) && new Date(item.expiresAt!).getTime() > Date.now(),
  ) ?? [];
  const runItems = runs.data?.items ?? [];

  return (
    <>
      <PageHeader
        title="Authorized Deep Security Assessments"
        description="Run only the separately approved, bounded SQL injection, inert reflected-input and external SSRF callback modules against the reviewed host scope and active authorization window."
      />
      <FormError error={requests.error} />
      <FormError error={runs.error} />
      <FormError error={startRun.error} />
      <FormError error={retestRun.error} />
      <FormError error={generateReport.error} />
      <FormError error={downloadReport.error} />

      {approved.length === 0 && !requests.isLoading ? (
        <Card>
          <EmptyState
            icon={ShieldCheck}
            title="No approved deep-assessment access"
            description="Send the PaymentProof team your website details and signed authorization document. An administrator must review and approve the scope before a deep assessment can be started."
          />
        </Card>
      ) : (
        <div className="space-y-4">
          {approved.map((item) => {
            const modules = item.approvedModules ?? [];
            const sqlApproved = modules.includes('SQL_INJECTION_SAFE');
            const xssApproved = modules.includes('XSS_REFLECTION_SAFE');
            const ssrfApproved = modules.includes('SSRF_CALLBACK_SAFE');
            const canRunAssessment = sqlApproved || xssApproved || ssrfApproved;
            const activeRun = runItems.find((run) => run.requestId === item.id && (run.status === 'QUEUED' || run.status === 'RUNNING'));
            const itemRuns = runItems.filter((run) => run.requestId === item.id);
            const apiRetestParentId = itemRuns.find((run) => run.status === 'COMPLETED' && run.results?.module === 'api_authz_read_only')?.id;
            const databaseRetestParentId = itemRuns.find((run) => run.status === 'COMPLETED' && run.results?.module === 'database_metadata_readonly')?.id;
            return (
              <Card key={item.id}>
                <CardHeader>
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <CardTitle>{item.companyName}</CardTitle>
                      <CardDescription className="break-all font-mono">{item.websiteUrl}</CardDescription>
                    </div>
                    <Badge tone="ok">Approved</Badge>
                  </div>
                </CardHeader>
                <CardContent className="space-y-3">
                  <div className="flex flex-wrap gap-2 text-xs text-muted">
                    <span>Approved host: {item.websiteHost}</span>
                    <span>·</span>
                    <span>Expires: {item.expiresAt ? new Date(item.expiresAt).toLocaleString() : 'Not set'}</span>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {modules.map((module) => <Badge key={module}>{module.replaceAll('_', ' ')}</Badge>)}
                  </div>
                  {modules.includes('API_SECURITY') && <ApiAuthzTestPanel requestId={item.id} orgId={org.id} retestOfRunId={apiRetestParentId} />}
                  {modules.includes('DATABASE_METADATA') && <DatabaseMetadataPanel requestId={item.id} orgId={org.id} retestOfRunId={databaseRetestParentId} />}
                  {canRunAssessment ? (
                    <div className="flex flex-wrap items-center gap-3">
                      <Button
                        onClick={() => startRun.mutate(item.id)}
                        loading={startRun.isPending && startRun.variables === item.id}
                        disabled={Boolean(activeRun) || startRun.isPending}
                      >
                        <Play className="size-4" /> Run approved security assessment
                      </Button>
                      {activeRun && (
                        <Badge tone={statusTone(activeRun.status)}>
                          {activeRun.status === 'QUEUED' ? 'Waiting in queue' : 'Assessment running'}
                        </Badge>
                      )}
                    </div>
                  ) : (
                    <p className="text-sm text-muted">No queued scan module (SQL, reflected-input or SSRF callback) was approved. Use the separate API and database review panels above when those modules are approved. Ask the administrator to review an updated authorization request.</p>
                  )}

                  {itemRuns.length > 0 && (
                    <div className="space-y-3 border-t border-border pt-3">
                      <h3 className="text-sm font-semibold">Assessment history</h3>
                      {itemRuns.map((run) => (
                        <div key={run.id} className="space-y-2 rounded-md border border-border p-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2 text-xs text-muted">
                              <Clock3 className="size-3.5" />
                              {new Date(run.startedAt).toLocaleString()}
                              {run.retestOfRunId && <span>· Retest of {run.retestOfRunId.slice(0, 8)}</span>}
                            </div>
                            <div className="flex items-center gap-2">
                              <Badge tone={statusTone(run.status)}>{run.status}</Badge>
                              {run.status === 'COMPLETED' && !reportIds[run.id] && (
                                <Button size="sm" variant="secondary" loading={generateReport.isPending && generateReport.variables === run.id} disabled={generateReport.isPending} onClick={() => generateReport.mutate(run.id)}>Generate immutable PDF</Button>
                              )}
                              {reportIds[run.id] && (
                                <button type="button" className="cursor-pointer text-xs font-medium text-accent underline underline-offset-4" disabled={downloadReport.isPending} onClick={() => downloadReport.mutate(reportIds[run.id]!)}>Download PDF (SHA-256 integrity hash)</button>
                              )}
                              {run.status === 'COMPLETED' && run.results?.module === 'deep_security_assessment' && !activeRun && canRunAssessment && (
                                <Button size="sm" variant="secondary" loading={retestRun.isPending && retestRun.variables === run.id} disabled={retestRun.isPending} onClick={() => retestRun.mutate(run.id)}>Retest</Button>
                              )}
                            </div>
                          </div>
                          {run.error && <p className="text-sm text-danger">{run.error}</p>}
                          {run.results && (
                            <>
                              {run.results.riskRating && (
                                <div className="rounded-md border border-border bg-surface-2 p-3">
                                  <div className="flex flex-wrap items-center gap-2">
                                    <span className="text-xs font-semibold uppercase tracking-wide text-muted">Overall Risk</span>
                                    <Badge tone={riskRatingTone(run.results.riskRating)}>{run.results.riskRating}</Badge>
                                    {typeof run.results.postureScore === 'number' && (
                                      <span className="text-xs text-muted">Security posture {run.results.postureScore}/100</span>
                                    )}
                                  </div>
                                  {run.results.executiveNarrative && (
                                    <p className="mt-2 text-sm text-fg">{run.results.executiveNarrative}</p>
                                  )}
                                </div>
                              )}
                              <p className="text-sm text-muted">{run.results.summary}</p>
                              <p className="text-xs text-muted">{run.results.testedParameters} parameter(s) reviewed · {run.results.requestsSent} bounded request(s)</p>
                              <p className="text-xs text-muted">{run.results.scopeNote}</p>
                              {run.results.callbackIds && run.results.callbackIds.length > 0 && (
                                <p className="text-xs text-muted">SSRF callback token(s) registered: {run.results.callbackIds.join(', ')}. Callback observations may arrive asynchronously.</p>
                              )}
                              {run.ssrfCallbacks && run.ssrfCallbacks.length > 0 && (
                                <div className="rounded-md bg-surface-2 p-3 text-xs">
                                  <strong>SSRF callback observations</strong>
                                  {run.ssrfCallbacks.map((callback) => <p key={callback.id} className="mt-1">Callback {callback.id.slice(0, 8)} · {callback.hitCount} hit(s) · {callback.lastSeenAt ? new Date(callback.lastSeenAt).toLocaleString() : 'No callback received yet'}</p>)}
                                </div>
                              )}
                              {run.results.moduleStatuses && run.results.moduleStatuses.length > 0 && (
                                <div className="rounded-md bg-surface-2 p-3 text-xs">
                                  <strong>Module execution status</strong>
                                  <div className="mt-2 grid gap-2 md:grid-cols-2">
                                    {run.results.moduleStatuses.map((mod) => (
                                      <div key={mod.module} className="flex items-start justify-between gap-2 rounded border border-border bg-surface p-2">
                                        <div>
                                          <p className="font-medium text-fg">{mod.label}</p>
                                          <p className="text-[11px] text-muted">{mod.summary}</p>
                                        </div>
                                        <Badge tone={moduleStatusTone(mod.status)}>{mod.status.replaceAll('_', ' ')}</Badge>
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              )}
                              {run.results.findingDelta && (
                                <div className="rounded-md bg-surface-2 p-3 text-xs">
                                  <strong>Retest comparison</strong>
                                  <p className="mt-1">New: {run.results.findingDelta.new.join(', ') || 'None'} · Persistent: {run.results.findingDelta.persistent.join(', ') || 'None'} · Resolved: {run.results.findingDelta.resolved.join(', ') || 'None'}</p>
                                </div>
                              )}
                              {run.results.findings.length === 0 ? (
                                <p className="text-sm text-muted">No security indicators were observed during this bounded assessment run. Passing a bounded check does not prove the absence of vulnerabilities outside the tested scope.</p>
                              ) : (
                                <div className="space-y-3">
                                  {run.results.findings.map((finding, index) => (
                                    <article key={finding.code + index} className="border-t border-border pt-2">
                                      <div className="flex flex-wrap items-center gap-2">
                                        <Badge tone={findingTone(finding.severity)}>{finding.severity}</Badge>
                                        {finding.classification && <Badge tone={finding.classification === 'CONFIRMED' ? 'danger' : finding.classification === 'POTENTIAL' ? 'warn' : 'neutral'}>{finding.classification}</Badge>}
                                        <span className="text-sm font-semibold">{finding.title}</span>
                                        <span className="text-[11px] text-muted">Confidence: {finding.confidence}</span>
                                      </div>
                                      <p className="mt-1 text-sm text-muted">{finding.description}</p>
                                      {finding.attackerNarrative && (
                                        <p className="mt-1 text-sm"><strong>What an attacker can do:</strong> {finding.attackerNarrative}</p>
                                      )}
                                      <p className="mt-1 text-sm"><strong>Remediation:</strong> {finding.recommendation}</p>
                                      <details className="mt-1">
                                        <summary className="cursor-pointer text-xs text-muted">Evidence metadata</summary>
                                        <pre className="mt-1 overflow-x-auto whitespace-pre-wrap text-[11px] text-muted">{JSON.stringify(finding.evidence, null, 2)}</pre>
                                      </details>
                                    </article>
                                  ))}
                                </div>
                              )}
                            </>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}
    </>
  );
}
