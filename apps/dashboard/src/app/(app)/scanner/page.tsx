'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, FileSpreadsheet, Globe, Search } from 'lucide-react';
import * as React from 'react';
import { CrawlReportViewer, SeverityBadge } from '@/components/scans/crawl-report-viewer';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { EmptyState, ErrorState, FormError, LoadingRows, PageHeader } from '@/components/ui/feedback';
import { Field, Input } from '@/components/ui/form';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { useSession } from '@/hooks/session';
import { api } from '@/lib/api';
import { formatDateTime } from '@/lib/format';
import type { Paginated, PublicScanItem, WebsiteCrawlReport } from '@/types/api';


function downloadReportFile(filename: string, content: string, contentType: string) {
  const blob = new Blob([content], { type: contentType });
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = objectUrl;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(objectUrl);
}

function csvCell(value: unknown): string {
  const text = typeof value === 'string' ? value : JSON.stringify(value ?? '') ?? '';
  return `"${text.replace(/"/g, '""')}"`;
}

export default function WebsiteScannerPage() {
  const { org, can, timeZone } = useSession();
  const qc = useQueryClient();

  const [url, setUrl] = React.useState('');
  const [selectedId, setSelectedId] = React.useState<string | null>(null);

  const listQuery = useQuery({
    queryKey: ['public-scans', org.id],
    queryFn: () => api<Paginated<PublicScanItem>>('/public-scans', { query: { page: 1, pageSize: 20 } }),
    refetchInterval: (query) => (query.state.data?.items.some((s) => s.status === 'RUNNING') ? 3000 : false),
  });

  React.useEffect(() => {
    if (!selectedId && listQuery.data?.items.length) {
      setSelectedId(listQuery.data.items[0]!.id);
    }
  }, [listQuery.data, selectedId]);

  const detailQuery = useQuery({
    queryKey: ['public-scan', org.id, selectedId],
    queryFn: () => api<{ scan: PublicScanItem }>(`/public-scans/${selectedId}`),
    enabled: Boolean(selectedId),
    // A crawl can take over a minute; poll while it's still running instead of
    // holding the original POST request open (see public-scan/routes.ts).
    refetchInterval: (query) => (query.state.data?.scan.status === 'RUNNING' ? 3000 : false),
  });

  const runScan = useMutation({
    mutationFn: () =>
      api<{ scan: PublicScanItem }>('/public-scans', {
        method: 'POST',
        body: { url: url.trim() },
      }),
    onSuccess: async ({ scan }) => {
      setSelectedId(scan.id);
      qc.setQueryData(['public-scan', org.id, scan.id], { scan });
      await qc.invalidateQueries({ queryKey: ['public-scans', org.id] });
    },
  });

  const activeScan = detailQuery.data?.scan;
  const crawlModule = activeScan?.modules?.find((m) => m.module === 'website_crawl');
  const crawlReport = crawlModule?.data as unknown as WebsiteCrawlReport | undefined;
  const otherModules = activeScan?.modules?.filter((m) => m.module !== 'website_crawl') ?? [];
  const findings = otherModules.flatMap((module) => module.findings.map((finding) => ({ ...finding, module: module.module })));
  const shadowLab = activeScan?.modules?.find((module) => module.module === 'shadow_security_lab');
  const shadowScenarios = (shadowLab?.data as { scenarios?: Array<{ id: string; category: string; title: string; status: string; targetEvidence: string[]; simulatedCheck: string; result: string; limitation: string }> } | undefined)?.scenarios ?? [];
  const syntheticLab = activeScan?.modules?.find((module) => module.module === 'synthetic_security_lab');
  const syntheticData = syntheticLab?.data as {
    totals?: { executed: number; passed: number; failed: number };
    checks?: Array<{ id: string; category: string; title: string; status: string; assertions: string[]; evidence: string[]; limitation: string }>;
  } | undefined;
  const syntheticChecks = syntheticData?.checks ?? [];

  return (
    <>
      <PageHeader
        title="Website Security Scanner"
        description="Run Public website inspection plus executable synthetic security regression checks from one URL. Lab results are separate from verified target-backend findings."
      />

      {can('publicscan.create') && (
        <Card className="mb-4">
          <CardHeader>
            <div>
              <CardTitle>Start website security scan</CardTitle>
              <CardDescription>
                Public inspection and isolated synthetic security regression tests run automatically. Synthetic PASS/FAIL results apply only to PaymentProof lab fixtures, not the submitted website backend.
              </CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <form
              className="grid gap-3 md:grid-cols-12 md:items-end"
              onSubmit={(e) => {
                e.preventDefault();
                if (url.trim()) runScan.mutate();
              }}
            >
              <div className="md:col-span-12">
                <FormError error={runScan.error} />
              </div>
              <Field id="scan-url" label="Public website URL" className="md:col-span-10">
                <Input
                  placeholder="https://shop.example.com"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                />
              </Field>
              <div className="md:col-span-2">
                <Button type="submit" className="w-full" loading={runScan.isPending} disabled={!url.trim()}>
                  <Search /> Run Security Scan
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>
      )}

      <div className="grid gap-4 xl:grid-cols-4">
        {/* Recent scans list */}
        <Card className="xl:col-span-1">
          <CardHeader>
            <CardTitle>Recent scans</CardTitle>
          </CardHeader>
          {listQuery.isLoading ? (
            <LoadingRows rows={4} />
          ) : listQuery.isError ? (
            <ErrorState error={listQuery.error} onRetry={() => listQuery.refetch()} />
          ) : !listQuery.data?.items.length ? (
            <EmptyState icon={Globe} title="No scans yet" description="Enter a public website URL above to generate a security findings and evidence report." />
          ) : (
            <div className="divide-y divide-border">
              {listQuery.data.items.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSelectedId(item.id)}
                  className={`flex w-full flex-col gap-1 px-4 py-3 text-left text-sm transition ${
                    item.id === selectedId ? 'bg-accent-soft' : 'hover:bg-surface-2'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-xs font-medium text-fg">{item.host}</span>
                    <Badge tone={item.status === 'COMPLETED' ? 'ok' : item.status === 'FAILED' ? 'danger' : 'accent'}>
                      {item.overallRiskScore !== null ? `Score ${item.overallRiskScore}` : item.status}
                    </Badge>
                  </div>
                  <span className="truncate text-xs text-muted">{item.url}</span>
                  <span className="text-[11px] text-faint">{formatDateTime(item.startedAt, timeZone)}</span>
                </button>
              ))}
            </div>
          )}
        </Card>

        {/* Detailed crawl & source inspection results */}
        <div className="space-y-4 xl:col-span-3">
          {detailQuery.isLoading ? (
            <Card>
              <LoadingRows rows={6} />
            </Card>
          ) : !activeScan ? (
            <Card>
              <EmptyState icon={Globe} title="Select or run a website scan" description="Part A inventory, safe Part B indicators, checkout/provider discovery, findings and evidence appear here." />
            </Card>
          ) : activeScan.status === 'FAILED' ? (
            <Card>
              <CardHeader>
                <CardTitle>Scan failed for {activeScan.url}</CardTitle>
              </CardHeader>
              <CardContent>
                <p className="text-sm text-danger">{activeScan.error ?? 'Could not complete public scan.'}</p>
              </CardContent>
            </Card>
          ) : (
            <>
              <Card>
                <CardHeader>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <CardTitle>{activeScan.host}</CardTitle>
                      <CardDescription className="font-mono text-xs">{activeScan.url}</CardDescription>
                    </div>
                    {activeScan.overallRiskScore !== null && (
                      <Badge tone={activeScan.overallRiskScore >= 75 ? 'ok' : activeScan.overallRiskScore >= 45 ? 'warn' : 'danger'}>
                        Posture score: {activeScan.overallRiskScore} / 100
                      </Badge>
                    )}
                  </div>
                </CardHeader>
                {otherModules.length > 0 && (
                  <Table>
                    <THead>
                      <TR>
                        <TH>Baseline Module</TH>
                        <TH>Summary</TH>
                        <TH>Issues</TH>
                      </TR>
                    </THead>
                    <TBody>
                      {otherModules.map((m) => (
                        <TR key={m.module}>
                          <TD className="font-medium uppercase text-xs text-fg">{m.module}</TD>
                          <TD className="text-xs text-muted">{m.summary}</TD>
                          <TD>
                            {m.findings.length === 0 ? (
                              <Badge tone="ok">0 issues</Badge>
                            ) : (
                              <div className="flex flex-wrap gap-1">
                                {m.findings.slice(0, 3).map((f, idx) => (
                                  <SeverityBadge key={`${f.code}-${idx}`} severity={f.severity} />
                                ))}
                                {m.findings.length > 3 && <span className="text-xs text-muted">+{m.findings.length - 3}</span>}
                              </div>
                            )}
                          </TD>
                        </TR>
                      ))}
                    </TBody>
                  </Table>
                )}
              </Card>

              {syntheticChecks.length > 0 && (
                <Card>
                  <CardHeader>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <CardTitle>Executed Synthetic Security Tests</CardTitle>
                        <CardDescription>
                          These tests actually execute against isolated in-process fixtures. They do not execute against the submitted website or its database.
                        </CardDescription>
                      </div>
                      <Badge tone={syntheticData?.totals?.failed === 0 ? 'ok' : 'danger'}>
                        {syntheticData?.totals?.passed ?? 0}/{syntheticData?.totals?.executed ?? syntheticChecks.length} passed
                      </Badge>
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-3">
                    <div className="flex flex-wrap gap-2">
                      <Badge tone="ok">Executed locally</Badge>
                      <Badge tone="neutral">No target payloads sent</Badge>
                      <Badge tone="neutral">No remote database access</Badge>
                    </div>
                    {syntheticChecks.map((check) => (
                      <div key={check.id} className="rounded-lg border border-border p-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <p className="text-sm font-medium text-fg">{check.title}</p>
                            <p className="text-xs text-muted">{check.id} · {check.category.replaceAll('_', ' ')}</p>
                          </div>
                          <Badge tone={check.status === 'PASS' ? 'ok' : 'danger'}>{check.status}</Badge>
                        </div>
                        <ul className="mt-2 list-disc pl-5 text-xs text-muted">
                          {check.assertions.map((assertion) => <li key={assertion}>{assertion}</li>)}
                        </ul>
                        <details className="mt-2">
                          <summary className="cursor-pointer text-xs font-medium text-muted">View execution evidence</summary>
                          <pre className="mt-2 overflow-x-auto rounded bg-surface-2 p-2 text-xs">{check.evidence.join('\\n')}</pre>
                        </details>
                        <p className="mt-2 text-xs text-muted">Scope: {check.limitation}</p>
                      </div>
                    ))}
                  </CardContent>
                </Card>
              )}

              {shadowScenarios.length > 0 && (
                <Card>
                  <CardHeader>
                    <CardTitle>Shadow Security Lab</CardTitle>
                    <CardDescription>
                      Isolated simulation recipes based on public observations. These are not tests of the target backend and do not confirm vulnerabilities.
                    </CardDescription>
                  </CardHeader>
                  <CardContent className="space-y-3">
                    <div className="flex flex-wrap gap-2">
                      <Badge tone="ok">No active requests sent</Badge>
                      <Badge tone="neutral">No remote database access</Badge>
                      <Badge tone="neutral">No remote state changes</Badge>
                    </div>
                    {shadowScenarios.map((scenario) => (
                      <div key={scenario.id} className="rounded-lg border border-border p-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <p className="text-sm font-medium text-fg">{scenario.title}</p>
                            <p className="text-xs text-muted">{scenario.id} · {scenario.category.replaceAll('_', ' ')}</p>
                          </div>
                          <Badge tone={scenario.status === 'REVIEW_REQUIRED' ? 'warn' : 'neutral'}>
                            {scenario.status.replaceAll('_', ' ')}
                          </Badge>
                        </div>
                        <p className="mt-2 text-xs text-muted">{scenario.simulatedCheck}</p>
                        {scenario.targetEvidence.length > 0 && (
                          <p className="mt-2 break-all text-xs text-muted">Public references: {scenario.targetEvidence.join(', ')}</p>
                        )}
                        <p className="mt-2 text-xs text-fg">{scenario.result}</p>
                        <p className="mt-1 text-xs text-muted">Limit: {scenario.limitation}</p>
                      </div>
                    ))}
                  </CardContent>
                </Card>
              )}

              <Card>
                <CardHeader>
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <CardTitle>Security findings &amp; evidence</CardTitle>
                      <CardDescription>
                        {findings.length} public-observation finding(s). Payment and object-access entries are indicators for owner review, not proof of an exploitable backend flaw.
                      </CardDescription>
                    </div>
                    {activeScan.status === 'COMPLETED' && (
                      <div className="flex flex-wrap gap-2">
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          onClick={() => downloadReportFile(
                            `paymentproof-${activeScan.host}-${activeScan.id}.json`,
                            JSON.stringify({
                              product: 'PaymentProof',
                              reportType: 'Public Security Assessment',
                              generatedAt: new Date().toISOString(),
                              scan: {
                                id: activeScan.id,
                                url: activeScan.url,
                                host: activeScan.host,
                                status: activeScan.status,
                                overallRiskScore: activeScan.overallRiskScore,
                                startedAt: activeScan.startedAt,
                                completedAt: activeScan.completedAt,
                              },
                              scope: 'Public, read-only observations. No authentication, form submission, endpoint mutation, token replay, or backend exploit verification.',
                              modules: activeScan.modules ?? [],
                            }, null, 2),
                            'application/json;charset=utf-8',
                          )}
                        >
                          <Download /> Export JSON
                        </Button>
                        <Button
                          type="button"
                          variant="secondary"
                          size="sm"
                          onClick={() => {
                            const rows = [
                              ['Module', 'Code', 'Title', 'Severity', 'Confidence', 'Description', 'Recommendation', 'Evidence'],
                              ...findings.map((item) => [
                                item.module, item.code, item.title, item.severity,
                                item.confidence ?? '', item.description, item.recommendation,
                                JSON.stringify(item.evidence ?? {}),
                              ]),
                            ];
                            const csv = rows.map((row) => row.map(csvCell).join(',')).join('\r\n');
                            downloadReportFile(
                              `paymentproof-${activeScan.host}-${activeScan.id}.csv`,
                              csv,
                              'text/csv;charset=utf-8',
                            );
                          }}
                        >
                          <FileSpreadsheet /> Export CSV
                        </Button>
                      </div>
                    )}
                  </div>
                </CardHeader>
                <CardContent className="space-y-4">
                  {findings.length === 0 ? (
                    <p className="text-sm text-muted">No findings were produced by the inspected public evidence.</p>
                  ) : findings.map((finding, index) => (
                    <div key={`${finding.module}-${finding.code}-${index}`} className="rounded-lg border border-border p-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={finding.severity} />
                        <span className="font-medium text-sm text-fg">{finding.title}</span>
                        <span className="ml-auto text-xs text-muted">{finding.module} · {finding.code}</span>
                      </div>
                      <p className="mt-2 text-sm text-muted">{finding.description}</p>
                      <p className="mt-2 text-sm"><span className="font-medium">Recommendation:</span> {finding.recommendation}</p>
                      {finding.evidence && (
                        <details className="mt-2">
                          <summary className="cursor-pointer text-xs font-medium text-muted">View evidence</summary>
                          <pre className="mt-2 overflow-x-auto rounded bg-surface-2 p-2 text-xs">{JSON.stringify(finding.evidence, null, 2)}</pre>
                        </details>
                      )}
                    </div>
                  ))}
                </CardContent>
              </Card>

              {crawlReport && crawlReport.pages ? <CrawlReportViewer report={crawlReport} /> : null}
            </>
          )}
        </div>
      </div>
    </>
  );
}
