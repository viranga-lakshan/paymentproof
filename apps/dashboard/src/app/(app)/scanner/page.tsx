'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Globe, Printer, Search } from 'lucide-react';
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

export default function WebsiteScannerPage() {
  const { org, can, timeZone } = useSession();
  const qc = useQueryClient();

  const [selectedRequestId, setSelectedRequestId] = React.useState('');
  const [submitUrl, setSubmitUrl] = React.useState('');
  const [submitEmail, setSubmitEmail] = React.useState('');
  const [submitSuccess, setSubmitSuccess] = React.useState<string | null>(null);
  const [maxPages, setMaxPages] = React.useState(12);
  const [maxDepth, setMaxDepth] = React.useState(2);
  const [selectedId, setSelectedId] = React.useState<string | null>(null);

  const approvedSites = useQuery({
    queryKey: ['approved-passive-sites', org.id],
    queryFn: () => api<{ items: Array<{ requestId: string; companyName: string; websiteUrl: string; websiteHost: string; expiresAt: string | null }> }>('/public-scans/approved-sites'),
  });

  React.useEffect(() => {
    if (!selectedRequestId && approvedSites.data?.items.length) setSelectedRequestId(approvedSites.data.items[0]!.requestId);
  }, [approvedSites.data, selectedRequestId]);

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

  const submitWebsite = useMutation({
    mutationFn: () =>
      api<{ request: { id: string; websiteHost: string }; passiveScan: { id: string } }>('/deep-scan-requests/submit', {
        method: 'POST',
        body: { websiteUrl: submitUrl, email: submitEmail },
      }),
    onSuccess: async ({ request, passiveScan }) => {
      setSubmitUrl('');
      setSubmitEmail('');
      setSubmitSuccess(`Submitted ${request.websiteHost} for admin review. Read-only passive scan started.`);
      setSelectedId(passiveScan.id);
      await qc.invalidateQueries({ queryKey: ['public-scans', org.id] });
      await qc.invalidateQueries({ queryKey: ['deep-scan-requests', org.id] });
    },
  });

  const runScan = useMutation({
    mutationFn: () =>
      api<{ scan: PublicScanItem }>('/public-scans', {
        method: 'POST',
        body: { requestId: selectedRequestId, maxPages, maxDepth },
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

  return (
    <>
      <PageHeader
        title="Company Website Security Scanner"
        description="Run read-only public security checks only against websites added by the PaymentProof team and approved after manual authorization-document review."
      />

      {can('publicscan.create') && (
        <Card className="mb-4">
          <CardHeader>
            <div>
              <CardTitle>Submit website for security review</CardTitle>
              <CardDescription>Enter only your website URL and email address. A read-only passive scan runs immediately while an administrator reviews and configures deeper checks.</CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <form className="grid gap-3 md:grid-cols-12 md:items-end" onSubmit={(e) => { e.preventDefault(); setSubmitSuccess(null); submitWebsite.mutate(); }}>
              <div className="md:col-span-12">
                <FormError error={submitWebsite.error} />
                {submitSuccess && <p className="text-sm text-ok">{submitSuccess}</p>}
              </div>
              <Field id="client-website-url" label="Website URL" className="md:col-span-6">
                <Input type="url" placeholder="https://example.com" value={submitUrl} onChange={(e) => setSubmitUrl(e.target.value)} required />
              </Field>
              <Field id="client-email" label="Email address" className="md:col-span-4">
                <Input type="email" placeholder="owner@example.com" value={submitEmail} onChange={(e) => setSubmitEmail(e.target.value)} required />
              </Field>
              <div className="md:col-span-2">
                <Button type="submit" className="w-full" loading={submitWebsite.isPending} disabled={!submitUrl.trim() || !submitEmail.trim()}>
                  Submit website
                </Button>
              </div>
            </form>
          </CardContent>
        </Card>
      )}

      {can('publicscan.create') && (
        <Card className="mb-4">
          <CardHeader>
            <div>
              <CardTitle>Approved client websites</CardTitle>
              <CardDescription>Website URLs are added by the PaymentProof administrator after reviewing the client's authorization email. You cannot enter an arbitrary URL here. Only active approved scopes are available.</CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            <form className="grid gap-3 md:grid-cols-12 md:items-end" onSubmit={(e) => { e.preventDefault(); if (selectedRequestId) runScan.mutate(); }}>
              <div className="md:col-span-12"><FormError error={runScan.error} /><FormError error={approvedSites.error} /></div>
              <Field id="approved-site" label="Approved website" className="md:col-span-7">
                <select className="h-10 w-full rounded-md border border-border bg-bg px-3 text-sm" value={selectedRequestId} onChange={(e)=>setSelectedRequestId(e.target.value)} required>
                  <option value="">Select an approved website</option>
                  {approvedSites.data?.items.map((site)=><option key={site.requestId} value={site.requestId}>{site.companyName} — {site.websiteUrl}</option>)}
                </select>
              </Field>
              <Field id="scan-pages" label="Max pages (1–30)" className="md:col-span-2">
                <Input type="number" min={1} max={30} value={maxPages} onChange={(e) => setMaxPages(Number(e.target.value))} />
              </Field>
              <Field id="scan-depth" label="Max depth (0–4)" className="md:col-span-1">
                <Input type="number" min={0} max={4} value={maxDepth} onChange={(e) => setMaxDepth(Number(e.target.value))} />
              </Field>
              <div className="md:col-span-2">
                <Button type="submit" className="w-full" loading={runScan.isPending} disabled={!selectedRequestId || runScan.isPending || !approvedSites.data?.items.length}>
                  <Search /> Start passive scan
                </Button>
              </div>
              {!approvedSites.isLoading && !approvedSites.isError && !approvedSites.data?.items.length && <p className="text-sm text-muted md:col-span-12">No active approved websites are available. Ask a platform administrator to review the client's email documents and approve a website first.</p>}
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
            <EmptyState icon={Globe} title="No scans yet" description="A platform administrator must add and approve a website before a scan can be started." />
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
              <EmptyState icon={Globe} title="Select an approved website scan" description="Only websites with an active administrator-approved authorization are eligible for scanning." />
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
                    <div className="flex items-center gap-2">
                      {activeScan.overallRiskScore !== null && (
                        <Badge tone={activeScan.overallRiskScore >= 75 ? 'ok' : activeScan.overallRiskScore >= 45 ? 'warn' : 'danger'}>
                          Posture score: {activeScan.overallRiskScore} / 100
                        </Badge>
                      )}
                      <Button size="sm" variant="secondary" onClick={() => window.print()} className="print:hidden">
                        <Printer /> Export / Print
                      </Button>
                    </div>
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

              <Card className="print:break-inside-auto">
                <CardHeader>
                  <CardTitle>Security findings</CardTitle>
                  <CardDescription>
                    {otherModules.reduce((sum, module) => sum + module.findings.length, 0)} observed finding(s). Indicators from public content require manual validation and do not prove backend exploitability.
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  {otherModules.flatMap((module) => module.findings.map((finding, index) => ({ module: module.module, finding, key: module.module + finding.code + index }))).length === 0 ? (
                    <p className="text-sm text-muted">No findings were recorded by the enabled public-observation modules.</p>
                  ) : otherModules.flatMap((module) => module.findings.map((finding, index) => ({ module: module.module, finding, key: module.module + finding.code + index }))).map(({ module, finding, key }) => (
                    <article key={key} className="break-inside-avoid border-b border-border pb-3 last:border-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={finding.severity} />
                        <span className="text-sm font-semibold text-fg">{finding.title}</span>
                        <span className="text-[11px] uppercase text-faint">{module.replaceAll('_', ' ')}</span>
                      </div>
                      <p className="mt-2 text-sm text-muted">{finding.description}</p>
                      <p className="mt-2 text-sm"><strong>Recommended remediation:</strong> {finding.recommendation}</p>
                      {finding.evidence && <details className="mt-2 print:open">
                        <summary className="cursor-pointer text-xs text-muted">Evidence metadata</summary>
                        <pre className="mt-1 overflow-x-auto whitespace-pre-wrap text-[11px] text-faint">{JSON.stringify(finding.evidence, null, 2)}</pre>
                      </details>}
                    </article>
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
