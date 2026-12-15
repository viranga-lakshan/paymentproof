'use client';

import * as React from 'react';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Alert } from '@/components/ui/feedback';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import type { CrawledPageReport, ScanSeverity, WebsiteCrawlReport } from '@/types/api';

const SEV_TONE: Record<ScanSeverity | 'NONE', 'danger' | 'warn' | 'info' | 'neutral' | 'ok'> = {
  CRITICAL: 'danger',
  HIGH: 'danger',
  MEDIUM: 'warn',
  LOW: 'info',
  INFORMATIONAL: 'neutral',
  NONE: 'ok',
};

export function SeverityBadge({ severity }: { severity: ScanSeverity | 'NONE' }) {
  return <Badge tone={SEV_TONE[severity] ?? 'neutral'}>{severity === 'NONE' ? 'Clean' : severity}</Badge>;
}

export function CrawlReportViewer({ report }: { report: WebsiteCrawlReport }) {
  const [selectedIdx, setSelectedIdx] = React.useState(0);
  const selectedPage: CrawledPageReport | undefined = report.pages[selectedIdx] ?? report.pages[0];

  const categoryEntries = Object.entries(report.categorizedPages).filter(([, urls]) => urls.length > 0);

  return (
    <div className="space-y-4">
      <Alert tone="info" title="Public frontend & crawl boundary">
        {report.scopeNote}
      </Alert>

      {/* Top stats grid */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {[
          ['Pages crawled', report.stats.pagesCrawled],
          ['Public assets inspected', report.stats.resourcesInspected],
          ['JS / Source maps', `${report.stats.jsFilesInspected} / ${report.stats.sourceMapsAccessible}`],
          ['API endpoints found', report.stats.apiEndpointsDiscovered],
          ['Loops / dupes skipped', report.stats.skippedDuplicatesOrLoops],
          ['Crawl findings', report.stats.totalFindings],
        ].map(([label, value]) => (
          <Card key={String(label)}>
            <CardContent className="p-3.5">
              <p className="text-xs text-muted">{label}</p>
              <p className="mt-1 text-xl font-semibold tabular text-fg">{value}</p>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* Discovery summary: robots.txt, sitemap.xml & classified page inventory */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>robots.txt &amp; sitemap.xml</CardTitle>
              <CardDescription>Public crawler directives and XML sitemap index discovery.</CardDescription>
            </div>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2">
              <span className="font-mono text-xs text-muted">{report.robots.url}</span>
              <Badge tone={report.robots.found ? 'ok' : 'neutral'}>
                {report.robots.found ? `Found (HTTP ${report.robots.status})` : 'Not present'}
              </Badge>
            </div>
            {report.robots.found && (
              <div className="grid gap-2 text-xs sm:grid-cols-2">
                <div>
                  <p className="font-medium text-muted">Disallowed paths ({report.robots.disallowPaths.length})</p>
                  <p className="mt-1 font-mono text-fg">
                    {report.robots.disallowPaths.slice(0, 8).join(', ') || 'None'}
                  </p>
                </div>
                <div>
                  <p className="font-medium text-muted">Sensitive disallow hints ({report.robots.adminOrSensitiveDisallows.length})</p>
                  <p className="mt-1 font-mono text-warn">
                    {report.robots.adminOrSensitiveDisallows.slice(0, 8).join(', ') || 'None'}
                  </p>
                </div>
              </div>
            )}
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <span className="text-xs text-muted">Sitemap XML discovery</span>
              <Badge tone={report.sitemap.found ? 'ok' : 'neutral'}>
                {report.sitemap.found ? `${report.sitemap.discoveredUrls.length} URL(s) in sitemap` : 'No sitemap.xml'}
              </Badge>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div>
              <CardTitle>E-commerce &amp; workflow page classification</CardTitle>
              <CardDescription>Product, cart, checkout, payment, login, and registration pages discovered.</CardDescription>
            </div>
          </CardHeader>
          <CardContent>
            {categoryEntries.length === 0 ? (
              <p className="text-sm text-muted">No categorized pages discovered.</p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {categoryEntries.map(([cat, urls]) => (
                  <div key={cat} className="rounded-lg border border-border bg-surface-2 px-3 py-2 text-xs">
                    <span className="font-semibold uppercase tracking-wide text-fg">{cat.replace('_', ' ')}</span>
                    <span className="ml-2 rounded bg-surface px-1.5 py-0.5 font-mono text-muted">{urls.length}</span>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Public API Discovery Table */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Publicly observable API discovery ({report.apiDiscovery.length})</CardTitle>
            <CardDescription>
              Endpoints, HTTP methods, request/response field names, and authentication headers observed in public HTML &amp; JS bundles (never probed without authorization).
            </CardDescription>
          </div>
        </CardHeader>
        {report.apiDiscovery.length === 0 ? (
          <CardContent>
            <p className="text-sm text-muted">No explicit API calls or form action endpoints were observed in public frontend source.</p>
          </CardContent>
        ) : (
          <Table>
            <THead>
              <TR>
                <TH>Endpoint</TH>
                <TH>Methods</TH>
                <TH>Category</TH>
                <TH className="hidden md:table-cell">Auth &amp; Payload Fields</TH>
                <TH className="hidden lg:table-cell">Observed In</TH>
              </TR>
            </THead>
            <TBody>
              {report.apiDiscovery.slice(0, 40).map((a, idx) => (
                <TR key={`${a.endpoint}-${idx}`}>
                  <TD className="font-mono text-xs text-fg">{a.endpoint}</TD>
                  <TD>
                    <div className="flex flex-wrap gap-1">
                      {a.methods.map((m) => (
                        <Badge key={m} tone={m === 'POST' || m === 'PUT' || m === 'DELETE' ? 'accent' : 'neutral'}>
                          {m}
                        </Badge>
                      ))}
                    </div>
                  </TD>
                  <TD>
                    <Badge tone={a.category === 'payment' || a.category === 'checkout' ? 'warn' : 'neutral'}>{a.category}</Badge>
                  </TD>
                  <TD className="hidden text-xs text-muted md:table-cell">
                    {a.authIndicators.length > 0 && <p>Auth: {a.authIndicators.join(', ')}</p>}
                    {a.requestFields.length > 0 && <p className="font-mono">Req: {a.requestFields.join(', ')}</p>}
                    {a.responseFields.length > 0 && <p className="font-mono">Res: {a.responseFields.join(', ')}</p>}
                    {a.authIndicators.length === 0 && a.requestFields.length === 0 && a.responseFields.length === 0 && '—'}
                  </TD>
                  <TD className="hidden max-w-xs truncate font-mono text-xs text-muted lg:table-cell" title={a.sourceUrl}>
                    {a.sourceUrl}
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
      </Card>

      {/* Dedicated JWT review area: exposes safe inspection metadata, never a usable bearer token. */}
      {(() => {
        const jwtFindings = report.pages.flatMap((page) =>
          page.findings
            .filter((finding) => finding.code.includes('JWT'))
            .map((finding) => ({ page, finding })),
        );
        return (
          <Card id="jwt-review">
            <CardHeader>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <CardTitle>JWT Review ({jwtFindings.length})</CardTitle>
                  <Badge tone={jwtFindings.length > 0 ? 'warn' : 'ok'}>
                    {jwtFindings.length > 0 ? 'Review required' : 'No JWTs observed'}
                  </Badge>
                </div>
                <CardDescription>
                  Central place to review JWT-shaped values discovered in public resources, with source locations and decoded metadata.
                  Complete bearer values are intentionally not displayed or stored in scan evidence.
                </CardDescription>
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              {jwtFindings.length === 0 ? (
                <p className="text-sm text-muted">No JWT-shaped values were found in the inspected public resources.</p>
              ) : jwtFindings.map(({ page, finding }, index) => {
                const evidence = finding.evidence ?? {};
                const location = evidence.location as { line?: number; column?: number; characterOffset?: number } | undefined;
                const header = evidence.jwtHeader as { alg?: string; typ?: string } | undefined;
                const claimKeys = Array.isArray(evidence.claimKeys) ? evidence.claimKeys : [];
                const sourceUrl = typeof evidence.resourceUrl === 'string' ? evidence.resourceUrl : page.finalUrl;
                return (
                  <div key={`${finding.code}-${String(evidence.tokenFingerprint ?? index)}`} className="rounded-lg border border-border p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={finding.severity} />
                        <p className="font-medium text-sm text-fg">{finding.title}</p>
                      </div>
                      <Badge tone="neutral">{String(evidence.resourceKind ?? 'resource')}</Badge>
                    </div>
                    <p className="mt-2 break-all font-mono text-xs text-fg">{String(evidence.tokenPreview ?? 'Token preview unavailable')}</p>
                    <div className="mt-3 grid gap-2 text-xs sm:grid-cols-2 lg:grid-cols-3">
                      <div><p className="text-muted">Source location</p><p className="mt-0.5 break-all font-mono text-fg">Line {location?.line ?? '—'}, column {location?.column ?? '—'}</p></div>
                      <div><p className="text-muted">JWT algorithm / type</p><p className="mt-0.5 font-mono text-fg">{header?.alg ?? 'unknown'} / {header?.typ ?? 'unknown'}</p></div>
                      <div><p className="text-muted">Expiry</p><p className="mt-0.5 font-mono text-fg">{String(evidence.expiry ?? 'not available')}</p></div>
                      <div className="sm:col-span-2 lg:col-span-3"><p className="text-muted">SHA-256 fingerprint</p><p className="mt-0.5 break-all font-mono text-fg">{String(evidence.tokenFingerprint ?? 'not available')}</p></div>
                      <div className="sm:col-span-2 lg:col-span-3"><p className="text-muted">Claim names</p><p className="mt-0.5 break-all font-mono text-fg">{claimKeys.length ? claimKeys.join(', ') : 'No decoded claims'}</p></div>
                    </div>
                    {Boolean(evidence.safeClaims) && (
                      <details className="mt-3">
                        <summary className="cursor-pointer text-xs font-medium text-muted">View redacted safe claims</summary>
                        <pre className="mt-2 overflow-x-auto rounded bg-surface-2 p-2 text-[11px] text-muted">{JSON.stringify(evidence.safeClaims, null, 2)}</pre>
                      </details>
                    )}
                    <p className="mt-2 text-xs text-muted">{finding.description}</p>
                    <a href={sourceUrl} target="_blank" rel="noreferrer" className="mt-3 inline-flex break-all text-xs font-medium text-accent underline underline-offset-2">
                      Open source resource
                    </a>
                  </div>
                );
              })}
              <Alert tone="info" title="Credential safety">
                Use this evidence to coordinate an authorized review with the site owner. Token validity is not established by its appearance or decoded claims; do not replay or share bearer credentials.
              </Alert>
            </CardContent>
          </Card>
        );
      })()}

      {/* Frontend Source Assets Table */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Inspected frontend resources ({report.inspectedResources.length})</CardTitle>
            <CardDescription>JavaScript bundles, stylesheets, public JSON configuration files, and public source maps.</CardDescription>
          </div>
        </CardHeader>
        {report.inspectedResources.length === 0 ? (
          <CardContent>
            <p className="text-sm text-muted">No external JS/CSS/JSON assets were referenced by crawled pages.</p>
          </CardContent>
        ) : (
          <Table>
            <THead>
              <TR>
                <TH>Resource URL</TH>
                <TH>Kind</TH>
                <TH>Origin</TH>
                <TH>Status</TH>
                <TH className="hidden md:table-cell">SRI / Source Map</TH>
              </TR>
            </THead>
            <TBody>
              {report.inspectedResources.slice(0, 40).map((r, i) => (
                <TR key={`${r.url}-${i}`}>
                  <TD className="max-w-md break-all font-mono text-xs text-fg">
                    {r.url}
                    {r.paymentRelated && (
                      <Badge tone="accent" className="ml-2">
                        payment
                      </Badge>
                    )}
                  </TD>
                  <TD className="text-xs text-muted">{r.kind.replace('_', ' ')}</TD>
                  <TD>
                    <Badge tone={r.origin === 'third-party' ? 'warn' : 'neutral'}>{r.origin}</Badge>
                  </TD>
                  <TD className="tabular text-xs text-muted">
                    {r.fetched ? `HTTP ${r.status ?? 0}${r.bytes ? ` · ${(r.bytes / 1024).toFixed(1)} KB` : ''}` : 'Catalogued (not fetched)'}
                  </TD>
                  <TD className="hidden text-xs text-muted md:table-cell">
                    {r.integrity ? <Badge tone="ok">SRI present</Badge> : r.origin === 'third-party' ? <Badge tone="warn">No SRI</Badge> : null}
                    {r.sourceMapAccessible && (
                      <Badge tone="warn" className="ml-1.5">
                        Public .map exposed
                      </Badge>
                    )}
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
      </Card>

      {/* Page-by-Page Inventory & Detailed Inspector */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Page-by-page inventory &amp; security report ({report.pages.length})</CardTitle>
            <CardDescription>Select any discovered page to inspect its resources, API references, client-side validation indicators, and security evidence.</CardDescription>
          </div>
        </CardHeader>
        <Table>
          <THead>
            <TR>
              <TH>Page URL &amp; Title</TH>
              <TH>Status</TH>
              <TH>Categories</TH>
              <TH className="hidden md:table-cell">JS / APIs</TH>
              <TH>Risk</TH>
            </TR>
          </THead>
          <TBody>
            {report.pages.map((p, idx) => (
              <TR
                key={p.finalUrl + idx}
                onClick={() => setSelectedIdx(idx)}
                className={`cursor-pointer ${idx === selectedIdx ? 'bg-accent-soft' : 'hover:bg-surface-2'}`}
              >
                <TD>
                  <p className="font-mono text-xs font-medium text-fg">{p.finalUrl}</p>
                  <p className="text-xs text-muted">{p.title || '(Untitled page)'} · depth {p.depth} ({p.discoveredFrom})</p>
                </TD>
                <TD className="tabular text-xs text-muted">HTTP {p.status}</TD>
                <TD>
                  <div className="flex flex-wrap gap-1">
                    {p.categories.map((c) => (
                      <Badge key={c} tone={c === 'checkout' || c === 'payment' ? 'accent' : 'neutral'}>
                        {c}
                      </Badge>
                    ))}
                  </div>
                </TD>
                <TD className="hidden tabular text-xs text-muted md:table-cell">
                  {p.resources.javascript.length} JS · {p.apiReferences.length} API
                </TD>
                <TD>
                  <SeverityBadge severity={p.riskLevel} />
                </TD>
              </TR>
            ))}
          </TBody>
        </Table>

        {selectedPage && (
          <CardContent className="space-y-4 border-t border-border bg-surface-2/40 pt-4 text-sm">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <p className="font-mono text-xs font-semibold text-fg">{selectedPage.finalUrl}</p>
                <p className="text-xs text-muted">
                  {selectedPage.title || '(Untitled)'} · HTTP {selectedPage.status} · {selectedPage.durationMs} ms · {selectedPage.internalLinksCount} internal link(s)
                </p>
              </div>
              <SeverityBadge severity={selectedPage.riskLevel} />
            </div>

            <div className="grid gap-4 md:grid-cols-2">
              <div>
                <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted">
                  JavaScript &amp; Config Resources ({selectedPage.resources.javascript.length + selectedPage.resources.jsonConfigs.length})
                </p>
                {selectedPage.resources.javascript.length + selectedPage.resources.jsonConfigs.length === 0 ? (
                  <p className="text-xs text-muted">None on this page.</p>
                ) : (
                  <ul className="space-y-1 font-mono text-xs text-fg">
                    {[...selectedPage.resources.javascript, ...selectedPage.resources.jsonConfigs].map((u, i) => (
                      <li key={`${u}-${i}`} className="break-all">
                        {u}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              <div>
                <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted">
                  Client-Side Validation &amp; API References
                </p>
                {selectedPage.clientValidationIndicators.length > 0 && (
                  <ul className="mb-2 list-disc space-y-0.5 pl-4 text-xs text-muted">
                    {selectedPage.clientValidationIndicators.map((ind, i) => (
                      <li key={`${ind}-${i}`}>{ind}</li>
                    ))}
                  </ul>
                )}
                {selectedPage.apiReferences.length === 0 ? (
                  <p className="text-xs text-muted">No API references on this page.</p>
                ) : (
                  <ul className="space-y-1 font-mono text-xs text-fg">
                    {selectedPage.apiReferences.map((a, i) => (
                      <li key={`${a.endpoint}-${i}`}>
                        [{a.methods.join('/')}] {a.endpoint} ({a.category})
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>

            <div>
              <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">
                Security Findings on This Page ({selectedPage.findings.length})
              </p>
              {selectedPage.findings.length === 0 ? (
                <p className="text-xs text-muted">No public frontend security issues observed on this page.</p>
              ) : (
                <div className="space-y-2">
                  {selectedPage.findings.map((f, idx) => (
                    <div key={`${f.code}-${idx}`} className="rounded-lg border border-border bg-surface p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <p className="font-medium text-fg">
                          {f.title} <span className="ml-1 font-mono text-xs text-muted">({f.code})</span>
                        </p>
                        <SeverityBadge severity={f.severity} />
                      </div>
                      <p className="mt-1 text-xs text-muted">{f.description}</p>
                      <p className="mt-1 text-xs text-fg">
                        <span className="font-medium">Recommendation:</span> {f.recommendation}
                      </p>
                      {f.evidence && (
                        <pre className="mt-2 overflow-x-auto rounded bg-surface-2 p-2 font-mono text-[11px] text-muted">
                          {JSON.stringify(f.evidence, null, 2)}
                        </pre>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </CardContent>
        )}
      </Card>
    </div>
  );
}
