'use client';

import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { ScrollText, Search } from 'lucide-react';
import * as React from 'react';
import { Card } from '@/components/ui/card';
import { EmptyState, ErrorState, LoadingRows, PageHeader, Pagination } from '@/components/ui/feedback';
import { Input, Select } from '@/components/ui/form';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { useSession } from '@/hooks/session';
import { api } from '@/lib/api';
import { formatDateTime } from '@/lib/format';
import type { AuditEntry, Paginated } from '@/types/api';

const PREFIXES = [
  ['', 'All actions'],
  ['auth.', 'Authentication'],
  ['organization.', 'Organization'],
  ['member.', 'Team'],
  ['target.', 'Targets'],
  ['assessment.', 'Assessments'],
] as const;

export default function AuditLogsPage() {
  const { org, timeZone } = useSession();
  const [search, setSearch] = React.useState('');
  const [debounced, setDebounced] = React.useState('');
  const [action, setAction] = React.useState('');
  const [page, setPage] = React.useState(1);
  const [expanded, setExpanded] = React.useState<string | null>(null);
  React.useEffect(() => {
    const t = setTimeout(() => setDebounced(search), 300);
    return () => clearTimeout(t);
  }, [search]);
  React.useEffect(() => setPage(1), [debounced, action]);

  const q = useQuery({
    queryKey: ['audit', org.id, { debounced, action, page }],
    queryFn: () => api<Paginated<AuditEntry>>('/audit-logs', { query: { q: debounced, action, page, pageSize: 25 } }),
    placeholderData: keepPreviousData,
  });

  return (
    <>
      <PageHeader title="Audit logs" description="Append-only record of security-relevant activity in this organization. Metadata is redacted before storage." />
      <Card>
        <div className="flex flex-col gap-3 border-b border-border p-4 md:flex-row">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-faint" aria-hidden />
            <Input aria-label="Search audit log" placeholder="Search action or entity" className="pl-9" value={search} onChange={(e) => setSearch(e.target.value)} />
          </div>
          <Select aria-label="Filter by category" className="md:w-52" value={action} onChange={(e) => setAction(e.target.value)}>
            {PREFIXES.map(([v, l]) => (
              <option key={v} value={v}>
                {l}
              </option>
            ))}
          </Select>
        </div>
        {q.isLoading ? (
          <LoadingRows />
        ) : q.isError ? (
          <ErrorState error={q.error} onRetry={() => q.refetch()} />
        ) : q.data!.items.length === 0 ? (
          <EmptyState icon={ScrollText} title="No matching events" />
        ) : (
          <>
            <Table>
              <THead>
                <TR>
                  <TH>Time</TH>
                  <TH>Action</TH>
                  <TH>Actor</TH>
                  <TH className="hidden md:table-cell">Entity</TH>
                  <TH className="w-24">
                    <span className="sr-only">Details</span>
                  </TH>
                </TR>
              </THead>
              <TBody>
                {q.data!.items.map((e) => (
                  <React.Fragment key={e.id}>
                    <TR>
                      <TD className="whitespace-nowrap text-muted">{formatDateTime(e.createdAt, timeZone)}</TD>
                      <TD className="font-mono text-[13px]">{e.action}</TD>
                      <TD className="text-muted">{e.actor?.name ?? 'System'}</TD>
                      <TD className="hidden text-muted md:table-cell">
                        {e.entityType}
                        {e.entityId && <span className="ml-1 font-mono text-xs text-faint">{e.entityId.slice(0, 8)}</span>}
                      </TD>
                      <TD>
                        {Object.keys(e.metadata ?? {}).length > 0 && (
                          <button className="text-xs font-medium text-accent hover:underline" aria-expanded={expanded === e.id} onClick={() => setExpanded(expanded === e.id ? null : e.id)}>
                            {expanded === e.id ? 'Hide' : 'Details'}
                          </button>
                        )}
                      </TD>
                    </TR>
                    {expanded === e.id && (
                      <tr className="border-b border-border bg-surface-2">
                        <td colSpan={5} className="px-4 py-3">
                          <pre className="overflow-x-auto font-mono text-xs text-muted">{JSON.stringify(e.metadata, null, 2)}</pre>
                          {e.requestId && <p className="mt-2 font-mono text-xs text-faint">request {e.requestId}</p>}
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                ))}
              </TBody>
            </Table>
            <Pagination page={q.data!.page} pageSize={q.data!.pageSize} total={q.data!.total} onPage={setPage} />
          </>
        )}
      </Card>
    </>
  );
}
