'use client';

import { ASSESSMENT_STATUSES } from '@paymentproof/shared-types';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { ClipboardCheck, Plus, Search } from 'lucide-react';
import Link from 'next/link';
import * as React from 'react';
import { AssessmentStatusBadge, EnvBadge } from '@/components/ui/badge';
import { buttonVariants } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { EmptyState, ErrorState, LoadingRows, PageHeader, Pagination } from '@/components/ui/feedback';
import { Input, Select } from '@/components/ui/form';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { useSession } from '@/hooks/session';
import { api } from '@/lib/api';
import { formatDate, humanize } from '@/lib/format';
import type { AssessmentSummary, Paginated } from '@/types/api';

export default function AssessmentsPage() {
  const { org, can, timeZone } = useSession();
  const [search, setSearch] = React.useState('');
  const [debounced, setDebounced] = React.useState('');
  const [status, setStatus] = React.useState('');
  const [page, setPage] = React.useState(1);
  React.useEffect(() => {
    const t = setTimeout(() => setDebounced(search), 300);
    return () => clearTimeout(t);
  }, [search]);
  React.useEffect(() => setPage(1), [debounced, status]);

  const query = useQuery({
    queryKey: ['assessments', org.id, { q: debounced, status, page }],
    queryFn: () => api<Paginated<AssessmentSummary>>('/assessments', { query: { q: debounced, status, page, pageSize: 20 } }),
    placeholderData: keepPreviousData,
  });
  const filtered = Boolean(debounced || status);

  return (
    <>
      <PageHeader
        title="Assessments"
        description="Scoped, time-boxed and approved test runs against authorized targets."
        actions={
          can('assessment.create') && (
            <Link href="/assessments/new" className={buttonVariants()}>
              <Plus /> New assessment
            </Link>
          )
        }
      />
      <Card>
        <div className="flex flex-col gap-3 border-b border-border p-4 md:flex-row">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-faint" aria-hidden />
            <Input aria-label="Search assessments" placeholder="Search name or reference" className="pl-9" value={search} onChange={(e) => setSearch(e.target.value)} />
          </div>
          <Select aria-label="Filter by status" className="md:w-56" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All statuses</option>
            {ASSESSMENT_STATUSES.map((s) => (
              <option key={s} value={s}>
                {humanize(s)}
              </option>
            ))}
          </Select>
        </div>
        {query.isLoading ? (
          <LoadingRows />
        ) : query.isError ? (
          <ErrorState error={query.error} onRetry={() => query.refetch()} />
        ) : query.data!.items.length === 0 ? (
          <EmptyState
            icon={ClipboardCheck}
            title={filtered ? 'No assessments match these filters' : 'No assessments yet'}
            description={filtered ? 'Try a different search or filter.' : 'Assessments can be created for targets that are verified and approved.'}
          />
        ) : (
          <>
            <Table>
              <THead>
                <TR>
                  <TH>Assessment</TH>
                  <TH>Target</TH>
                  <TH>Mode</TH>
                  <TH>Status</TH>
                  <TH className="hidden md:table-cell">Window</TH>
                  <TH className="hidden lg:table-cell">Findings</TH>
                </TR>
              </THead>
              <TBody>
                {query.data!.items.map((a) => (
                  <TR key={a.id} className="hover:bg-surface-2">
                    <TD>
                      <Link href={`/assessments/${a.id}`} className="font-medium text-fg hover:text-accent">
                        {a.name}
                      </Link>
                      <p className="font-mono text-xs text-muted">{a.reference}</p>
                    </TD>
                    <TD>
                      <p className="text-fg">{a.target.displayDomain}</p>
                      <EnvBadge env={a.target.environment} />
                    </TD>
                    <TD className="text-muted">{a.mode === 'DEEP' ? 'Deep' : 'Passive'}</TD>
                    <TD>
                      <AssessmentStatusBadge status={a.status} />
                    </TD>
                    <TD className="hidden text-muted md:table-cell">
                      {formatDate(a.startsAt, timeZone)} → {formatDate(a.expiresAt, timeZone)}
                    </TD>
                    <TD className="tabular hidden text-muted lg:table-cell">{a._count.findings}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
            <Pagination page={query.data!.page} pageSize={query.data!.pageSize} total={query.data!.total} onPage={setPage} />
          </>
        )}
      </Card>
    </>
  );
}
