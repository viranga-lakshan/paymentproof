'use client';

import { TARGET_ENVIRONMENTS, TARGET_STATUSES } from '@paymentproof/shared-types';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { Globe, Plus, Search } from 'lucide-react';
import Link from 'next/link';
import * as React from 'react';
import { EnvBadge, ENV_LABEL, TargetStatusBadge } from '@/components/ui/badge';
import { buttonVariants } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { EmptyState, ErrorState, LoadingRows, PageHeader, Pagination } from '@/components/ui/feedback';
import { Input, Select } from '@/components/ui/form';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/table';
import { useSession } from '@/hooks/session';
import { api } from '@/lib/api';
import { formatDate, humanize } from '@/lib/format';
import type { Paginated, Target } from '@/types/api';

function useDebounced<T>(value: T, ms = 300) {
  const [v, setV] = React.useState(value);
  React.useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

export default function TargetsPage() {
  const { org, can, timeZone } = useSession();
  const [search, setSearch] = React.useState('');
  const [status, setStatus] = React.useState('');
  const [environment, setEnvironment] = React.useState('');
  const [page, setPage] = React.useState(1);
  const q = useDebounced(search);
  React.useEffect(() => setPage(1), [q, status, environment]);

  const query = useQuery({
    queryKey: ['targets', org.id, { q, status, environment, page }],
    queryFn: () => api<Paginated<Target>>('/targets', { query: { q, status, environment, page, pageSize: 20 } }),
    placeholderData: keepPreviousData,
  });
  const filtered = Boolean(q || status || environment);

  return (
    <>
      <PageHeader
        title="Targets"
        description="Websites registered for assessment. Testing is only possible after ownership verification and approval."
        actions={
          can('target.create') && (
            <Link href="/targets/new" className={buttonVariants()}>
              <Plus /> Add target
            </Link>
          )
        }
      />
      <Card>
        <div className="flex flex-col gap-3 border-b border-border p-4 md:flex-row">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-faint" aria-hidden />
            <Input aria-label="Search targets" placeholder="Search domain or business name" className="pl-9" value={search} onChange={(e) => setSearch(e.target.value)} />
          </div>
          <Select aria-label="Filter by status" className="md:w-56" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All statuses</option>
            {TARGET_STATUSES.map((s) => (
              <option key={s} value={s}>
                {humanize(s)}
              </option>
            ))}
          </Select>
          <Select aria-label="Filter by environment" className="md:w-44" value={environment} onChange={(e) => setEnvironment(e.target.value)}>
            <option value="">All environments</option>
            {TARGET_ENVIRONMENTS.map((e) => (
              <option key={e} value={e}>
                {ENV_LABEL[e]}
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
            icon={Globe}
            title={filtered ? 'No targets match these filters' : 'No targets yet'}
            description={filtered ? 'Try a different search or filter.' : 'Register a website you own or are explicitly authorized to test.'}
            action={
              !filtered && can('target.create') ? (
                <Link href="/targets/new" className={buttonVariants()}>
                  <Plus /> Add target
                </Link>
              ) : undefined
            }
          />
        ) : (
          <>
            <Table>
              <THead>
                <TR>
                  <TH>Website</TH>
                  <TH>Environment</TH>
                  <TH>Status</TH>
                  <TH className="hidden lg:table-cell">Payment provider</TH>
                  <TH className="hidden md:table-cell">Verified until</TH>
                  <TH className="hidden md:table-cell">Added</TH>
                </TR>
              </THead>
              <TBody>
                {query.data!.items.map((t) => (
                  <TR key={t.id} className="hover:bg-surface-2">
                    <TD>
                      <Link href={`/targets/${t.id}`} className="font-medium text-fg hover:text-accent">
                        {t.displayDomain}
                      </Link>
                      <p className="text-xs text-muted">{t.businessName}</p>
                    </TD>
                    <TD>
                      <EnvBadge env={t.environment} />
                    </TD>
                    <TD>
                      <TargetStatusBadge status={t.status} />
                    </TD>
                    <TD className="hidden text-muted lg:table-cell">{t.paymentProvider ?? '—'}</TD>
                    <TD className="hidden text-muted md:table-cell">{formatDate(t.verificationExpiresAt, timeZone)}</TD>
                    <TD className="hidden text-muted md:table-cell">{formatDate(t.createdAt, timeZone)}</TD>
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
