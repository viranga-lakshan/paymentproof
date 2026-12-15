'use client';

import type { Permission } from '@paymentproof/shared-types';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import * as React from 'react';
import { api, getActiveOrgId, setActiveOrgId } from '@/lib/api';
import type { Me } from '@/types/api';

export function useMe() {
  return useQuery({ queryKey: ['me'], queryFn: () => api<Me>('/auth/me', { org: false }), retry: false, staleTime: 30_000 });
}

interface SessionValue {
  me: Me;
  org: Me['organizations'][number];
  timeZone: string;
  can: (p: Permission) => boolean;
  switchOrg: (id: string) => void;
}

const SessionContext = React.createContext<SessionValue | null>(null);

export function SessionProvider({ me, children }: { me: Me; children: React.ReactNode }) {
  const qc = useQueryClient();
  const [orgId, setOrgId] = React.useState(() => {
    const stored = getActiveOrgId();
    return me.organizations.some((o) => o.id === stored) ? stored! : me.organizations[0]!.id;
  });
  React.useEffect(() => setActiveOrgId(orgId), [orgId]);
  const org = me.organizations.find((o) => o.id === orgId) ?? me.organizations[0]!;

  const value = React.useMemo<SessionValue>(
    () => ({
      me,
      org,
      timeZone: me.user.timezone || 'UTC',
      can: (p) => org.permissions.includes(p),
      switchOrg: (id) => {
        setActiveOrgId(id);
        setOrgId(id);
        // Drop every tenant-scoped cache entry so nothing from the previous org is shown.
        qc.removeQueries({ predicate: (q) => q.queryKey[0] !== 'me' });
      },
    }),
    [me, org, qc],
  );
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionValue {
  const v = React.useContext(SessionContext);
  if (!v) throw new Error('useSession must be used inside SessionProvider');
  return v;
}
