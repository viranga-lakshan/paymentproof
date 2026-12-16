'use client';

import type { Permission } from '@paymentproof/shared-types';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Bell,
  Building2,
  Bug,
  ClipboardCheck,
  CreditCard,
  FileText,
  FlaskConical,
  Globe,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Network,
  ScrollText,
  Settings,
  ShieldCheck,
  Sun,
  Target,
  Users,
  X,
  type LucideIcon,
} from 'lucide-react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useTheme } from 'next-themes';
import * as React from 'react';
import { Button } from '@/components/ui/button';
import { Skeleton } from '@/components/ui/feedback';
import { Select } from '@/components/ui/form';
import { SessionProvider, useMe, useSession } from '@/hooks/session';
import { api, ApiError } from '@/lib/api';
import { cn } from '@/lib/utils';
import { Logo } from './logo';

interface NavItem {
  label: string;
  href: string;
  icon: LucideIcon;
  permission?: Permission;
  /** Modules arriving in a later phase are shown as roadmap entries, not links. */
  phase?: number;
  platformAdmin?: boolean;
}

const NAV: Array<{ heading: string; items: NavItem[] }> = [
  {
    heading: 'Assess',
    items: [
      { label: 'Overview', href: '/overview', icon: LayoutDashboard },
      { label: 'Targets', href: '/targets', icon: Target, permission: 'target.view' },
      { label: 'Assessments', href: '/assessments', icon: ClipboardCheck, permission: 'assessment.view' },
      { label: 'Website Scanner', href: '/scanner', icon: Globe, permission: 'publicscan.view' },
      { label: 'Deep Scan Access', href: '/deep-scans', icon: ShieldCheck, permission: 'publicscan.create' },
      { label: 'Payment Security', href: '/payment-security', icon: CreditCard, phase: 5 },
      { label: 'API Security', href: '/api-security', icon: Network, phase: 5 },
      { label: 'Payment Logic Tests', href: '/payment-logic', icon: FlaskConical, phase: 4 },
    ],
  },
  {
    heading: 'Results',
    items: [
      { label: 'Evidence Center', href: '/evidence', icon: ShieldCheck, phase: 6 },
      { label: 'Vulnerabilities', href: '/vulnerabilities', icon: Bug, phase: 6 },
      { label: 'Reports', href: '/reports', icon: FileText, phase: 6 },
      { label: 'Notifications', href: '/notifications', icon: Bell, phase: 7 },
    ],
  },
  {
    heading: 'Administration',
    items: [
      { label: 'Organizations', href: '/organizations', icon: Building2 },
      { label: 'Deep Scan Reviews', href: '/admin/deep-scans', icon: ClipboardCheck, platformAdmin: true },
      { label: 'Team Members', href: '/team', icon: Users, permission: 'team.view' },
      { label: 'Audit Logs', href: '/audit-logs', icon: ScrollText, permission: 'audit.view' },
      { label: 'Settings', href: '/settings', icon: Settings },
    ],
  },
];

/** Authenticated application frame. Redirects to login / MFA / onboarding as needed. */
export function AppShell({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const { data: me, error, isLoading } = useMe();

  React.useEffect(() => {
    if (error instanceof ApiError && (error.status === 401 || error.code === 'MFA_PENDING')) router.replace('/login');
    else if (me?.session.mfaPending) router.replace('/login/mfa');
    else if (me && me.organizations.length === 0) router.replace('/onboarding');
  }, [me, error, router]);

  if (isLoading || !me || me.session.mfaPending || me.organizations.length === 0) {
    return (
      <div className="flex min-h-screen" role="status" aria-label="Loading workspace">
        <div className="hidden w-64 border-r border-border bg-surface p-4 lg:block">
          <Skeleton className="mb-8 h-7 w-36" />
          {Array.from({ length: 8 }, (_, i) => (
            <Skeleton key={i} className="mb-2 h-8 w-full" />
          ))}
        </div>
        <div className="flex-1 p-8">
          <Skeleton className="mb-6 h-8 w-64" />
          <div className="grid gap-4 md:grid-cols-4">
            {Array.from({ length: 4 }, (_, i) => (
              <Skeleton key={i} className="h-28" />
            ))}
          </div>
        </div>
      </div>
    );
  }

  return (
    <SessionProvider me={me}>
      <Frame>{children}</Frame>
    </SessionProvider>
  );
}

function Frame({ children }: { children: React.ReactNode }) {
  const [open, setOpen] = React.useState(false);
  const pathname = usePathname();
  React.useEffect(() => setOpen(false), [pathname]);

  return (
    <div className="min-h-screen lg:flex">
      <a href="#main" className="sr-only z-50 rounded bg-accent px-3 py-2 text-accent-fg focus:not-sr-only focus:fixed focus:left-3 focus:top-3">
        Skip to content
      </a>
      {open && <div className="fixed inset-0 z-30 bg-black/50 lg:hidden" onClick={() => setOpen(false)} aria-hidden />}
      <aside
        className={cn(
          'fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-border bg-surface transition-transform lg:sticky lg:top-0 lg:h-screen lg:translate-x-0',
          open ? 'translate-x-0' : '-translate-x-full',
        )}
        aria-label="Primary"
      >
        <div className="flex h-16 items-center justify-between px-5">
          <Link href="/overview" aria-label="PaymentProof home">
            <Logo />
          </Link>
          <Button variant="ghost" size="icon" className="lg:hidden" onClick={() => setOpen(false)} aria-label="Close navigation">
            <X />
          </Button>
        </div>
        <Sidebar />
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar onMenu={() => setOpen(true)} />
        <main id="main" className="mx-auto w-full max-w-[1400px] flex-1 px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
          {children}
        </main>
      </div>
    </div>
  );
}

function Sidebar() {
  const pathname = usePathname();
  const { can, me } = useSession();
  return (
    <nav className="flex-1 overflow-y-auto px-3 pb-6">
      {NAV.map((section) => (
        <div key={section.heading} className="mt-4 first:mt-1">
          <p className="px-3 pb-1.5 text-[11px] font-semibold uppercase tracking-[0.08em] text-faint">{section.heading}</p>
          <ul className="space-y-0.5">
            {section.items
              .filter((item) => (!item.permission || can(item.permission)) && (!item.platformAdmin || me.user.platformRole === 'SUPER_ADMIN'))
              .map((item) => {
                const Icon = item.icon;
                if (item.phase) {
                  return (
                    <li key={item.href}>
                      <span
                        className="flex cursor-default items-center gap-3 rounded-lg px-3 py-2 text-sm text-faint"
                        title={`Planned for implementation phase ${item.phase}`}
                        aria-disabled="true"
                      >
                        <Icon className="size-4" aria-hidden />
                        <span className="flex-1">{item.label}</span>
                        <span className="rounded border border-border px-1.5 text-[10px] font-medium uppercase tracking-wide">Phase {item.phase}</span>
                      </span>
                    </li>
                  );
                }
                const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
                return (
                  <li key={item.href}>
                    <Link
                      href={item.href}
                      aria-current={active ? 'page' : undefined}
                      className={cn(
                        'flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors',
                        active ? 'bg-accent-soft text-accent' : 'text-muted hover:bg-surface-2 hover:text-fg',
                      )}
                    >
                      <Icon className="size-4" aria-hidden />
                      {item.label}
                    </Link>
                  </li>
                );
              })}
          </ul>
        </div>
      ))}
    </nav>
  );
}

function Topbar({ onMenu }: { onMenu: () => void }) {
  const { me, org, switchOrg } = useSession();
  const { resolvedTheme, setTheme } = useTheme();
  const router = useRouter();
  const qc = useQueryClient();
  const logout = useMutation({
    mutationFn: () => api('/auth/logout', { method: 'POST', org: false }),
    onSettled: () => {
      qc.clear();
      router.replace('/login');
    },
  });

  return (
    <header className="sticky top-0 z-20 flex h-16 items-center gap-3 border-b border-border bg-bg/85 px-4 backdrop-blur sm:px-6 lg:px-8">
      <Button variant="ghost" size="icon" className="lg:hidden" onClick={onMenu} aria-label="Open navigation">
        <Menu />
      </Button>
      <div className="flex min-w-0 items-center gap-2">
        <label htmlFor="org-switcher" className="sr-only">
          Active organization
        </label>
        <Select id="org-switcher" value={org.id} onChange={(e) => switchOrg(e.target.value)} className="h-8 max-w-[220px] text-[13px] font-medium">
          {me.organizations.map((o) => (
            <option key={o.id} value={o.id}>
              {o.name}
            </option>
          ))}
        </Select>
        <span className="hidden text-xs text-faint sm:inline">{org.role.replace('_', ' ').toLowerCase()}</span>
      </div>
      <div className="ml-auto flex items-center gap-1">
        {!me.user.mfaEnabled && (
          <Link href="/settings#mfa" className="mr-2 hidden rounded-md bg-warn-soft px-2.5 py-1 text-xs font-medium text-warn md:inline">
            Enable MFA to approve testing
          </Link>
        )}
        <Button
          variant="ghost"
          size="icon"
          onClick={() => setTheme(resolvedTheme === 'dark' ? 'light' : 'dark')}
          aria-label={`Switch to ${resolvedTheme === 'dark' ? 'light' : 'dark'} theme`}
        >
          {resolvedTheme === 'dark' ? <Sun /> : <Moon />}
        </Button>
        <div className="ml-2 hidden text-right sm:block">
          <p className="text-[13px] font-medium leading-tight text-fg">{me.user.name}</p>
          <p className="text-xs leading-tight text-faint">{me.user.email}</p>
        </div>
        <Button variant="ghost" size="icon" onClick={() => logout.mutate()} loading={logout.isPending} aria-label="Sign out">
          {!logout.isPending && <LogOut />}
        </Button>
      </div>
    </header>
  );
}
