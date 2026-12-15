'use client';

import { useMutation, useQueryClient } from '@tanstack/react-query';
import { ShieldCheck } from 'lucide-react';
import { useTheme } from 'next-themes';
import QRCode from 'qrcode';
import * as React from 'react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Alert, FormError, PageHeader } from '@/components/ui/feedback';
import { Field, Input, Select } from '@/components/ui/form';
import { useSession } from '@/hooks/session';
import { api } from '@/lib/api';

export default function SettingsPage() {
  return (
    <>
      <PageHeader title="Settings" description="Your profile, security and display preferences." />
      <div className="grid max-w-4xl gap-4">
        <ProfileCard />
        <MfaCard />
        <AppearanceCard />
      </div>
    </>
  );
}

function ProfileCard() {
  const { me } = useSession();
  const qc = useQueryClient();
  const zones = React.useMemo(() => ['UTC', ...Intl.supportedValuesOf('timeZone')], []);
  const [name, setName] = React.useState(me.user.name);
  const [timezone, setTimezone] = React.useState(me.user.timezone);
  const save = useMutation({
    mutationFn: () => api('/users/me', { method: 'PATCH', body: { name, timezone }, org: false }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['me'] }),
  });
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Profile</CardTitle>
          <CardDescription>Timestamps are stored in UTC and displayed in your time zone.</CardDescription>
        </div>
      </CardHeader>
      <CardContent>
        <form
          className="grid gap-4 md:grid-cols-2"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate();
          }}
        >
          <div className="md:col-span-2">
            <FormError error={save.error} />
            {save.isSuccess && <Alert tone="success" title="Profile updated" />}
          </div>
          <Field id="name" label="Name">
            <Input value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
          <Field id="email" label="Email" hint="Contact support to change your sign-in email.">
            <Input value={me.user.email} disabled />
          </Field>
          <Field id="tz" label="Time zone">
            <Select value={timezone} onChange={(e) => setTimezone(e.target.value)}>
              {zones.map((z) => (
                <option key={z} value={z}>
                  {z}
                </option>
              ))}
            </Select>
          </Field>
          <Field id="locale" label="Language" hint="Additional languages are planned; the UI is localization-ready.">
            <Select value="en" disabled>
              <option value="en">English</option>
            </Select>
          </Field>
          <div className="flex justify-end md:col-span-2">
            <Button type="submit" loading={save.isPending}>
              Save profile
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}

function MfaCard() {
  const { me } = useSession();
  const qc = useQueryClient();
  const [setup, setSetup] = React.useState<{ secret: string; otpauthUri: string; qr: string } | null>(null);
  const [code, setCode] = React.useState('');
  const [password, setPassword] = React.useState('');
  const begin = useMutation({
    mutationFn: () => api<{ secret: string; otpauthUri: string }>('/auth/mfa/setup', { method: 'POST', org: false }),
    onSuccess: async (r) => setSetup({ ...r, qr: await QRCode.toDataURL(r.otpauthUri, { margin: 1, width: 192 }) }),
  });
  const enable = useMutation({
    mutationFn: () => api('/auth/mfa/enable', { method: 'POST', body: { code }, org: false }),
    onSuccess: async () => {
      setSetup(null);
      setCode('');
      await qc.invalidateQueries({ queryKey: ['me'] });
    },
  });
  const disable = useMutation({
    mutationFn: () => api('/auth/mfa/disable', { method: 'POST', body: { code, password }, org: false }),
    onSuccess: async () => {
      setCode('');
      setPassword('');
      await qc.invalidateQueries({ queryKey: ['me'] });
    },
  });

  return (
    <Card id="mfa">
      <CardHeader>
        <div>
          <CardTitle className="flex items-center gap-2">
            <ShieldCheck className="size-4 text-accent" aria-hidden /> Multi-factor authentication
          </CardTitle>
          <CardDescription>Required to approve targets and assessments and to manage the team. Uses any TOTP authenticator app.</CardDescription>
        </div>
        {me.user.mfaEnabled ? <Badge tone="ok">Enabled</Badge> : <Badge tone="warn">Not enabled</Badge>}
      </CardHeader>
      <CardContent>
        {me.user.mfaEnabled ? (
          <form
            className="grid gap-4 md:grid-cols-3 md:items-end"
            onSubmit={(e) => {
              e.preventDefault();
              if (window.confirm('Disable MFA? You will no longer be able to approve testing.')) disable.mutate();
            }}
          >
            <div className="md:col-span-3">
              <FormError error={disable.error} />
            </div>
            <Field id="dis-pw" label="Password">
              <Input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
            </Field>
            <Field id="dis-code" label="Current code">
              <Input inputMode="numeric" maxLength={6} autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} />
            </Field>
            <Button type="submit" variant="secondary" loading={disable.isPending} disabled={!password || code.length !== 6}>
              Disable MFA
            </Button>
          </form>
        ) : setup ? (
          <div className="grid gap-6 md:grid-cols-[auto_1fr]">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src={setup.qr} alt="QR code for your authenticator app" width={192} height={192} className="rounded-lg bg-white p-2" />
            <form
              className="space-y-3"
              onSubmit={(e) => {
                e.preventDefault();
                enable.mutate();
              }}
            >
              <p className="text-sm text-muted">Scan the QR code, or enter this key manually:</p>
              <code className="block break-all rounded-lg bg-surface-2 px-3 py-2 font-mono text-[13px] text-fg">{setup.secret.replace(/(.{4})/g, '$1 ').trim()}</code>
              <FormError error={enable.error} />
              <Field id="mfa-code" label="Enter the 6-digit code to confirm">
                <Input inputMode="numeric" maxLength={6} autoComplete="one-time-code" className="font-mono tracking-[0.3em]" value={code} onChange={(e) => setCode(e.target.value)} />
              </Field>
              <Button type="submit" loading={enable.isPending} disabled={code.length !== 6}>
                Enable MFA
              </Button>
              <p className="text-xs text-faint">Other signed-in sessions will be signed out once MFA is enabled.</p>
            </form>
          </div>
        ) : (
          <>
            <FormError error={begin.error} />
            <Button onClick={() => begin.mutate()} loading={begin.isPending}>
              Set up authenticator app
            </Button>
          </>
        )}
      </CardContent>
    </Card>
  );
}

function AppearanceCard() {
  const { theme, setTheme } = useTheme();
  return (
    <Card>
      <CardHeader>
        <CardTitle>Appearance</CardTitle>
      </CardHeader>
      <CardContent>
        <Field id="theme" label="Theme" className="max-w-xs">
          <Select value={theme ?? 'system'} onChange={(e) => setTheme(e.target.value)}>
            <option value="dark">Dark (navy)</option>
            <option value="light">Light</option>
            <option value="system">Match system</option>
          </Select>
        </Field>
      </CardContent>
    </Card>
  );
}
