'use client';

import { zodResolver } from '@hookform/resolvers/zod';
import { mfaCodeSchema } from '@paymentproof/validation';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useRouter } from 'next/navigation';
import { useForm } from 'react-hook-form';
import type { z } from 'zod';
import { Button } from '@/components/ui/button';
import { FormError } from '@/components/ui/feedback';
import { Field, Input } from '@/components/ui/form';
import { api } from '@/lib/api';

type Values = z.infer<typeof mfaCodeSchema>;

export default function MfaChallengePage() {
  const router = useRouter();
  const qc = useQueryClient();
  const form = useForm<Values>({ resolver: zodResolver(mfaCodeSchema), defaultValues: { code: '' } });
  const verify = useMutation({
    mutationFn: (v: Values) => api('/auth/mfa/verify', { method: 'POST', body: v, org: false }),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['me'] });
      router.replace('/overview');
    },
  });
  const cancel = useMutation({
    mutationFn: () => api('/auth/logout', { method: 'POST', org: false }),
    onSettled: () => router.replace('/login'),
  });

  return (
    <>
      <h2 className="text-2xl font-semibold tracking-tight">Two-step verification</h2>
      <p className="mt-1 text-sm text-muted">Enter the 6-digit code from your authenticator app.</p>
      <form className="mt-8 space-y-4" noValidate onSubmit={form.handleSubmit((v) => verify.mutate(v))}>
        <FormError error={verify.error} />
        <Field id="code" label="Authentication code" error={form.formState.errors.code?.message}>
          <Input inputMode="numeric" autoComplete="one-time-code" maxLength={6} className="h-11 text-center font-mono text-lg tracking-[0.4em]" autoFocus {...form.register('code')} />
        </Field>
        <Button type="submit" size="lg" className="w-full" loading={verify.isPending}>
          Verify
        </Button>
        <Button type="button" variant="ghost" className="w-full" onClick={() => cancel.mutate()}>
          Use a different account
        </Button>
      </form>
    </>
  );
}
