'use client';

import { zodResolver } from '@hookform/resolvers/zod';
import { createOrganizationSchema } from '@paymentproof/validation';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useRouter } from 'next/navigation';
import { useForm } from 'react-hook-form';
import type { z } from 'zod';
import { Button } from '@/components/ui/button';
import { FormError } from '@/components/ui/feedback';
import { Field, Input } from '@/components/ui/form';
import { api, setActiveOrgId } from '@/lib/api';

type Values = z.infer<typeof createOrganizationSchema>;

export default function OnboardingPage() {
  const router = useRouter();
  const qc = useQueryClient();
  const form = useForm<Values>({ resolver: zodResolver(createOrganizationSchema), defaultValues: { name: '' } });
  const create = useMutation({
    mutationFn: (v: Values) => api<{ organization: { id: string } }>('/organizations', { method: 'POST', body: v, org: false }),
    onSuccess: async (res) => {
      setActiveOrgId(res.organization.id);
      await qc.invalidateQueries({ queryKey: ['me'] });
      router.replace('/overview');
    },
  });

  return (
    <>
      <p className="text-xs font-semibold uppercase tracking-[0.08em] text-accent">Step 1 of 1</p>
      <h2 className="mt-2 text-2xl font-semibold tracking-tight">Create your organization</h2>
      <p className="mt-1 text-sm text-muted">Targets, assessments and evidence belong to an organization and are never visible to other organizations.</p>
      <form className="mt-8 space-y-4" noValidate onSubmit={form.handleSubmit((v) => create.mutate(v))}>
        <FormError error={create.error} />
        <Field id="name" label="Organization name" hint="Your company or security team." error={form.formState.errors.name?.message}>
          <Input autoComplete="organization" {...form.register('name')} />
        </Field>
        <Button type="submit" size="lg" className="w-full" loading={create.isPending}>
          Continue
        </Button>
      </form>
    </>
  );
}
