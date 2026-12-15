'use client';

import { zodResolver } from '@hookform/resolvers/zod';
import { registerSchema, type RegisterInput } from '@paymentproof/validation';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useForm } from 'react-hook-form';
import { Button } from '@/components/ui/button';
import { FormError } from '@/components/ui/feedback';
import { Field, Input } from '@/components/ui/form';
import { api } from '@/lib/api';

export default function RegisterPage() {
  const router = useRouter();
  const qc = useQueryClient();
  const form = useForm<RegisterInput>({ resolver: zodResolver(registerSchema), defaultValues: { name: '', email: '', password: '' } });
  const register = useMutation({
    mutationFn: (v: RegisterInput) => api('/auth/register', { method: 'POST', body: v, org: false }),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ['me'] });
      router.replace('/onboarding');
    },
  });
  const { errors } = form.formState;

  return (
    <>
      <h2 className="text-2xl font-semibold tracking-tight">Create your account</h2>
      <p className="mt-1 text-sm text-muted">Start assessing payment flows you are authorized to test.</p>
      <form className="mt-8 space-y-4" noValidate onSubmit={form.handleSubmit((v) => register.mutate(v))}>
        <FormError error={register.error} />
        <Field id="name" label="Full name" error={errors.name?.message}>
          <Input autoComplete="name" {...form.register('name')} />
        </Field>
        <Field id="email" label="Work email" error={errors.email?.message}>
          <Input type="email" autoComplete="email" {...form.register('email')} />
        </Field>
        <Field id="password" label="Password" hint="At least 12 characters, including letters and numbers." error={errors.password?.message}>
          <Input type="password" autoComplete="new-password" {...form.register('password')} />
        </Field>
        <Button type="submit" size="lg" className="w-full" loading={register.isPending}>
          Create account
        </Button>
      </form>
      <p className="mt-6 text-center text-sm text-muted">
        Already have an account?{' '}
        <Link className="font-medium text-accent hover:underline" href="/login">
          Sign in
        </Link>
      </p>
    </>
  );
}
