'use client';

import { zodResolver } from '@hookform/resolvers/zod';
import { loginSchema, type LoginInput } from '@paymentproof/validation';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useForm } from 'react-hook-form';
import { Button } from '@/components/ui/button';
import { FormError } from '@/components/ui/feedback';
import { Field, Input } from '@/components/ui/form';
import { api } from '@/lib/api';

export default function LoginPage() {
  const router = useRouter();
  const qc = useQueryClient();
  const form = useForm<LoginInput>({ resolver: zodResolver(loginSchema), defaultValues: { email: '', password: '' } });
  const login = useMutation({
    mutationFn: (v: LoginInput) => api<{ mfaRequired: boolean }>('/auth/login', { method: 'POST', body: v, org: false }),
    onSuccess: async (res) => {
      await qc.invalidateQueries({ queryKey: ['me'] });
      router.replace(res.mfaRequired ? '/login/mfa' : '/overview');
    },
  });
  const { errors } = form.formState;

  return (
    <>
      <h2 className="text-2xl font-semibold tracking-tight">Sign in</h2>
      <p className="mt-1 text-sm text-muted">Welcome back. Enter your credentials to continue.</p>
      <form className="mt-8 space-y-4" noValidate onSubmit={form.handleSubmit((v) => login.mutate(v))}>
        <FormError error={login.error} />
        <Field id="email" label="Work email" error={errors.email?.message}>
          <Input type="email" autoComplete="email" {...form.register('email')} />
        </Field>
        <Field id="password" label="Password" error={errors.password?.message}>
          <Input type="password" autoComplete="current-password" {...form.register('password')} />
        </Field>
        <Button type="submit" size="lg" className="w-full" loading={login.isPending}>
          Sign in
        </Button>
      </form>
      <p className="mt-6 text-center text-sm text-muted">
        New to PaymentProof?{' '}
        <Link className="font-medium text-accent hover:underline" href="/register">
          Create an account
        </Link>
      </p>
    </>
  );
}
