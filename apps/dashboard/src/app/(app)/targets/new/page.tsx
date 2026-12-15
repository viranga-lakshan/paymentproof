'use client';

import { zodResolver } from '@hookform/resolvers/zod';
import { TARGET_ENVIRONMENTS } from '@paymentproof/shared-types';
import { emailSchema, hostPatternSchema } from '@paymentproof/validation';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { ArrowLeft } from 'lucide-react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useForm } from 'react-hook-form';
import { z } from 'zod';
import { ENV_LABEL } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Alert, FormError, PageHeader } from '@/components/ui/feedback';
import { Field, Input, Select, Textarea } from '@/components/ui/form';
import { useSession } from '@/hooks/session';
import { api } from '@/lib/api';
import type { Target } from '@/types/api';

const optional = z.string().trim().max(100);
const formSchema = z.object({
  url: z
    .string()
    .trim()
    .min(1, 'Website URL is required')
    .refine((v) => {
      try {
        const u = new URL(v);
        return u.protocol === 'https:' || u.protocol === 'http:';
      } catch {
        return false;
      }
    }, 'Enter a full URL such as https://shop.example.com'),
  businessName: z.string().trim().min(1, 'Required').max(200),
  environment: z.enum(TARGET_ENVIRONMENTS),
  websitePlatform: optional,
  ecommercePlatform: optional,
  paymentProvider: optional,
  scope: z.string().refine(
    (v) => v.split(/[\s,]+/).filter(Boolean).every((p) => hostPatternSchema.safeParse(p).success),
    'One host per line, e.g. shop.example.com or *.example.com',
  ),
  ownerAuthorizerName: z.string().trim().min(1, 'Required').max(150),
  ownerAuthorizerTitle: z.string().trim().min(1, 'Required').max(150),
  assessmentContactName: z.string().trim().min(1, 'Required').max(150),
  assessmentContactEmail: emailSchema,
  ownershipAttestation: z.boolean().refine((v) => v, 'You must confirm authorization'),
});
type FormValues = z.input<typeof formSchema>;

export default function NewTargetPage() {
  const router = useRouter();
  const qc = useQueryClient();
  const { org } = useSession();
  const form = useForm<FormValues>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      url: '',
      businessName: '',
      environment: 'STAGING',
      websitePlatform: '',
      ecommercePlatform: '',
      paymentProvider: '',
      scope: '',
      ownerAuthorizerName: '',
      ownerAuthorizerTitle: '',
      assessmentContactName: '',
      assessmentContactEmail: '',
      ownershipAttestation: false,
    },
  });
  const create = useMutation({
    mutationFn: (v: FormValues) =>
      api<{ target: Target }>('/targets', {
        method: 'POST',
        body: {
          url: v.url,
          businessName: v.businessName,
          environment: v.environment,
          websitePlatform: v.websitePlatform || undefined,
          ecommercePlatform: v.ecommercePlatform || undefined,
          paymentProvider: v.paymentProvider || undefined,
          approvedScope: v.scope.split(/[\s,]+/).filter(Boolean),
          ownerAuthorizerName: v.ownerAuthorizerName,
          ownerAuthorizerTitle: v.ownerAuthorizerTitle,
          assessmentContactName: v.assessmentContactName,
          assessmentContactEmail: v.assessmentContactEmail,
          ownershipAttestation: v.ownershipAttestation,
        },
      }),
    onSuccess: async ({ target }) => {
      await qc.invalidateQueries({ queryKey: ['targets', org.id] });
      router.push(`/targets/${target.id}`);
    },
  });
  const { errors } = form.formState;
  const env = form.watch('environment');

  return (
    <>
      <Link href="/targets" className="mb-4 inline-flex items-center gap-1.5 text-sm text-muted hover:text-fg">
        <ArrowLeft className="size-4" aria-hidden /> Targets
      </Link>
      <PageHeader title="Add target" description="Register a website. You will verify ownership on the next screen before any testing is possible." />
      <form noValidate onSubmit={form.handleSubmit((v) => create.mutate(v))} className="grid max-w-4xl gap-4">
        <FormError error={create.error} />
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Website</CardTitle>
              <CardDescription>Internationalized domain names are supported and stored in punycode.</CardDescription>
            </div>
          </CardHeader>
          <CardContent className="grid gap-4 md:grid-cols-2">
            <Field id="url" label="Website URL" error={errors.url?.message} className="md:col-span-2">
              <Input placeholder="https://shop.example.com" autoComplete="url" {...form.register('url')} />
            </Field>
            <Field id="businessName" label="Business name" error={errors.businessName?.message}>
              <Input autoComplete="organization" {...form.register('businessName')} />
            </Field>
            <Field id="environment" label="Testing environment" error={errors.environment?.message}>
              <Select {...form.register('environment')}>
                {TARGET_ENVIRONMENTS.map((e) => (
                  <option key={e} value={e}>
                    {ENV_LABEL[e]}
                  </option>
                ))}
              </Select>
            </Field>
            {env === 'PRODUCTION' && (
              <Alert tone="warning" className="md:col-span-2" title="Production limits">
                Production targets are limited to non-destructive methods: state-changing payment, webhook, fulfilment and active API tests are blocked. Use a staging or lab environment for deep testing.
              </Alert>
            )}
            {env === 'LOCAL_LAB' && (
              <Alert tone="info" className="md:col-span-2" title="Local lab mode">
                Lab targets may use loopback or private hosts only when the deployment enables lab mode and the host is allow-listed (default: localhost, 127.0.0.1).
              </Alert>
            )}
            <Field id="websitePlatform" label="Website platform" hint="Optional, e.g. Next.js, WordPress">
              <Input {...form.register('websitePlatform')} />
            </Field>
            <Field id="ecommercePlatform" label="E-commerce platform" hint="Optional, e.g. WooCommerce, Shopify">
              <Input {...form.register('ecommercePlatform')} />
            </Field>
            <Field id="paymentProvider" label="Payment provider" hint="Optional, e.g. Stripe, PayHere">
              <Input {...form.register('paymentProvider')} />
            </Field>
            <Field
              id="scope"
              label="Approved scope"
              hint="One host per line. Leave empty to scope to the exact host only. Wildcards (*.example.com) require DNS verification."
              error={errors.scope?.message}
              className="md:col-span-2"
            >
              <Textarea rows={3} placeholder={'shop.example.com\n*.shop.example.com'} className="font-mono text-[13px]" {...form.register('scope')} />
            </Field>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Authorization</CardTitle>
              <CardDescription>Who owns the site and who should be contacted during testing.</CardDescription>
            </div>
          </CardHeader>
          <CardContent className="grid gap-4 md:grid-cols-2">
            <Field id="ownerAuthorizerName" label="Owner / authorizer name" error={errors.ownerAuthorizerName?.message}>
              <Input {...form.register('ownerAuthorizerName')} />
            </Field>
            <Field id="ownerAuthorizerTitle" label="Authorizer title" error={errors.ownerAuthorizerTitle?.message}>
              <Input placeholder="e.g. CTO, Head of Security" {...form.register('ownerAuthorizerTitle')} />
            </Field>
            <Field id="assessmentContactName" label="Assessment contact" error={errors.assessmentContactName?.message}>
              <Input {...form.register('assessmentContactName')} />
            </Field>
            <Field id="assessmentContactEmail" label="Contact email" error={errors.assessmentContactEmail?.message}>
              <Input type="email" {...form.register('assessmentContactEmail')} />
            </Field>
            <div className="md:col-span-2">
              <label className="flex items-start gap-3 rounded-lg border border-border bg-surface-2 p-3 text-sm">
                <input type="checkbox" className="mt-0.5 size-4 accent-[var(--accent)]" aria-invalid={Boolean(errors.ownershipAttestation)} {...form.register('ownershipAttestation')} />
                <span>
                  I confirm that my organization owns this website or holds written permission from its owner to perform security testing, and that testing will stay within
                  the approved scope.
                </span>
              </label>
              {errors.ownershipAttestation && (
                <p role="alert" className="mt-1.5 text-xs font-medium text-danger">
                  {errors.ownershipAttestation.message}
                </p>
              )}
            </div>
          </CardContent>
        </Card>
        <div className="flex justify-end gap-2">
          <Link href="/targets" className="inline-flex h-9 items-center rounded-lg px-4 text-sm font-medium text-muted hover:bg-surface-2 hover:text-fg">
            Cancel
          </Link>
          <Button type="submit" loading={create.isPending}>
            Register target
          </Button>
        </div>
      </form>
    </>
  );
}
