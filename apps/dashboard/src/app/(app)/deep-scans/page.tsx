'use client';

import { MailCheck } from 'lucide-react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { PageHeader } from '@/components/ui/feedback';

export default function DeepScanAccessPage() {
  return (
    <>
      <PageHeader title="Website Assessment Requests" description="Website assessment intake is handled by the PaymentProof review team." />
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2"><MailCheck className="size-5"/> Send your website details by email</CardTitle>
          <CardDescription>There is no client-side website submission form. The PaymentProof team will add your website after receiving your request.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-2 text-sm text-muted">
          <p>Please email the PaymentProof team using the contact address provided to you.</p>
          <p>Include your company name, contact person, business email, website URL, requested testing scope, and signed written authorization from the website owner.</p>
          <p>The team will manually review your authorization document. Your website will become available in the scanner only after an administrator approves the website and its scope.</p>
        </CardContent>
      </Card>
    </>
  );
}
