import { Lock, ScanSearch, ShieldCheck } from 'lucide-react';
import { Logo } from '@/components/layout/logo';

export default function AuthLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="grid min-h-screen lg:grid-cols-[1.05fr_1fr]">
      <section className="relative hidden overflow-hidden border-r border-border bg-surface lg:flex lg:flex-col lg:justify-between lg:p-12">
        <Logo />
        <div className="max-w-md">
          <h1 className="text-3xl font-semibold leading-tight tracking-tight text-fg">Prove your payment flow can’t be talked into “paid”.</h1>
          <p className="mt-4 text-[15px] leading-relaxed text-muted">
            Authorized assessments of checkout, webhook and fulfilment logic — scoped to domains you have verified, with tamper-evident evidence.
          </p>
          <ul className="mt-8 space-y-4 text-sm">
            {[
              [ShieldCheck, 'Ownership-verified targets only', 'DNS TXT or well-known file proof before any scan.'],
              [ScanSearch, 'Public observations ≠ confirmed findings', 'Backend controls are labelled as needing an authorized deep audit.'],
              [Lock, 'Privacy by default', 'No card data, no cookie values, secrets redacted from evidence.'],
            ].map(([Icon, title, body]) => {
              const I = Icon as typeof ShieldCheck;
              return (
                <li key={title as string} className="flex gap-3">
                  <span className="mt-0.5 grid size-8 shrink-0 place-items-center rounded-lg bg-accent-soft text-accent">
                    <I className="size-4" aria-hidden />
                  </span>
                  <span>
                    <span className="block font-medium text-fg">{title as string}</span>
                    <span className="text-muted">{body as string}</span>
                  </span>
                </li>
              );
            })}
          </ul>
        </div>
        <p className="text-xs text-faint">Use only on systems you own or are explicitly authorized to test.</p>
      </section>
      <section className="flex items-center justify-center px-5 py-12">
        <div className="w-full max-w-[400px]">
          <div className="mb-8 lg:hidden">
            <Logo />
          </div>
          {children}
        </div>
      </section>
    </div>
  );
}
