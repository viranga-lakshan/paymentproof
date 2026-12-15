import { cn } from '@/lib/utils';

/** PaymentProof mark: a shield whose inner stroke forms a check — "proof" of a verified payment. */
export function Logo({ className, withWordmark = true }: { className?: string; withWordmark?: boolean }) {
  return (
    <span className={cn('inline-flex items-center gap-2.5', className)}>
      <svg viewBox="0 0 32 32" className="size-7 shrink-0" aria-hidden>
        <path d="M16 2.5 4.5 6.8v8.4c0 7 4.8 12.6 11.5 14.3 6.7-1.7 11.5-7.3 11.5-14.3V6.8L16 2.5Z" fill="var(--accent)" />
        <path d="m10.5 16.2 3.8 3.8 7.4-8" fill="none" stroke="var(--accent-fg)" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
      {withWordmark && (
        <span className="text-[15px] font-semibold tracking-tight text-fg">
          Payment<span className="text-accent">Proof</span>
        </span>
      )}
    </span>
  );
}
