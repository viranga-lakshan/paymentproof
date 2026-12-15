import { cva, type VariantProps } from 'class-variance-authority';
import * as React from 'react';
import { cn } from '@/lib/utils';

export const badgeVariants = cva('inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-medium whitespace-nowrap', {
  variants: {
    tone: {
      neutral: 'bg-neutral-soft text-muted',
      ok: 'bg-ok-soft text-ok',
      warn: 'bg-warn-soft text-warn',
      danger: 'bg-danger-soft text-danger',
      info: 'bg-info-soft text-info',
      accent: 'bg-accent-soft text-accent',
    },
  },
  defaultVariants: { tone: 'neutral' },
});

export function Badge({ className, tone, ...props }: React.HTMLAttributes<HTMLSpanElement> & VariantProps<typeof badgeVariants>) {
  return <span className={cn(badgeVariants({ tone }), className)} {...props} />;
}

type Tone = NonNullable<VariantProps<typeof badgeVariants>['tone']>;

const TARGET: Record<string, [string, Tone]> = {
  PENDING_VERIFICATION: ['Pending verification', 'neutral'],
  VERIFICATION_REQUIRED: ['Verification required', 'warn'],
  VERIFIED: ['Verified', 'info'],
  APPROVED_PASSIVE: ['Approved · passive', 'ok'],
  APPROVED_DEEP: ['Approved · deep testing', 'accent'],
  SUSPENDED: ['Suspended', 'danger'],
  EXPIRED: ['Expired', 'warn'],
};

const ASSESSMENT: Record<string, [string, Tone]> = {
  PENDING_APPROVAL: ['Pending approval', 'warn'],
  APPROVED: ['Approved', 'info'],
  RUNNING: ['Running', 'accent'],
  COMPLETED: ['Completed', 'ok'],
  CANCELLED: ['Cancelled', 'neutral'],
  EXPIRED: ['Expired', 'neutral'],
  FAILED: ['Failed', 'danger'],
};

const JOB: Record<string, [string, Tone]> = {
  QUEUED: ['Queued', 'neutral'],
  RUNNING: ['Running', 'accent'],
  SUCCEEDED: ['Succeeded', 'ok'],
  FAILED: ['Failed', 'danger'],
  CANCELLED: ['Cancelled', 'neutral'],
};

const VERIFICATION: Record<string, [string, Tone]> = {
  PENDING: ['Pending', 'warn'],
  VERIFIED: ['Verified', 'ok'],
  FAILED: ['Failed', 'danger'],
  EXPIRED: ['Superseded / expired', 'neutral'],
};

function Dot() {
  return <span aria-hidden className="size-1.5 rounded-full bg-current" />;
}

function make(map: Record<string, [string, Tone]>) {
  return function StatusBadge({ status }: { status: string }) {
    const [label, tone] = map[status] ?? [status, 'neutral'];
    return (
      <Badge tone={tone}>
        <Dot />
        {label}
      </Badge>
    );
  };
}

export const TargetStatusBadge = make(TARGET);
export const AssessmentStatusBadge = make(ASSESSMENT);
export const JobStatusBadge = make(JOB);
export const VerificationStatusBadge = make(VERIFICATION);

export const ENV_LABEL: Record<string, string> = { PRODUCTION: 'Production', STAGING: 'Staging', TESTING: 'Testing', LOCAL_LAB: 'Local lab' };

export function EnvBadge({ env }: { env: string }) {
  return <Badge tone={env === 'PRODUCTION' ? 'danger' : env === 'LOCAL_LAB' ? 'info' : 'neutral'}>{ENV_LABEL[env] ?? env}</Badge>;
}
