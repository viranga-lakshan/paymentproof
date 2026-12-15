'use client';

import { Bar, BarChart, CartesianGrid, Cell, LabelList, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';

/**
 * Chart conventions (see documentation/design-system.md):
 *  - Severity colours are ordinal status inks, validated per theme; every bar is
 *    also named on the axis and carries a direct value label, so colour is never
 *    the only carrier of meaning.
 *  - Single-series charts use one accent hue; no legend.
 *  - Thin bars with 4px rounded data-ends, recessive grid, hover tooltip.
 */

export const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'] as const;
export const SEVERITY_LABEL: Record<string, string> = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low', INFORMATIONAL: 'Info' };
const SEVERITY_VAR: Record<string, string> = {
  CRITICAL: 'var(--sev-critical)',
  HIGH: 'var(--sev-high)',
  MEDIUM: 'var(--sev-medium)',
  LOW: 'var(--sev-low)',
  INFORMATIONAL: 'var(--sev-info)',
};

const axisTick = { fill: 'var(--text-muted)', fontSize: 12 };

function ChartTooltip({ active, payload, label, unit }: { active?: boolean; payload?: Array<{ value: number }>; label?: string; unit: string }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-lg border border-border bg-surface px-3 py-2 text-xs shadow-lg">
      <p className="font-medium text-fg">{label}</p>
      <p className="tabular text-muted">
        {payload[0]!.value} {unit}
      </p>
    </div>
  );
}

export function SeverityBarChart({ data }: { data: Array<{ severity: string; count: number }> }) {
  const rows = SEVERITY_ORDER.map((s) => ({ severity: s, label: SEVERITY_LABEL[s]!, count: data.find((d) => d.severity === s)?.count ?? 0 }));
  return (
    <div className="h-56" role="img" aria-label={`Findings by severity: ${rows.map((r) => `${r.label} ${r.count}`).join(', ')}`}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={rows} margin={{ top: 20, right: 8, bottom: 0, left: -20 }} barCategoryGap="32%">
          <CartesianGrid vertical={false} stroke="var(--chart-grid)" />
          <XAxis dataKey="label" tickLine={false} axisLine={false} tick={axisTick} />
          <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={axisTick} />
          <Tooltip cursor={{ fill: 'var(--surface-2)' }} content={<ChartTooltip unit="findings" />} />
          <Bar dataKey="count" radius={[4, 4, 0, 0]} maxBarSize={44}>
            {rows.map((r) => (
              <Cell key={r.severity} fill={SEVERITY_VAR[r.severity]} />
            ))}
            <LabelList dataKey="count" position="top" style={{ fill: 'var(--text)', fontSize: 12, fontWeight: 600 }} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function WeeklyActivityChart({ data }: { data: Array<{ week: string; created: number }> }) {
  const rows = data.map((d) => ({
    ...d,
    label: new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' }).format(new Date(`${d.week}T00:00:00Z`)),
  }));
  return (
    <div className="h-56" role="img" aria-label="Assessments created per week, last 12 weeks">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={rows} margin={{ top: 12, right: 8, bottom: 0, left: -20 }} barCategoryGap="28%">
          <CartesianGrid vertical={false} stroke="var(--chart-grid)" />
          <XAxis dataKey="label" tickLine={false} axisLine={false} tick={axisTick} interval="preserveStartEnd" minTickGap={16} />
          <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={axisTick} />
          <Tooltip cursor={{ fill: 'var(--surface-2)' }} content={<ChartTooltip unit="assessments created" />} />
          <Bar dataKey="created" fill="var(--chart-series)" radius={[4, 4, 0, 0]} maxBarSize={28} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

/** Labelled horizontal meter list: name + count + proportional bar (single hue). */
export function MeterList({ rows, emptyLabel }: { rows: Array<{ key: string; label: string; count: number }>; emptyLabel: string }) {
  const total = rows.reduce((s, r) => s + r.count, 0);
  if (total === 0) return <p className="py-6 text-center text-sm text-muted">{emptyLabel}</p>;
  return (
    <ul className="space-y-3">
      {rows.map((r) => (
        <li key={r.key}>
          <div className="mb-1 flex justify-between text-sm">
            <span className="text-fg">{r.label}</span>
            <span className="tabular font-medium text-fg">{r.count}</span>
          </div>
          <div className="h-1.5 rounded-full bg-surface-3" aria-hidden>
            <div className="h-full rounded-full bg-[var(--chart-series)]" style={{ width: `${(r.count / total) * 100}%` }} />
          </div>
        </li>
      ))}
    </ul>
  );
}
