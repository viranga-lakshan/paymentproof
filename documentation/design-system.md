# Design system

Tokens live in `apps/dashboard/src/app/globals.css` as CSS variables. Tailwind 4 `@theme inline` maps them to utilities (`bg-surface`, `text-muted`, `text-accent`…). There are two selected themes: **dark navy/charcoal** (default) and **light**. They are toggled by `next-themes` through the `.dark` class.

| Role | Light | Dark |
|---|---|---|
| Background / surface | `#f5f6f8` / `#ffffff` | `#080d17` / `#0e1522` |
| Text / muted | `#0e1522` / `#5a6475` | `#e6ebf3` / `#94a0b4` |
| Accent (brand, "proof" green) | `#0b8a70` | `#2fd3a6` |

## Severity palette (validated)

Severity is ordinal. Charts always show the severity name on the axis **and** a direct value label, so color never carries meaning alone. The palette was checked with the dataviz `validate_palette.js` tool against each theme's surface.

| Severity | Light | Dark |
|---|---|---|
| Critical | `#b3123a` | `#cf3a8a` |
| High | `#e8590c` | `#e64a1e` |
| Medium | `#dfa600` | `#a9a200` |
| Low | `#257de0` | `#338ced` |
| Informational | `#8a94a6` (neutral by design) | `#8b95a7` |

* **Light:** all checks pass. Medium's contrast against the surface is below 3:1, which the visible labels compensate for.
* **Dark:** all checks pass, but the high/medium pair is in the 6–8 ΔE colour-blind-separation band. That is legal only with secondary encoding (labels).

Single-series charts (weekly activity, meters) use the accent hue only and carry no legend.

## Components

`apps/dashboard/src/components/ui` holds shadcn-style primitives built on `class-variance-authority` and `tailwind-merge`: Button, Card, Input/Select/Textarea/Field (label, hint and error wired with `aria-describedby`), Badge with status mappings, Table, Skeleton/Empty/Error/Alert/Pagination. Every status badge pairs color with a text label and a dot.

Accessibility: skip link, visible focus rings, `aria-current` navigation, `role=alert` for errors, reduced-motion support, and charts with `role="img"` plus a textual `aria-label` summary.
