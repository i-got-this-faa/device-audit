# Console UI spec: shadcn dashboard-01

The console is built from the official shadcn/ui `dashboard-01` block
(`bunx shadcn add dashboard-01`, style `radix-nova`, neutral theme). Pages are
assembled from that block's parts and stock shadcn components. Do not write
custom CSS, custom class names for styling, or hand-made widgets that duplicate
a shadcn component. `src/app/console.css` has been deleted; `globals.css` is the
stock theme plus five status colour tokens.

Reference implementation: `src/components/fleet-overview.tsx`,
`src/components/device-table.tsx`, `src/components/console-dashboard.tsx`.

## Building blocks (use these, in this order of preference)

| Need | Use |
| --- | --- |
| Page shell | Already done: `AppSidebar`, `SiteHeader` (title, breadcrumbs, header actions via `ConsoleHeader`). Never add a second header bar or page title inside the page. |
| Page body | `<div className="flex flex-col gap-4 py-4 md:gap-6 md:py-6">`, children padded `px-4 lg:px-6`. Body lives in `@container/main`, so use `@xl/main:` / `@3xl/main:` / `@5xl/main:` breakpoints. |
| Headline numbers | `SectionCards` from `@/components/section-cards` (label, value, optional summary). Only real figures, no invented deltas or trend arrows. |
| Charts | `Card` + `ChartContainer`/`ChartTooltip`/`ChartLegend` from `@/components/ui/chart` with recharts, following ui.shadcn.com/charts patterns (area-interactive, bar-horizontal, pie-donut-text, line, radial). Card title + one-line description, chart, optional `CardFooter` with a single sentence. Time-series charts use the dashboard-01 `ChartAreaInteractive` pattern: `CardAction` holding a `ToggleGroup` (wide) / `Select` (narrow) for the range. Plot only values the server measured; skip nulls, never fabricate points. `isAnimationActive={false}`. |
| Lists of records | `DataTable` from `@/components/data-table` with `columnsFor<T>()`. Supports views (tabs with counts), search, column toggle, sorting, pagination. Every list with more than a couple of rows is a DataTable, not cards or `<dl>` walls. |
| Status | `StatusText` from `@/components/status-text`: the label in the status colour. No dots, pills, swatches or icons next to status. |
| Key/value facts | A `Card` with `CardHeader` and a two-column `<dl>` grid (`grid grid-cols-2 gap-x-6 gap-y-3 text-sm @xl/main:grid-cols-4`), `dt` muted `text-xs`, `dd` `font-medium`. Label and value on the same row group; never put a sub-value on its own extra line. |
| Record detail | shadcn `Sheet` (side right) or `Drawer` opened from a table row action, like dashboard-01's `TableCellViewer`. |
| Forms | shadcn `Field`-style layout: `Label` + `Input`/`Select`/`Textarea`, `Button`. Group in one `Card` with `CardFooter` holding the submit button. |
| Secondary evidence | `Collapsible` or `Accordion` only for genuinely secondary raw data (hashes, JSON). |
| Empty / error | `Empty` pattern: one `Card` with title, one sentence and one action. |
| Page actions | Pass to `ConsoleHeader actions`. Small `Button variant="outline" size="sm"`. |
| Route-backed tabs | `LinkTabs` from `@/components/link-tabs` (TabsList look, URLs). Local-state tabs use `Tabs`. |

## Rules

- No eyebrow text, no kicker labels above headings, no decorative banners, no
  boxes nested in boxes. A page is: optional `SectionCards` row, chart row
  (`grid @3xl/main:grid-cols-2`), then tables. One level of `Card`.
- Every component has a job. If a heading repeats the header title, delete it.
  If a sentence restates the number next to it, delete it.
- Dense: single-line rows, identifiers in `font-mono text-[13px]`, values
  right-aligned `tabular-nums` in tables.
- Relative times through `formatAge` from `@/lib/format`; durations through
  `formatDuration`.
- Keep every existing data path, form `action`/`name` attribute, CSRF handling,
  `onSubmit` wiring and access rule. Only the presentation changes. Go still
  validates and returns view JSON; types in the view files describe it.
- Keep accessible names that tests rely on where reasonable: headings stay real
  `<h2>`/`CardTitle` text, tables have `aria-label`, nav landmarks keep labels.
- Add any missing stock component with
  `bunx --bun shadcn@latest add <name> --yes` from `apps/web-console/dashboard`.
  Do not overwrite `ui/chart.tsx` or `ui/sheet.tsx` (they carry CSP nonce
  patches); pass `--overwrite` never.
