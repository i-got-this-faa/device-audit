"use client";

import { useSearchParams } from "next/navigation";
import { Bar, BarChart, CartesianGrid, Cell, ErrorBar, LabelList, ReferenceLine, XAxis, YAxis } from "recharts";
import { columnsFor, DataTable } from "@/components/data-table";
import { SectionCards } from "@/components/section-cards";
import { StatusText } from "@/components/status-text";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { type Breakdown, categoryLabels, FailingHardware, FailureCauses, ReplacementOutlook, ReplacementTable } from "@/components/views/insights-hardware";
import { colors, dash, Padded, Page, ReportState, TableSection } from "@/components/views/reports-kit";
import { formatCount, humanize, list, type List } from "@/components/views/view-kit";

// Mirrors webconsole.InsightsView and contracts.FleetReliabilityV1.
type Interval = { lower: number; upper: number };
type Metrics = {
  observed_devices: number; observed_device_days: number; issue_device_days: number; affected_devices: number;
  rate_per_1000_observed_device_days: number | null; rate_ci95: Interval | null;
  affected_device_share: number | null; affected_device_share_ci95: Interval | null;
};
type Summary = {
  status: "complete" | "insufficient_evidence"; enrolled_devices: number; missing_metadata_devices: number;
  any_issue: Metrics; layers: List<Metrics & { layer: string }>;
};
type Comparison = { cohort: Metrics; reference: Metrics; rate_ratio: number | null; direction: "elevated" | "reduced" | "none" | "undetermined" };
type Cohort = {
  key: { manufacturer: string; model: string; manufacture_year: number };
  summary: Summary; lowest_issue_rank: number | null; highest_issue_rank: number | null;
  fleet_baseline: Comparison | null; peers: Comparison | null;
  top_failure_modes: List<{ layer: string; mode: string; issue_device_days: number }>;
  breakdown: Breakdown;
};
type Report = { request: { window_start: string; window_end: string }; fleet: Summary; fleet_breakdown: Breakdown; cohorts: List<Cohort> };
type CatalogEntry = { manufacturer: string; model: string; manufacture_year: number; devices: number };
type GroupBy = "maker" | "model" | "model_year";

export type InsightsData = {
  state: "ready" | "invalid" | "not-configured" | "pending" | "too-large" | "error";
  filters: { manufacturer: string; model: string; manufacture_year: number; group_by: GroupBy; window_days: number };
  window_options: List<number>;
  catalog: List<CatalogEntry>;
  min_cohort_devices: number;
  min_observed_device_days: number;
  report?: Report;
};

const groupLabels: Record<GroupBy, string> = { maker: "Maker", model: "Model", model_year: "Model and year" };

const layerLabels: Record<string, string> = {
  model_failure_forecasts: "Failure forecasts",
  hardware_wear_degradation: "Hardware wear",
  classified_recurrent_faults: "Recurring faults",
  corroborated_diagnostic_failures: "Diagnostic failures",
  operational_thermal_load: "Thermal and load",
};

function cohortName({ key }: Cohort) {
  return [key.manufacturer, key.model, key.manufacture_year ? `(${key.manufacture_year})` : ""].filter(Boolean).join(" ");
}

const rate = (value: number | null | undefined) => value == null ? undefined : value.toFixed(1);
const share = (value: number | null | undefined) => value == null ? undefined : `${(value * 100).toFixed(0)}%`;

function pushInsightsQuery(filters: InsightsData["filters"]) {
  const params = new URLSearchParams();
  if (filters.manufacturer) params.set("manufacturer", filters.manufacturer);
  if (filters.manufacturer && filters.model) params.set("model", filters.model);
  if (filters.manufacture_year) params.set("year", String(filters.manufacture_year));
  if (filters.group_by !== "maker") params.set("group_by", filters.group_by);
  if (filters.window_days !== 90) params.set("days", String(filters.window_days));
  const query = params.toString();
  const next = new URL(query ? `/console/insights?${query}` : "/console/insights", window.location.href);
  if (next.href !== window.location.href) window.history.pushState(null, "", next);
}

const unique = <T,>(values: T[]) => [...new Set(values)];

// The URL holds the selection, so a choice shows at once while its report
// loads; the server validates it. Choosing a maker clears model and year.
function useSelectedFilters(): InsightsData["filters"] {
  const params = useSearchParams();
  const groupBy = params.get("group_by");
  return {
    manufacturer: params.get("manufacturer") ?? "", model: params.get("model") ?? "",
    manufacture_year: Number(params.get("year")) || 0, window_days: Number(params.get("days")) || 90,
    group_by: groupBy === "model" || groupBy === "model_year" ? groupBy : "maker",
  };
}

function Filters({ data }: { data: InsightsData }) {
  const f = useSelectedFilters();
  const catalog = list(data.catalog);
  const makers = unique(catalog.map((entry) => entry.manufacturer));
  const models = unique(catalog.filter((entry) => entry.manufacturer === f.manufacturer && entry.model).map((entry) => entry.model));
  const years = unique(catalog.filter((entry) => (!f.manufacturer || entry.manufacturer === f.manufacturer) &&
    (!f.model || entry.model === f.model) && entry.manufacture_year).map((entry) => entry.manufacture_year)).sort((a, b) => b - a);
  const set = (change: Partial<InsightsData["filters"]>) => pushInsightsQuery({ ...f, ...change });
  const field = "grid min-w-36 flex-1 gap-1.5";
  return <Padded>
    <Card className="py-3.5">
      <CardContent className="flex flex-wrap items-end gap-3">
        <div className={field}>
          <Label htmlFor="insights-maker">Maker</Label>
          <NativeSelect id="insights-maker" className="w-full" value={f.manufacturer}
            onChange={(event) => set({ manufacturer: event.target.value, model: "", manufacture_year: 0 })}>
            <NativeSelectOption value="">All makers</NativeSelectOption>
            {makers.map((maker) => <NativeSelectOption key={maker} value={maker}>{maker}</NativeSelectOption>)}
          </NativeSelect>
        </div>
        <div className={field}>
          <Label htmlFor="insights-model">Model</Label>
          <NativeSelect id="insights-model" className="w-full" value={f.model} disabled={!f.manufacturer}
            onChange={(event) => set({ model: event.target.value, manufacture_year: 0 })}>
            <NativeSelectOption value="">All models</NativeSelectOption>
            {models.map((model) => <NativeSelectOption key={model} value={model}>{model}</NativeSelectOption>)}
          </NativeSelect>
        </div>
        <div className={field}>
          <Label htmlFor="insights-year">Year of manufacture</Label>
          <NativeSelect id="insights-year" className="w-full" value={f.manufacture_year || ""}
            onChange={(event) => set({ manufacture_year: Number(event.target.value) || 0 })}>
            <NativeSelectOption value="">All years</NativeSelectOption>
            {years.map((year) => <NativeSelectOption key={year} value={year}>{year}</NativeSelectOption>)}
          </NativeSelect>
        </div>
        <div className={field}>
          <Label htmlFor="insights-window">Period</Label>
          <NativeSelect id="insights-window" className="w-full" value={f.window_days}
            onChange={(event) => set({ window_days: Number(event.target.value) })}>
            {list(data.window_options).map((days) => <NativeSelectOption key={days} value={days}>Last {days} days</NativeSelectOption>)}
          </NativeSelect>
        </div>
        <div className="grid gap-1.5">
          <span className="text-sm font-medium" id="insights-group-label">Compare by</span>
          <ToggleGroup type="single" variant="outline" size="sm" aria-labelledby="insights-group-label" value={f.group_by}
            onValueChange={(value) => value && set({ group_by: value as GroupBy })}>
            {(Object.keys(groupLabels) as GroupBy[]).map((value) => <ToggleGroupItem key={value} value={value}>{groupLabels[value]}</ToggleGroupItem>)}
          </ToggleGroup>
        </div>
      </CardContent>
    </Card>
  </Padded>;
}

const rankConfig = { rate: { label: "Issue days per 1,000 device-days", color: colors.primary } } satisfies ChartConfig;

// Ranked cohorts only: each passed the sample gates. Whiskers are the 95%
// interval, the dashed line is the fleet rate for the same filters.
function RateChart({ cohorts, fleet, groupBy }: { cohorts: Cohort[]; fleet: Summary; groupBy: GroupBy }) {
  const rows = cohorts.filter((cohort) => cohort.highest_issue_rank != null)
    .sort((a, b) => (a.highest_issue_rank ?? 0) - (b.highest_issue_rank ?? 0)).slice(0, 12)
    .map((cohort) => {
      const m = cohort.summary.any_issue;
      const value = m.rate_per_1000_observed_device_days ?? 0;
      return {
        name: cohortName(cohort), rate: value,
        ci: m.rate_ci95 ? [value - m.rate_ci95.lower, m.rate_ci95.upper - value] : [0, 0],
        fill: cohort.fleet_baseline?.direction === "elevated" ? colors.bad : cohort.fleet_baseline?.direction === "reduced" ? colors.good : colors.primary,
      };
    });
  const fleetRate = fleet.any_issue.rate_per_1000_observed_device_days;
  return <Card className="gap-2 py-3.5">
    <CardHeader>
      <CardTitle className="text-sm font-semibold">Issue rate by {groupLabels[groupBy].toLowerCase()}</CardTitle>
      <CardDescription>Issue days per 1,000 observed device-days, highest first.</CardDescription>
    </CardHeader>
    <CardContent>
      {rows.length ? <ChartContainer config={rankConfig} className="aspect-auto w-full" style={{ height: 48 + rows.length * 36 }}
        aria-label={`Issue rate by ${groupLabels[groupBy].toLowerCase()}`}>
        <BarChart accessibilityLayer data={rows} layout="vertical" margin={{ left: 0, right: 48 }}>
          <CartesianGrid horizontal={false} />
          <YAxis dataKey="name" type="category" tickLine={false} axisLine={false} width={150} tick={{ fontSize: 11 }} />
          <XAxis type="number" tickLine={false} axisLine={false} height={20} domain={[0, "auto"]} />
          <ChartTooltip content={<ChartTooltipContent hideIndicator formatter={(value) => <span>{rate(Number(value))} per 1,000 device-days</span>} />} />
          {fleetRate != null && <ReferenceLine x={fleetRate} stroke="var(--muted-foreground)" strokeDasharray="4 4" />}
          <Bar dataKey="rate" radius={3} barSize={14} minPointSize={2} isAnimationActive={false}>
            {rows.map((row) => <Cell key={row.name} fill={row.fill} />)}
            <ErrorBar dataKey="ci" direction="x" width={4} stroke="var(--foreground)" strokeOpacity={0.5} />
            <LabelList dataKey="rate" position="right" offset={12} formatter={(value) => rate(Number(value))} fill="var(--muted-foreground)" fontSize={11} />
          </Bar>
        </BarChart>
      </ChartContainer> : <p className="py-6 text-sm text-muted-foreground">
        No {groupLabels[groupBy].toLowerCase()} has enough devices and observed days to rank yet.
      </p>}
    </CardContent>
    {rows.length > 0 && <CardFooter className="text-sm text-muted-foreground">
      Red bars are clearly above the fleet rate (dashed line), green bars clearly below it.
    </CardFooter>}
  </Card>;
}

const layerConfig = { rate: { label: "Issue days per 1,000 device-days", color: colors.warn } } satisfies ChartConfig;

function LayerChart({ fleet }: { fleet: Summary }) {
  const rows = list(fleet.layers).filter((layer) => layer.rate_per_1000_observed_device_days != null)
    .map((layer) => ({ name: layerLabels[layer.layer] ?? humanize(layer.layer), rate: layer.rate_per_1000_observed_device_days ?? 0 }));
  return <Card className="gap-2 py-3.5">
    <CardHeader>
      <CardTitle className="text-sm font-semibold">Issue type</CardTitle>
      <CardDescription>Fleet rate per issue type for the same filters.</CardDescription>
    </CardHeader>
    <CardContent>
      {rows.length ? <ChartContainer config={layerConfig} className="aspect-auto w-full" style={{ height: 48 + rows.length * 36 }} aria-label="Fleet issue rate by issue type">
        <BarChart accessibilityLayer data={rows} layout="vertical" margin={{ left: 0, right: 48 }}>
          <CartesianGrid horizontal={false} />
          <YAxis dataKey="name" type="category" tickLine={false} axisLine={false} width={130} tick={{ fontSize: 11 }} />
          <XAxis type="number" tickLine={false} axisLine={false} height={20} domain={[0, "auto"]} />
          <ChartTooltip content={<ChartTooltipContent hideIndicator formatter={(value) => <span>{rate(Number(value))} per 1,000 device-days</span>} />} />
          <Bar dataKey="rate" fill="var(--color-rate)" radius={3} barSize={14} minPointSize={2} isAnimationActive={false}>
            <LabelList dataKey="rate" position="right" formatter={(value) => rate(Number(value))} fill="var(--muted-foreground)" fontSize={11} />
          </Bar>
        </BarChart>
      </ChartContainer> : <p className="py-6 text-sm text-muted-foreground">No issue type was evaluated in this period.</p>}
    </CardContent>
    <CardFooter className="text-sm text-muted-foreground">
      An issue day has at least one finding of these types. Days without telemetry are not counted as healthy.
    </CardFooter>
  </Card>;
}

const column = columnsFor<Cohort>();
// "none": the intervals overlap; "undetermined": too few events to tell.
const directionLabels = { elevated: "Higher", reduced: "Lower", none: "Similar", undetermined: "Unclear" } as const;
const cohortColumns = [
  column.accessor(cohortName, {
    id: "cohort", header: "Hardware", filterFn: "includesString", sortFn: "alphanumeric", enableHiding: false,
    cell: ({ row }) => <span className="font-medium">{cohortName(row.original)}</span>,
  }),
  column.accessor((row) => row.summary.any_issue.rate_per_1000_observed_device_days ?? -1, {
    id: "rate", header: "Issue rate", sortFn: "basic", sortDescFirst: true,
    cell: ({ row }) => {
      const m = row.original.summary.any_issue;
      if (m.rate_per_1000_observed_device_days == null) return dash;
      return <span className="tabular-nums" title="Issue days per 1,000 observed device-days, 95% interval">
        {rate(m.rate_per_1000_observed_device_days)}
        {m.rate_ci95 && <span className="text-xs text-muted-foreground"> ({rate(m.rate_ci95.lower)}–{rate(m.rate_ci95.upper)})</span>}
      </span>;
    },
  }),
  column.accessor((row) => row.summary.any_issue.affected_device_share ?? -1, {
    id: "affected", header: "Devices with issues", sortFn: "basic", sortDescFirst: true,
    cell: ({ row }) => {
      const m = row.original.summary.any_issue;
      return m.observed_devices ? <span className="tabular-nums">{formatCount(m.affected_devices)} of {formatCount(m.observed_devices)} ({share(m.affected_device_share)})</span> : dash;
    },
  }),
  column.accessor((row) => row.summary.any_issue.observed_device_days, {
    id: "days", header: "Device-days", sortFn: "basic", sortDescFirst: true,
    cell: ({ getValue }) => <span className="tabular-nums">{formatCount(getValue())}</span>,
  }),
  column.accessor((row) => row.fleet_baseline?.direction ?? "", {
    id: "fleet", header: "Against fleet", sortFn: "alphanumeric",
    cell: ({ row }) => {
      const comparison = row.original.fleet_baseline;
      if (!comparison) return <span className="text-muted-foreground">Not compared</span>;
      const tone = comparison.direction === "elevated" ? "bad" : comparison.direction === "reduced" ? "good" : "idle";
      return <StatusText tone={tone}>
        {directionLabels[comparison.direction]}{comparison.rate_ratio != null && ` (${comparison.rate_ratio.toFixed(1)}×)`}
      </StatusText>;
    },
  }),
  column.accessor((row) => list(row.breakdown.hardware)[0]?.category ?? "", {
    id: "top", header: "Fails most", enableSorting: false,
    cell: ({ row }) => {
      const top = list(row.original.breakdown.hardware)[0];
      return top ? <span>{categoryLabels[top.category] ?? humanize(top.category)} <span className="text-xs text-muted-foreground">· {formatCount(top.affected_devices)} {top.affected_devices === 1 ? "device" : "devices"}</span></span> : dash;
    },
  }),
  column.accessor((row) => row.summary.status, {
    id: "status", header: "Evidence", sortFn: "alphanumeric",
    cell: ({ row }) => row.original.summary.status === "complete"
      ? <StatusText state="complete">Ranked</StatusText>
      : <StatusText tone="idle">Too few devices or days</StatusText>,
  }),
];
const cohortAlign = { rate: "right", affected: "right", days: "right" } as const;

function Extreme({ cohort, fallback }: { cohort?: Cohort; fallback: string }) {
  if (!cohort) return <span className="text-sm text-muted-foreground">{fallback}</span>;
  return <span className="truncate text-sm font-semibold">{cohortName(cohort)}</span>;
}

function Ready({ data, report }: { data: InsightsData; report: Report }) {
  const fleet = report.fleet;
  const cohorts = list(report.cohorts);
  const worst = cohorts.find((cohort) => cohort.highest_issue_rank === 1);
  const best = cohorts.find((cohort) => cohort.lowest_issue_rank === 1);
  const ranked = cohorts.filter((cohort) => cohort.highest_issue_rank != null).length;
  const sameCohort = worst && best && cohortName(worst) === cohortName(best);
  const fleetRate = fleet.any_issue.rate_per_1000_observed_device_days;
  const groupName = groupLabels[data.filters.group_by].toLowerCase();
  return <>
    <SectionCards items={[
      {
        label: "Devices", value: formatCount(fleet.enrolled_devices),
        summary: fleet.missing_metadata_devices > 0 ? `${formatCount(fleet.missing_metadata_devices)} missing hardware details` : "All have hardware details",
      },
      {
        label: "Fleet issue rate", value: rate(fleetRate) ?? "—",
        summary: fleetRate == null ? "No observed device-days" : `per 1,000 of ${formatCount(fleet.any_issue.observed_device_days)} device-days`,
      },
      {
        label: "Most issues", value: <Extreme cohort={sameCohort ? undefined : worst} fallback={ranked < 2 ? "Needs two ranked groups" : "—"} />,
        summary: worst && !sameCohort ? `${rate(worst.summary.any_issue.rate_per_1000_observed_device_days)} per 1,000 device-days` : undefined,
      },
      {
        label: "Fewest issues", value: <Extreme cohort={sameCohort ? undefined : best} fallback={ranked < 2 ? "Needs two ranked groups" : "—"} />,
        summary: best && !sameCohort ? `${rate(best.summary.any_issue.rate_per_1000_observed_device_days)} per 1,000 device-days` : undefined,
      },
    ]} />
    <div className="grid grid-cols-1 gap-4 px-4 lg:px-6 @3xl/main:grid-cols-2">
      <RateChart cohorts={cohorts} fleet={fleet} groupBy={data.filters.group_by} />
      <LayerChart fleet={fleet} />
      <FailingHardware breakdown={report.fleet_breakdown} observedDeviceDays={fleet.any_issue.observed_device_days} />
      <FailureCauses breakdown={report.fleet_breakdown} />
    </div>
    <Padded>
      <ReplacementOutlook breakdown={report.fleet_breakdown} />
    </Padded>
    <Padded>
      <TableSection id="insights-replacement" title={`Replacement by ${groupName}`}
        description={`Typical months until batteries reach 60% of design capacity and SSDs use all rated endurance, at each device's own wear rate in this period. A ${groupName} needs ${formatCount(data.min_cohort_devices)} measured devices for a typical value.`}>
        <ReplacementTable label={`Replacement outlook by ${groupName}`} rows={cohorts.map((cohort) => ({ name: cohortName(cohort), breakdown: cohort.breakdown }))} />
      </TableSection>
    </Padded>
    <Padded>
      <TableSection id="insights-cohorts" title={`Every ${groupName}`}
        description={`A ${groupName} is ranked once it has at least ${formatCount(data.min_cohort_devices)} observed devices and ${formatCount(data.min_observed_device_days)} observed device-days. Issue rates show a 95% interval and are not adjusted for how devices are used. Period ${report.request.window_start.slice(0, 10)} to ${report.request.window_end.slice(0, 10)} (UTC, end exclusive).`}>
        <DataTable label={`Issue rates by ${groupName}`} data={cohorts} columns={cohortColumns} getRowId={cohortName}
          search={{ column: "cohort", placeholder: "Search hardware" }} align={cohortAlign}
          empty="No device in this period has the maker, model and year needed for this comparison." />
      </TableSection>
    </Padded>
  </>;
}

export function InsightsView({ insights: data }: { insights: InsightsData }) {
  switch (data.state) {
    case "invalid": return <ReportState title="These filters are not valid" action={{ href: "/console/insights", label: "Reset filters" }}>
      Choose a maker before a model, and pick the period from the list.
    </ReportState>;
    case "not-configured": return <ReportState title="Hardware insights are not configured" label="Not configured" state="idle">
      No deployment database is connected to this console.
    </ReportState>;
    case "error": return <ReportState title="Hardware insights could not be loaded" label="Read error" alert action={{ href: "/console/insights", label: "Try again" }}>
      The controller store could not be read. This is not an empty fleet.
    </ReportState>;
  }
  return <Page data-insights-console="true">
    <Filters data={data} />
    {data.state === "pending" && <ReportState title="Daily rollups are still running" label="Pending" state="pending">
      The controller has not finished summarising every day in this period. Try again in a few minutes, or choose a shorter period.
    </ReportState>}
    {data.state === "too-large" && <ReportState title="This period is too large to report" label="Too large" state="pending">
      Choose a shorter period or narrow the maker, model or year.
    </ReportState>}
    {data.state === "ready" && data.report && <Ready data={data} report={data.report} />}
  </Page>;
}
