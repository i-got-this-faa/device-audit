"use client";

import { useCallback, useMemo, useState } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { CpuIcon, LaptopIcon, MonitorIcon, RotateCcwIcon, ServerIcon } from "lucide-react";
import { Bar, BarChart, CartesianGrid, Cell, LabelList, Line, LineChart, ReferenceLine, XAxis, YAxis } from "recharts";
import { cn } from "cn";
import { columnsFor, DataTable } from "@/components/data-table";
import { StatusText } from "@/components/status-text";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "@/components/ui/chart";
import { Label } from "@/components/ui/label";
import { Input } from "@/components/ui/input";
import { Checkbox } from "@/components/ui/checkbox";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import {
  type Breakdown,
  categoryLabels,
  causeLabel,
  FailingHardwareCard,
  FailureCausesCard,
  niceAxisScale,
  ReplacementOutlookCard,
  type Wear,
  wearHeadline,
} from "@/components/views/insights-hardware";
import { InsightsNextSteps, type InsightCohort } from "@/components/views/insights-tips";
import { colors, dash, Padded, Page, ReportState, TableSection } from "@/components/views/reports-kit";
import { formatCount, humanize, list, type List } from "@/components/views/view-kit";
import { formatHardwareLabel, formatHardwareName, percent } from "@/lib/format";

// Mirrors webconsole.InsightsView and contracts.FleetReliabilityV1.
type Interval = { lower: number; upper: number };
type Metrics = {
  observed_devices: number;
  observed_device_days: number;
  issue_device_days: number;
  affected_devices: number;
  rate_per_1000_observed_device_days: number | null;
  rate_ci95: Interval | null;
  affected_device_share: number | null;
  affected_device_share_ci95: Interval | null;
};
type Summary = {
  status: "complete" | "insufficient_evidence";
  enrolled_devices: number;
  missing_metadata_devices: number;
  any_issue: Metrics;
  layers: List<Metrics & { layer: string }>;
};
type Comparison = {
  cohort: Metrics;
  reference: Metrics;
  rate_ratio: number | null;
  direction: "elevated" | "reduced" | "none" | "undetermined";
};
type Cohort = {
  key: { manufacturer: string; model: string; manufacture_year: number };
  summary: Summary;
  lowest_issue_rank: number | null;
  highest_issue_rank: number | null;
  fleet_baseline: Comparison | null;
  peers: Comparison | null;
  top_failure_modes: List<{ layer: string; mode: string; issue_device_days: number }>;
  breakdown: Breakdown;
  trends: List<{ window_start: string; window_end: string; summary: Summary }>;
};
type Report = {
  request: { window_start: string; window_end: string; baseline_window: { window_start: string; window_end: string } | null };
  fleet: Summary;
  fleet_breakdown: Breakdown;
  cohorts: List<Cohort>;
};
type CatalogEntry = { manufacturer: string; model: string; manufacture_year: number; hardware_class?: string; devices: number };
type GroupBy = "maker" | "model" | "model_year" | "component";

type Filters = {
  manufacturer: string;
  model: string;
  manufacture_year: number;
  min_manufacture_year: number;
  max_manufacture_year: number;
  hardware_class: string;
  component_type: string;
  component_manufacturer: string;
  component_model: string;
  group_id: string;
  network_segment_id: string;
  group_by: GroupBy;
  window_days: number;
  window_start: string;
  window_end: string;
  baseline_previous: boolean;
};

export type InsightsData = {
  state: "ready" | "invalid" | "not-configured" | "pending" | "too-large" | "error";
  filters: Filters;
  window_options: List<number>;
  catalog: List<CatalogEntry>;
  catalog_truncated?: boolean;
  min_cohort_devices: number;
  min_observed_device_days: number;
  report?: Report;
  startup?: { starts: number; devices: number; unclean: number; timed: number; median_ms: number | null; p95_ms: number | null };
};

const defaultFilters: Filters = {
  manufacturer: "",
  model: "",
  manufacture_year: 0,
  min_manufacture_year: 0,
  max_manufacture_year: 0,
  hardware_class: "",
  component_type: "",
  component_manufacturer: "",
  component_model: "",
  group_id: "",
  network_segment_id: "",
  group_by: "maker",
  window_days: 90,
  window_start: "",
  window_end: "",
  baseline_previous: false,
};

const groupLabels: Record<GroupBy, string> = {
  maker: "Maker",
  model: "Model",
  model_year: "Model & year",
  component: "Component",
};

function cohortId({ key }: Cohort) {
  return [key.manufacturer, key.model, key.manufacture_year ? String(key.manufacture_year) : ""].filter(Boolean).join("|");
}

function cohortDisplayName({ key }: Cohort, omitManufacturer = false) {
  return formatHardwareName(omitManufacturer && key.model ? "" : key.manufacturer, key.model, key.manufacture_year);
}

const rate = (value: number | null | undefined) => (value == null ? undefined : value.toFixed(1));
const share = (value: number | null | undefined) => (value == null ? undefined : `${Math.round(value * 100)}%`);

const shortDate = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
const shortDateWithYear = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", year: "numeric", timeZone: "UTC" });

function formatWindowSpan(startIso: string, endIso: string) {
  const start = new Date(startIso);
  const end = new Date(endIso);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return undefined;
  const sameYear = start.getUTCFullYear() === end.getUTCFullYear();
  return `${sameYear ? shortDate.format(start) : shortDateWithYear.format(start)} – ${shortDateWithYear.format(end)}`;
}

// Query names match webconsole.parseInsightsQuery.
const textParams = [
  ["hardware_class", "class"],
  ["component_type", "component_type"],
  ["component_manufacturer", "component_maker"],
  ["component_model", "component_model"],
  ["group_id", "group"],
  ["network_segment_id", "segment"],
] as const;

function pushInsightsQuery(filters: Filters) {
  const params = new URLSearchParams();
  if (filters.manufacturer) params.set("manufacturer", filters.manufacturer);
  if (filters.manufacturer && filters.model) params.set("model", filters.model);
  if (filters.manufacture_year) params.set("year", String(filters.manufacture_year));
  if (!filters.manufacture_year && filters.min_manufacture_year) params.set("min_year", String(filters.min_manufacture_year));
  if (!filters.manufacture_year && filters.max_manufacture_year) params.set("max_year", String(filters.max_manufacture_year));
  for (const [field, name] of textParams) if (filters[field]) params.set(name, filters[field]);
  if (filters.group_by !== "maker") params.set("group_by", filters.group_by);
  if (filters.window_start && filters.window_end) {
    params.set("from", filters.window_start);
    params.set("to", filters.window_end);
  } else if (filters.window_days !== 90) params.set("days", String(filters.window_days));
  if (filters.baseline_previous) params.set("baseline", "previous");
  const query = params.toString();
  const next = new URL(query ? `/console/insights?${query}` : "/console/insights", window.location.href);
  if (next.href !== window.location.href) window.history.pushState(null, "", next);
}

const unique = <T,>(values: T[]) => [...new Set(values)];

const groupByValues = Object.keys(groupLabels) as GroupBy[];
const isGroupBy = (value: string | null): value is GroupBy => groupByValues.includes(value as GroupBy);

// The URL holds the selection, so a choice shows at once while its report
// loads; the server validates it. Choosing a maker clears model and year.
function useSelectedFilters(): Filters {
  const params = useSearchParams();
  const groupBy = params.get("group_by");
  const filters: Filters = {
    ...defaultFilters,
    manufacturer: params.get("manufacturer") ?? "",
    model: params.get("model") ?? "",
    manufacture_year: Number(params.get("year")) || 0,
    min_manufacture_year: Number(params.get("min_year")) || 0,
    max_manufacture_year: Number(params.get("max_year")) || 0,
    window_days: Number(params.get("days")) || 90,
    window_start: params.get("from") ?? "",
    window_end: params.get("to") ?? "",
    baseline_previous: params.get("baseline") === "previous",
    group_by: isGroupBy(groupBy) ? groupBy : "maker",
  };
  for (const [field, name] of textParams) filters[field] = params.get(name) ?? "";
  return filters;
}

// Inputs commit on blur or Enter so typing does not request a report per key.
function CommitInput({
  id,
  label,
  value,
  placeholder,
  type = "text",
  onCommit,
}: {
  id: string;
  label: string;
  value: string;
  placeholder?: string;
  type?: "text" | "date" | "number";
  onCommit: (value: string) => void;
}) {
  const commit = (next: string) => {
    if (next.trim() !== value) onCommit(next.trim());
  };
  return (
    <div className="grid min-w-28 flex-1 gap-1">
      <Label htmlFor={id} className="text-[11px] font-medium text-muted-foreground">
        {label}
      </Label>
      <Input
        key={value}
        id={id}
        type={type}
        defaultValue={value}
        placeholder={placeholder}
        className="h-7 text-xs"
        onBlur={(event) => commit(event.target.value)}
        onKeyDown={(event) => {
          if (event.key === "Enter") commit(event.currentTarget.value);
        }}
      />
    </div>
  );
}

const classMeta = [
  { key: "laptop", singular: "laptop", plural: "laptops", Icon: LaptopIcon },
  { key: "desktop", singular: "desktop", plural: "desktops", Icon: MonitorIcon },
  { key: "workstation", singular: "workstation", plural: "workstations", Icon: CpuIcon },
  { key: "server", singular: "server", plural: "servers", Icon: ServerIcon },
  { key: "other", singular: "other", plural: "other", Icon: CpuIcon },
  { key: "unknown", singular: "unclassified", plural: "unclassified", Icon: CpuIcon },
] as const;

function computeDeviceSplit(catalog: CatalogEntry[], filters: InsightsData["filters"]) {
  const counts = new Map<string, number>();
  for (const entry of catalog) {
    if (filters.manufacturer && entry.manufacturer !== filters.manufacturer) continue;
    if (filters.model && entry.model !== filters.model) continue;
    if (filters.manufacture_year && entry.manufacture_year !== filters.manufacture_year) continue;
    const cls = entry.hardware_class || "";
    if (!cls) continue;
    counts.set(cls, (counts.get(cls) ?? 0) + entry.devices);
  }
  return classMeta
    .map((meta) => ({ ...meta, count: counts.get(meta.key) ?? 0 }))
    .filter((item) => item.count > 0);
}

// Single top header banner combining filter controls and KPI summary cards.
function InsightsHeaderBanner({ data, report }: { data: InsightsData; report?: Report }) {
  const f = useSelectedFilters();
  const catalog = list(data.catalog);
  const deviceSplit = useMemo(() => computeDeviceSplit(catalog, f), [catalog, f.manufacturer, f.model, f.manufacture_year]);
  const makers = unique(catalog.map((entry) => entry.manufacturer));
  const models = unique(catalog.filter((entry) => entry.manufacturer === f.manufacturer && entry.model).map((entry) => entry.model));
  const years = unique(
    catalog
      .filter((entry) => (!f.manufacturer || entry.manufacturer === f.manufacturer) && (!f.model || entry.model === f.model) && entry.manufacture_year)
      .map((entry) => entry.manufacture_year),
  ).sort((a, b) => b - a);
  const set = (change: Partial<Filters>) => pushInsightsQuery({ ...f, ...change });
  const hasCustomFilters = (Object.keys(defaultFilters) as (keyof Filters)[]).some((key) => f[key] !== defaultFilters[key]);
  const customRange = Boolean(f.window_start && f.window_end);
  const yearOptions = (value: number) => (value && !years.includes(value) ? [...years, value].sort((a, b) => b - a) : years);

  const fleet = report?.fleet;
  const cohorts = list(report?.cohorts);
  const worst = cohorts.find((cohort) => cohort.highest_issue_rank === 1);
  const best = cohorts.find((cohort) => cohort.lowest_issue_rank === 1);
  const ranked = cohorts.filter((cohort) => cohort.highest_issue_rank != null).length;
  const sameCohort = Boolean(worst && best && cohortId(worst) === cohortId(best));
  const fleetRate = fleet?.any_issue.rate_per_1000_observed_device_days;
  const affectedPct = fleet ? percent(fleet.any_issue.affected_devices, fleet.any_issue.observed_devices) : 0;
  const affectedTone = affectedPct >= 35 ? "bg-status-bad" : affectedPct >= 15 ? "bg-status-warn" : "bg-status-good";
  const windowSpan = report ? formatWindowSpan(report.request.window_start, report.request.window_end) : undefined;
  const omitMaker = Boolean(data.filters.manufacturer && (data.filters.group_by === "model" || data.filters.group_by === "model_year"));

  return (
    <Padded>
      <section
        aria-label="Insights summary and filters"
        className="overflow-hidden rounded-xl border bg-card/90 shadow-2xs backdrop-blur-[2px]"
      >
        <div className="flex flex-wrap items-end gap-x-3 gap-y-2.5 px-4 py-3 lg:px-5">
          <div className="grid min-w-32 flex-1 gap-1">
            <Label htmlFor="insights-maker" className="text-[11px] font-medium text-muted-foreground">
              Maker
            </Label>
            <NativeSelect
              id="insights-maker"
              size="sm"
              className="w-full"
              value={f.manufacturer}
              onChange={(event) => set({ manufacturer: event.target.value, model: "", manufacture_year: 0 })}
            >
              <NativeSelectOption value="">All makers</NativeSelectOption>
              {makers.map((maker) => (
                <NativeSelectOption key={maker} value={maker}>
                  {formatHardwareLabel(maker)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <div className="grid min-w-36 flex-1 gap-1">
            <Label htmlFor="insights-model" className="text-[11px] font-medium text-muted-foreground">
              Model
            </Label>
            <NativeSelect
              id="insights-model"
              size="sm"
              className="w-full"
              value={f.model}
              disabled={!f.manufacturer}
              onChange={(event) => set({ model: event.target.value, manufacture_year: 0 })}
            >
              <NativeSelectOption value="">All models</NativeSelectOption>
              {models.map((model) => (
                <NativeSelectOption key={model} value={model}>
                  {formatHardwareLabel(model)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <div className="grid gap-1">
            <span className="text-[11px] font-medium text-muted-foreground" id="insights-group-label">
              Compare by
            </span>
            <ToggleGroup
              type="single"
              variant="outline"
              size="sm"
              aria-labelledby="insights-group-label"
              value={f.group_by}
              onValueChange={(value) => {
                if (isGroupBy(value)) set({ group_by: value });
              }}
            >
              {groupByValues.map((value) => (
                <ToggleGroupItem key={value} value={value} className="h-7 px-2.5 text-xs">
                  {groupLabels[value]}
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
          </div>
          {(windowSpan || hasCustomFilters) && (
            <div className="ml-auto flex items-center gap-2 self-end pb-0.5">
              {windowSpan && <span className="hidden text-xs text-muted-foreground tabular-nums @5xl/main:inline">{windowSpan}</span>}
              {hasCustomFilters && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-7 px-2 text-xs"
                  onClick={() => pushInsightsQuery(defaultFilters)}
                >
                  <RotateCcwIcon className="size-3.5" aria-hidden="true" />
                  Reset
                </Button>
              )}
            </div>
          )}
        </div>

        <details className="border-t px-4 py-2 lg:px-5">
          <summary className="cursor-pointer text-xs font-medium">More filters</summary>
          <div className="flex flex-wrap items-end gap-x-3 gap-y-2.5 py-2">
            <div className="grid min-w-24 flex-1 gap-1">
              <Label htmlFor="insights-year" className="text-[11px] font-medium text-muted-foreground">
                Year
              </Label>
              <NativeSelect
                id="insights-year"
                aria-label="Year of manufacture"
                size="sm"
                className="w-full"
                value={f.manufacture_year || ""}
                onChange={(event) => set({ manufacture_year: Number(event.target.value) || 0, min_manufacture_year: 0, max_manufacture_year: 0 })}
              >
                <NativeSelectOption value="">All years</NativeSelectOption>
                {years.map((year) => (
                  <NativeSelectOption key={year} value={year}>
                    {year}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </div>
            <div className="grid min-w-32 flex-1 gap-1">
              <Label htmlFor="insights-window" className="text-[11px] font-medium text-muted-foreground">
                Period
              </Label>
              <NativeSelect
                id="insights-window"
                size="sm"
                className="w-full"
                value={customRange ? "custom" : f.window_days}
                onChange={(event) => {
                  if (event.target.value === "custom") {
                    const end = new Date(Date.now() - 86_400_000);
                    const start = new Date(end.getTime() - (f.window_days - 1) * 86_400_000);
                    set({ window_start: start.toISOString().slice(0, 10), window_end: end.toISOString().slice(0, 10) });
                  } else set({ window_days: Number(event.target.value), window_start: "", window_end: "" });
                }}
              >
                {list(data.window_options).map((days) => (
                  <NativeSelectOption key={days} value={days}>
                    Last {days} days
                  </NativeSelectOption>
                ))}
                <NativeSelectOption value="custom">Date range</NativeSelectOption>
              </NativeSelect>
            </div>
            <div className="grid min-w-28 flex-1 gap-1">
              <Label htmlFor="insights-class" className="text-[11px] font-medium text-muted-foreground">
                Device type
              </Label>
              <NativeSelect id="insights-class" size="sm" className="w-full" value={f.hardware_class} onChange={(event) => set({ hardware_class: event.target.value })}>
                <NativeSelectOption value="">All types</NativeSelectOption>
                {classMeta.map((meta) => (
                  <NativeSelectOption key={meta.key} value={meta.key}>
                    {humanize(meta.plural)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </div>
            {(["min_manufacture_year", "max_manufacture_year"] as const).map((field) => (
              <div key={field} className="grid min-w-24 flex-1 gap-1">
                <Label htmlFor={`insights-${field}`} className="text-[11px] font-medium text-muted-foreground">
                  {field === "min_manufacture_year" ? "Made from" : "Made until"}
                </Label>
                <NativeSelect
                  id={`insights-${field}`}
                  size="sm"
                  className="w-full"
                  value={f[field] || ""}
                  disabled={Boolean(f.manufacture_year)}
                  onChange={(event) => set({ [field]: Number(event.target.value) || 0 })}
                >
                  <NativeSelectOption value="">Any year</NativeSelectOption>
                  {yearOptions(f[field]).map((year) => (
                    <NativeSelectOption key={year} value={year}>
                      {year}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              </div>
            ))}
            {customRange && (
              <>
                <CommitInput id="insights-from" label="From" type="date" value={f.window_start} onCommit={(value) => value && set({ window_start: value })} />
                <CommitInput id="insights-to" label="To (inclusive)" type="date" value={f.window_end} onCommit={(value) => value && set({ window_end: value })} />
              </>
            )}
            <CommitInput id="insights-component-type" label="Component type" value={f.component_type} onCommit={(value) => set({ component_type: value })} />
            <CommitInput
              id="insights-component-maker"
              label="Component maker"
              value={f.component_manufacturer}
              onCommit={(value) => set({ component_manufacturer: value })}
            />
            <CommitInput id="insights-component-model" label="Component model" value={f.component_model} onCommit={(value) => set({ component_model: value })} />
            <CommitInput id="insights-group" label="Group ID" value={f.group_id} onCommit={(value) => set({ group_id: value })} />
            <CommitInput id="insights-segment" label="Network segment ID" value={f.network_segment_id} onCommit={(value) => set({ network_segment_id: value })} />
            <label className="flex items-center gap-2 self-end pb-1.5 text-xs text-muted-foreground" htmlFor="insights-baseline">
              <Checkbox id="insights-baseline" checked={f.baseline_previous} onCheckedChange={(checked) => set({ baseline_previous: checked === true })} />
              Compare with the previous period
            </label>
          </div>
        </details>

        {fleet && (
          <div
            data-slot="section-cards"
            className="grid grid-cols-1 divide-y border-t @xl/main:grid-cols-2 @xl/main:divide-y-0 @xl/main:[&>*:nth-child(even)]:border-l @xl/main:[&>*:nth-child(n+3)]:border-t @4xl/main:grid-cols-4 @4xl/main:[&>*:nth-child(n+3)]:border-t-0 @4xl/main:[&>*:nth-child(n+2)]:border-l"
          >
            <div className="flex min-w-0 flex-col justify-center px-4 py-3 lg:px-5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-medium text-muted-foreground">Devices</span>
                {fleet.missing_metadata_devices > 0 && (
                  <Badge variant="outline" className="h-4.5 px-1.5 text-[10px] font-normal">
                    {formatCount(fleet.missing_metadata_devices)} missing info
                  </Badge>
                )}
              </div>
              <div className="mt-1 flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                <span className="text-xl leading-tight font-semibold tracking-tight tabular-nums">{formatCount(fleet.enrolled_devices)}</span>
                <span className="text-xs text-muted-foreground tabular-nums">
                  {formatCount(fleet.any_issue.affected_devices)} with issues ({affectedPct}%)
                </span>
              </div>
              <div className="mt-2 h-1 w-full overflow-hidden rounded-full bg-muted" aria-hidden="true">
                <div className={cn("h-full rounded-full transition-all", affectedTone)} style={{ width: `${Math.min(100, affectedPct)}%` }} />
              </div>
              {deviceSplit.length > 0 && (
                <div className="mt-2 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11px] text-muted-foreground tabular-nums" data-device-split="true">
                  {deviceSplit.map(({ key, singular, plural, count, Icon }) => (
                    <span key={key} className="inline-flex items-center gap-1">
                      <Icon className="size-3 shrink-0 text-muted-foreground/80" aria-hidden="true" />
                      <strong className="font-medium text-foreground">{formatCount(count)}</strong> {count === 1 ? singular : plural}
                    </span>
                  ))}
                </div>
              )}
            </div>

            <div className="flex min-w-0 flex-col justify-center px-4 py-3 lg:px-5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-medium text-muted-foreground">Fleet issue rate</span>
                {fleet.any_issue.observed_device_days > 0 && (
                  <Badge variant="outline" className="h-4.5 px-1.5 text-[10px] font-normal tabular-nums">
                    {formatCount(fleet.any_issue.observed_device_days)} days
                  </Badge>
                )}
              </div>
              <div className="mt-1 flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                <span className="text-xl leading-tight font-semibold tracking-tight tabular-nums">{rate(fleetRate) ?? "—"}</span>
                <span className="text-xs text-muted-foreground">{fleetRate == null ? "No observed days" : "per 1k device-days"}</span>
              </div>
            </div>

            <div className="flex min-w-0 flex-col justify-center px-4 py-3 lg:px-5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-medium text-muted-foreground">Most issues</span>
                {worst && !sameCohort && worst.fleet_baseline?.rate_ratio != null && (
                  <Badge variant="outline" className="h-4.5 px-1.5 text-[10px] font-normal tabular-nums">
                    {worst.fleet_baseline.rate_ratio.toFixed(1)}× avg
                  </Badge>
                )}
              </div>
              <div className="mt-1 flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                {worst && !sameCohort ? (
                  <>
                    <span
                      className="max-w-full truncate text-base leading-tight font-semibold tracking-tight"
                      title={cohortDisplayName(worst)}
                    >
                      {cohortDisplayName(worst, omitMaker)}
                    </span>
                    <span className="text-xs text-muted-foreground tabular-nums">
                      {rate(worst.summary.any_issue.rate_per_1000_observed_device_days)} / 1k
                    </span>
                  </>
                ) : (
                  <span className="text-sm text-muted-foreground">{ranked < 2 ? "Needs two ranked groups" : "—"}</span>
                )}
              </div>
            </div>

            <div className="flex min-w-0 flex-col justify-center px-4 py-3 lg:px-5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-medium text-muted-foreground">Fewest issues</span>
                {best && !sameCohort && best.fleet_baseline?.rate_ratio != null && (
                  <Badge variant="outline" className="h-4.5 px-1.5 text-[10px] font-normal tabular-nums">
                    {best.fleet_baseline.rate_ratio.toFixed(1)}× avg
                  </Badge>
                )}
              </div>
              <div className="mt-1 flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                {best && !sameCohort ? (
                  <>
                    <span
                      className="max-w-full truncate text-base leading-tight font-semibold tracking-tight"
                      title={cohortDisplayName(best)}
                    >
                      {cohortDisplayName(best, omitMaker)}
                    </span>
                    <span className="text-xs text-muted-foreground tabular-nums">
                      {rate(best.summary.any_issue.rate_per_1000_observed_device_days)} / 1k
                    </span>
                  </>
                ) : (
                  <span className="text-sm text-muted-foreground">{ranked < 2 ? "Needs two ranked groups" : "—"}</span>
                )}
              </div>
            </div>
          </div>
        )}
      </section>
    </Padded>
  );
}

const rankConfig = { rate: { label: "Issue rate", color: colors.primary } } satisfies ChartConfig;

function RateChart({
  cohorts,
  fleet,
  groupBy,
  omitManufacturer,
}: {
  cohorts: Cohort[];
  fleet: Summary;
  groupBy: GroupBy;
  omitManufacturer: boolean;
}) {
  const rows = useMemo(
    () =>
      cohorts
        .filter((cohort) => cohort.highest_issue_rank != null)
        .sort((a, b) => (a.highest_issue_rank ?? 0) - (b.highest_issue_rank ?? 0))
        .slice(0, 12)
        .map((cohort) => {
          const m = cohort.summary.any_issue;
          const value = m.rate_per_1000_observed_device_days ?? 0;
          const direction = cohort.fleet_baseline?.direction ?? "none";
          return {
            id: cohortId(cohort),
            label: cohortDisplayName(cohort, omitManufacturer),
            fullName: cohortDisplayName(cohort),
            rate: value,
            ci: m.rate_ci95,
            affected: m.affected_devices,
            observed: m.observed_devices,
            share: m.affected_device_share,
            ratio: cohort.fleet_baseline?.rate_ratio ?? null,
            direction,
            fill: direction === "elevated" ? colors.bad : direction === "reduced" ? colors.good : colors.primary,
          };
        }),
    [cohorts, omitManufacturer],
  );

  const fleetRate = fleet.any_issue.rate_per_1000_observed_device_days;
  const hasElevated = rows.some((row) => row.direction === "elevated");
  const hasReduced = rows.some((row) => row.direction === "reduced");
  const rateAxis = niceAxisScale(Math.max(fleetRate ?? 0, ...rows.map((row) => row.rate)));
  const yAxisWidth = Math.min(160, Math.max(58, Math.max(0, ...rows.map((row) => row.label.length)) * 7.2 + 12));
  const groupName = groupLabels[groupBy].toLowerCase();

  return (
    <Card className="@container/card flex flex-col gap-2 py-3.5">
      <CardHeader className="items-center">
        <CardTitle className="text-sm font-semibold">Issue rate by {groupName}</CardTitle>
        <CardAction className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground tabular-nums">
          {fleetRate != null && (
            <span className="inline-flex items-center gap-1.5">
              <span className="inline-block w-3 border-t-[1.5px] border-dashed border-muted-foreground" aria-hidden="true" />
              Avg {rate(fleetRate)}
            </span>
          )}
          {hasElevated && (
            <span className="inline-flex items-center gap-1">
              <span className="size-2 rounded-full bg-status-bad" aria-hidden="true" />
              Above
            </span>
          )}
          {hasReduced && (
            <span className="inline-flex items-center gap-1">
              <span className="size-2 rounded-full bg-status-good" aria-hidden="true" />
              Below
            </span>
          )}
        </CardAction>
      </CardHeader>
      <CardContent className="flex flex-1 flex-col justify-center">
        {rows.length > 0 ? (
          <ChartContainer
            config={rankConfig}
            className="aspect-auto w-full"
            style={{ height: Math.max(204, 28 + rows.length * 36) }}
            aria-label={`Issue rate by ${groupName}`}
          >
            <BarChart accessibilityLayer data={rows} layout="vertical" margin={{ left: 0, right: 44, top: 4, bottom: 0 }}>
              <CartesianGrid horizontal={false} strokeDasharray="3 3" />
              <YAxis
                dataKey="label"
                type="category"
                tickLine={false}
                axisLine={false}
                width={yAxisWidth}
                tickMargin={8}
                tick={{ fontSize: 12 }}
              />
              <XAxis
                type="number"
                domain={[0, rateAxis.max]}
                ticks={rateAxis.ticks}
                tickLine={false}
                axisLine={false}
                height={22}
                tick={{ fontSize: 11 }}
              />
              {fleetRate != null && (
                <ReferenceLine x={fleetRate} stroke="var(--muted-foreground)" strokeOpacity={0.65} strokeDasharray="4 3" strokeWidth={1.5} zIndex={1} />
              )}
              <ChartTooltip
                cursor={{ fill: "var(--muted)", opacity: 0.35 }}
                content={({ active, payload }) => {
                  if (!active || !payload?.length) return null;
                  const row = payload[0]?.payload as (typeof rows)[number] | undefined;
                  if (!row) return null;
                  return (
                    <div className="grid min-w-44 gap-1 rounded-lg border border-border/50 bg-background px-2.5 py-1.5 text-xs shadow-xl">
                      <div className="font-medium text-foreground">{row.fullName}</div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Issue rate</span>
                        <span className="font-mono font-medium tabular-nums">{rate(row.rate)} / 1k</span>
                      </div>
                      {row.ci && (
                        <div className="flex items-center justify-between gap-4">
                          <span className="text-muted-foreground">95% range</span>
                          <span className="font-mono tabular-nums text-muted-foreground">
                            {rate(row.ci.lower)}–{rate(row.ci.upper)}
                          </span>
                        </div>
                      )}
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Affected</span>
                        <span className="font-mono font-medium tabular-nums">
                          {formatCount(row.affected)} / {formatCount(row.observed)} ({share(row.share)})
                        </span>
                      </div>
                      {row.ratio != null && (
                        <div className="flex items-center justify-between gap-4">
                          <span className="text-muted-foreground">vs. fleet</span>
                          <span className="font-mono font-medium tabular-nums">{row.ratio.toFixed(1)}×</span>
                        </div>
                      )}
                    </div>
                  );
                }}
              />
              <Bar dataKey="rate" radius={[0, 4, 4, 0]} barSize={rows.length <= 6 ? 20 : 16} minPointSize={3} isAnimationActive={false} zIndex={2}>
                {rows.map((row) => (
                  <Cell key={row.id} fill={row.fill} />
                ))}
                <LabelList
                  dataKey="rate"
                  position="right"
                  offset={8}
                  formatter={(value) => rate(Number(value)) ?? ""}
                  fill="var(--foreground)"
                  stroke="var(--card)"
                  strokeWidth={4}
                  paintOrder="stroke"
                  fontSize={11}
                  fontWeight={500}
                />
              </Bar>
            </BarChart>
          </ChartContainer>
        ) : (
          <p className="py-8 text-center text-sm text-muted-foreground">
            Not enough devices or observed days to rank by {groupName}.
          </p>
        )}
      </CardContent>
    </Card>
  );
}

const column = columnsFor<Cohort>();
const gaugeOf = (cohort: Cohort, gauge: Wear["gauge"]) => list(cohort.breakdown.wear).find((w) => w.gauge === gauge);
const sortMonths = (w?: Wear) => (w?.status !== "complete" ? Number.MAX_VALUE : w.median_months_to_threshold ?? Number.MAX_VALUE / 2);
const dueNowOf = (cohort: Cohort) => list(cohort.breakdown.wear).reduce((sum, w) => sum + w.past_threshold_devices, 0);

function WearCell({ wear }: { wear?: Wear }) {
  if (!wear) return dash;
  return (
    <span className="tabular-nums" title={`${formatCount(wear.measured_devices)} of ${formatCount(wear.reporting_devices)} measured`}>
      {wearHeadline(wear)}
    </span>
  );
}

const directionNotes = {
  elevated: "Above fleet average (95% confidence)",
  reduced: "Below fleet average (95% confidence)",
  none: "Similar to fleet average (95% intervals overlap)",
  undetermined: "Too few events to compare",
} as const;

const peerNotes = {
  elevated: "Above other devices of the same type and manufacture year (95% confidence)",
  reduced: "Below other devices of the same type and manufacture year (95% confidence)",
  none: "Similar to other devices of the same type and manufacture year (95% intervals overlap)",
  undetermined: "Too few events to compare with the same type and manufacture year",
} as const;

const cohortAlign = { rate: "right", fleet: "right", affected: "right", battery: "right", ssd: "right", past: "right" } as const;
const cohortColumnLabels = {
  rate: "Issue rate",
  fleet: "vs. fleet",
  affected: "Affected",
  top: "Top issue",
  battery: "Battery",
  ssd: "SSD",
  past: "Due now",
};

function HardwareBreakdownTable({
  cohorts,
  catalog,
  filters,
  view,
  onViewChange,
}: {
  cohorts: Cohort[];
  catalog: CatalogEntry[];
  filters: InsightsData["filters"];
  view: string;
  onViewChange: (view: string) => void;
}) {
  const groupName = groupLabels[filters.group_by].toLowerCase();

  const withIssuesCount = useMemo(() => cohorts.filter((c) => c.summary.any_issue.affected_devices > 0).length, [cohorts]);
  const dueNowCount = useMemo(() => cohorts.filter((c) => dueNowOf(c) > 0).length, [cohorts]);

  const filtered = useMemo(() => {
    if (view === "issues") return cohorts.filter((c) => c.summary.any_issue.affected_devices > 0);
    if (view === "due") return cohorts.filter((c) => dueNowOf(c) > 0);
    return cohorts;
  }, [cohorts, view]);

  const columns = useMemo(
    () => [
      column.accessor((row) => cohortDisplayName(row), {
        id: "cohort",
        header: "Hardware",
        filterFn: "includesString",
        sortFn: "alphanumeric",
        enableHiding: false,
        cell: ({ row }) => {
          const cohort = row.original;
          const label = cohortDisplayName(cohort);
          const component = filters.group_by === "component";
          const filterModel = cohort.key.model || filters.model;
          // Devices filters on maker and model only. Link only when that list is
          // this cohort, so the count never includes devices from outside the scope.
          const devicesScoped = Boolean(cohort.key.manufacture_year || filters.manufacture_year ||
            filters.min_manufacture_year || filters.max_manufacture_year || filters.hardware_class ||
            filters.group_id || filters.network_segment_id ||
            filters.component_type || filters.component_manufacturer || filters.component_model);
          // Count current inventory matching the exact maker/model filter the Devices link opens.
          const matchingDevices = !component && !devicesScoped && cohort.key.manufacturer
            ? catalog.reduce((sum, entry) => (
                entry.manufacturer === cohort.key.manufacturer &&
                (!filterModel || entry.model === filterModel)
                  ? sum + entry.devices
                  : sum
              ), 0)
            : 0;
          const devicesHref = matchingDevices > 0
            ? `/console/devices?${new URLSearchParams(filterModel
              ? { manufacturer: cohort.key.manufacturer, model: filterModel }
              : { manufacturer: cohort.key.manufacturer }).toString()}`
            : undefined;
          const canDrillComponent = component && !filters.component_model && Boolean(cohort.key.manufacturer && cohort.key.model);
          const canDrillMaker = filters.group_by === "maker" && !filters.manufacturer && Boolean(cohort.key.manufacturer);
          const canDrillModel = !component && filters.group_by !== "maker" && !filters.model && Boolean(cohort.key.manufacturer && cohort.key.model);
          return (
            <span className="flex items-center gap-2">
              {canDrillComponent ? (
                <button
                  type="button"
                  className="font-medium text-left hover:underline"
                  onClick={() =>
                    pushInsightsQuery({ ...filters, component_manufacturer: cohort.key.manufacturer, component_model: cohort.key.model })
                  }
                >
                  {label}
                </button>
              ) : canDrillMaker ? (
                <button
                  type="button"
                  className="font-medium text-left hover:underline"
                  onClick={() => pushInsightsQuery({ ...filters, manufacturer: cohort.key.manufacturer, model: "", group_by: "model" })}
                >
                  {label}
                </button>
              ) : canDrillModel ? (
                <button
                  type="button"
                  className="font-medium text-left hover:underline"
                  onClick={() =>
                    pushInsightsQuery({
                      ...filters,
                      manufacturer: cohort.key.manufacturer,
                      model: cohort.key.model,
                      manufacture_year: cohort.key.manufacture_year || filters.manufacture_year,
                    })
                  }
                >
                  {label}
                </button>
              ) : (
                <span className="font-medium">{label}</span>
              )}
              {devicesHref && (
                <Link className="text-xs text-muted-foreground underline-offset-2 hover:text-foreground hover:underline" href={devicesHref}>
                  View {formatCount(matchingDevices)} {matchingDevices === 1 ? "device" : "devices"}
                </Link>
              )}
              {cohort.summary.status !== "complete" && (
                <Badge variant="outline" className="h-4.5 px-1.5 text-[10px] font-normal text-muted-foreground">
                  Unranked
                </Badge>
              )}
            </span>
          );
        },
      }),
      column.accessor((row) => row.summary.any_issue.rate_per_1000_observed_device_days ?? -1, {
        id: "rate",
        header: "Issue rate",
        sortFn: "basic",
        sortDescFirst: true,
        cell: ({ row }) => {
          const m = row.original.summary.any_issue;
          if (m.rate_per_1000_observed_device_days == null) return dash;
          const ci = m.rate_ci95 ? `95% CI: ${rate(m.rate_ci95.lower)}–${rate(m.rate_ci95.upper)} · ` : "";
          return (
            <span className="font-mono text-[13px] tabular-nums" title={`${ci}${formatCount(m.observed_device_days)} observed device-days`}>
              {rate(m.rate_per_1000_observed_device_days)}
            </span>
          );
        },
      }),
      column.accessor((row) => row.fleet_baseline?.rate_ratio ?? -1, {
        id: "fleet",
        header: "vs. fleet",
        sortFn: "basic",
        sortDescFirst: true,
        cell: ({ row }) => {
          const comparison = row.original.fleet_baseline;
          if (!comparison || comparison.rate_ratio == null) return dash;
          const tone = comparison.direction === "elevated" ? "bad" : comparison.direction === "reduced" ? "good" : "idle";
          return (
            <span title={directionNotes[comparison.direction]}>
              <StatusText tone={tone} className="font-mono text-[13px] tabular-nums">
                {comparison.rate_ratio.toFixed(1)}×
              </StatusText>
            </span>
          );
        },
      }),
      column.accessor((row) => row.peers?.rate_ratio ?? -1, {
        id: "peers",
        header: "vs. same type & year",
        sortFn: "basic",
        sortDescFirst: true,
        cell: ({ row }) => {
          const comparison = row.original.peers;
          if (!comparison || comparison.rate_ratio == null) return dash;
          const tone = comparison.direction === "elevated" ? "bad" : comparison.direction === "reduced" ? "good" : "idle";
          return (
            <span title={peerNotes[comparison.direction]}>
              <StatusText tone={tone} className="font-mono text-[13px] tabular-nums">
                {comparison.rate_ratio.toFixed(1)}×
              </StatusText>
            </span>
          );
        },
      }),
      column.accessor((row) => row.summary.any_issue.observed_device_days, {
        id: "sample",
        header: "Observed",
        sortFn: "basic",
        sortDescFirst: true,
        cell: ({ row }) => {
          const m = row.original.summary.any_issue;
          return (
            <span className="text-xs text-muted-foreground tabular-nums" title="Observed devices and observed device-days in the period">
              {formatCount(m.observed_devices)} dev · {formatCount(m.observed_device_days)} days
            </span>
          );
        },
      }),
      column.accessor((row) => row.summary.any_issue.affected_device_share ?? -1, {
        id: "affected",
        header: "Affected",
        sortFn: "basic",
        sortDescFirst: true,
        cell: ({ row }) => {
          const m = row.original.summary.any_issue;
          if (!m.observed_devices) return dash;
          return (
            <span className="tabular-nums">
              {formatCount(m.affected_devices)} / {formatCount(m.observed_devices)}{" "}
              <span className="text-xs text-muted-foreground">({share(m.affected_device_share)})</span>
            </span>
          );
        },
      }),
      column.accessor((row) => list(row.breakdown.hardware)[0]?.category ?? "", {
        id: "top",
        header: "Top issue",
        sortFn: "alphanumeric",
        cell: ({ row }) => {
          const top = list(row.original.breakdown.hardware)[0];
          if (!top) return <span className="text-muted-foreground">No issues</span>;
          const cause = list(top.causes)[0];
          return (
            <span>
              {categoryLabels[top.category] ?? humanize(top.category)}
              {cause && <span className="text-xs text-muted-foreground"> · {causeLabel(cause.cause)}</span>}
            </span>
          );
        },
      }),
      column.accessor((row) => sortMonths(gaugeOf(row, "battery_health")), {
        id: "battery",
        header: "Battery",
        sortFn: "basic",
        cell: ({ row }) => <WearCell wear={gaugeOf(row.original, "battery_health")} />,
      }),
      column.accessor((row) => sortMonths(gaugeOf(row, "storage_endurance_used")), {
        id: "ssd",
        header: "SSD",
        sortFn: "basic",
        cell: ({ row }) => <WearCell wear={gaugeOf(row.original, "storage_endurance_used")} />,
      }),
      column.accessor(dueNowOf, {
        id: "past",
        header: "Due now",
        sortFn: "basic",
        sortDescFirst: true,
        cell: ({ getValue }) =>
          getValue() > 0 ? (
            <span className="font-mono font-medium tabular-nums" style={{ color: colors.bad }}>
              {formatCount(getValue())}
            </span>
          ) : (
            <span className="font-mono text-muted-foreground tabular-nums">0</span>
          ),
      }),
    ].filter(({ id }) => {
      switch (id) {
        case "peers": return filtered.some((c) => c.peers?.rate_ratio != null);
        case "fleet": return filtered.some((c) => c.fleet_baseline?.rate_ratio != null);
        case "rate": return filtered.some((c) => c.summary.any_issue.rate_per_1000_observed_device_days != null);
        case "affected": return filtered.some((c) => c.summary.any_issue.observed_devices > 0);
        case "battery": return filtered.some((c) => gaugeOf(c, "battery_health"));
        case "ssd": return filtered.some((c) => gaugeOf(c, "storage_endurance_used"));
        default: return true;
      }
    }),
    [catalog, filtered, filters],
  );

  const views = useMemo(
    () => [
      { value: "all", label: "All", count: cohorts.length },
      { value: "issues", label: "With issues", count: withIssuesCount },
      { value: "due", label: "Due now", count: dueNowCount },
    ],
    [cohorts.length, withIssuesCount, dueNowCount],
  );

  return (
    <Padded>
      <TableSection id="insights-cohorts" title={`Breakdown by ${groupName}`}>
        <DataTable
          label={`Hardware breakdown by ${groupName}`}
          data={filtered}
          columns={columns}
          getRowId={cohortId}
          views={views}
          view={view}
          onViewChange={onViewChange}
          search={{ column: "cohort", placeholder: "Search hardware" }}
          align={cohortAlign}
          columnLabels={cohortColumnLabels}
          empty="No hardware groups match this filter."
        />
      </TableSection>
    </Padded>
  );
}

const trendColors = ["var(--chart-1)", "var(--chart-2)", "var(--chart-3)", "var(--chart-4)", "var(--chart-5)"];
const monthLabel = new Intl.DateTimeFormat("en-US", { month: "short", year: "2-digit", timeZone: "UTC" });

// Monthly issue rate for the most observed ranked groups. A month that fails
// the sample gates is a gap, never zero.
function IssueTrendCard({ cohorts, groupBy, omitManufacturer }: { cohorts: Cohort[]; groupBy: GroupBy; omitManufacturer: boolean }) {
  const shown = useMemo(
    () =>
      cohorts
        .filter((cohort) => cohort.summary.status === "complete")
        .sort((a, b) => b.summary.any_issue.observed_device_days - a.summary.any_issue.observed_device_days)
        .slice(0, trendColors.length),
    [cohorts],
  );
  const months = list(shown[0]?.trends);
  if (shown.length === 0 || months.length < 2) return null;
  const config: ChartConfig = Object.fromEntries(
    shown.map((cohort, i) => [`c${i}`, { label: cohortDisplayName(cohort, omitManufacturer), color: trendColors[i] }]),
  );
  const rows = months.map((month, m) => {
    const row: Record<string, string | number | null> = { month: monthLabel.format(new Date(month.window_start)) };
    shown.forEach((cohort, i) => {
      const summary = list(cohort.trends)[m]?.summary;
      row[`c${i}`] = summary?.status === "complete" ? summary.any_issue.rate_per_1000_observed_device_days : null;
    });
    return row;
  });
  return (
    <div className="px-4 lg:px-6">
      <Card className="@container/card flex flex-col gap-2 py-3.5" data-insights-trends="true">
        <CardHeader>
          <CardTitle className="text-sm font-semibold">Monthly issue rate by {groupLabels[groupBy].toLowerCase()}</CardTitle>
          <p className="text-xs text-muted-foreground">
            Issue days per 1,000 observed device-days for the {shown.length} most observed ranked groups. Gaps are months without enough
            observed devices or days.
          </p>
        </CardHeader>
        <CardContent>
          <ChartContainer config={config} className="aspect-auto h-56 w-full">
            <LineChart data={rows} margin={{ left: 4, right: 12, top: 8 }}>
              <CartesianGrid vertical={false} />
              <XAxis dataKey="month" tickLine={false} axisLine={false} tickMargin={8} />
              <YAxis tickLine={false} axisLine={false} width={40} />
              <ChartTooltip content={<ChartTooltipContent />} />
              <ChartLegend content={<ChartLegendContent />} />
              {shown.map((_, i) => (
                <Line
                  key={i}
                  dataKey={`c${i}`}
                  type="monotone"
                  stroke={`var(--color-c${i})`}
                  strokeWidth={2}
                  dot={{ r: 2.5 }}
                  connectNulls={false}
                  isAnimationActive={false}
                />
              ))}
            </LineChart>
          </ChartContainer>
        </CardContent>
      </Card>
    </div>
  );
}

function Ready({ data, report }: { data: InsightsData; report: Report }) {
  const [selectedPart, setSelectedPart] = useState("all");
  const [tableView, setTableView] = useState("all");
  const fleet = report.fleet;
  const cohorts = list(report.cohorts);
  const omitManufacturer = Boolean(data.filters.manufacturer && (data.filters.group_by === "model" || data.filters.group_by === "model_year"));

  const handleInspectCohort = useCallback(
    (cohort: InsightCohort) => {
      if (data.filters.group_by === "component") {
        pushInsightsQuery({ ...data.filters, component_manufacturer: cohort.key.manufacturer, component_model: cohort.key.model });
      } else if (data.filters.group_by === "maker" && cohort.key.manufacturer) {
        pushInsightsQuery({ ...data.filters, manufacturer: cohort.key.manufacturer, model: "", group_by: "model" });
      } else if (cohort.key.manufacturer && cohort.key.model) {
        pushInsightsQuery({
          ...data.filters,
          manufacturer: cohort.key.manufacturer,
          model: cohort.key.model,
          manufacture_year: cohort.key.manufacture_year || data.filters.manufacture_year,
        });
      }
    },
    [data.filters],
  );

  const handleShowDueNow = useCallback(() => {
    setTableView("due");
    document.getElementById("insights-cohorts")?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, []);

  const nameOf = useCallback(
    (cohort: InsightCohort, omitMaker = false) => cohortDisplayName(cohort as Cohort, omitMaker),
    [],
  );

  return (
    <>
      <InsightsNextSteps
        fleetBreakdown={report.fleet_breakdown}
        cohorts={cohorts}
        groupBy={data.filters.group_by}
        omitManufacturer={omitManufacturer}
        nameOf={nameOf}
        onInspectCohort={handleInspectCohort}
        onSelectPart={setSelectedPart}
        onShowDueNow={handleShowDueNow}
      />
      <div className="grid grid-cols-1 gap-4 px-4 lg:px-6 @3xl/main:grid-cols-2">
        <RateChart cohorts={cohorts} fleet={fleet} groupBy={data.filters.group_by} omitManufacturer={omitManufacturer} />
        <FailingHardwareCard
          breakdown={report.fleet_breakdown}
          layers={list(fleet.layers)}
          observedDeviceDays={fleet.any_issue.observed_device_days}
          affectedDevices={fleet.any_issue.affected_devices}
          selectedPart={selectedPart}
          onSelectPart={setSelectedPart}
        />
      </div>
      <div className="grid grid-cols-1 gap-4 px-4 lg:px-6 @3xl/main:grid-cols-2">
        <FailureCausesCard breakdown={report.fleet_breakdown} selectedPart={selectedPart} onSelectPart={setSelectedPart} />
        <ReplacementOutlookCard breakdown={report.fleet_breakdown} />
      </div>
      <IssueTrendCard cohorts={cohorts} groupBy={data.filters.group_by} omitManufacturer={omitManufacturer} />
      {/* A truncated catalog would undercount, so its rows get no device links. */}
      <HardwareBreakdownTable catalog={data.catalog_truncated ? [] : list(data.catalog)} cohorts={cohorts} filters={data.filters} view={tableView} onViewChange={setTableView} />
    </>
  );
}

function StartupPanel({ data }: { data: InsightsData["startup"] }) {
  const seconds = (ms: number | null) => ms == null ? "Unknown" : `${(ms / 1000).toFixed(1)} s`;
  return <Padded><Card>
    <CardHeader>
      <CardTitle>Windows startup</CardTitle>
      <p className="text-sm text-muted-foreground">All enrolled devices · Last 30 days · Independent of hardware filters</p>
    </CardHeader>
    <CardContent>
      {!data ? <p>Startup data could not be loaded.</p> : !data.starts ? <p>No Windows starts reported in this period.</p> : <>
        <dl className="grid grid-cols-2 gap-4 tabular-nums @3xl/main:grid-cols-4">
          {[
            ["Observed starts", formatCount(data.starts)],
            ["After unclean shutdown", formatCount(data.unclean)],
            ["Median startup", seconds(data.median_ms)],
            ["95th percentile", seconds(data.p95_ms)],
          ].map(([label, value]) => <div key={label}><dt className="text-sm text-muted-foreground">{label}</dt><dd className="text-xl font-semibold">{value}</dd></div>)}
        </dl>
        <p className="mt-4 text-sm text-muted-foreground">{data.devices} reporting {data.devices === 1 ? "device" : "devices"}. Windows recorded durations for {data.timed} of {data.starts} starts, including post-boot work. Starts between reports can be missed.</p>
      </>}
    </CardContent>
  </Card></Padded>;
}

export function InsightsView({ insights: data }: { insights: InsightsData }) {
  switch (data.state) {
    case "invalid":
      return (
        <ReportState title="These filters are not valid" action={{ href: "/console/insights", label: "Reset filters" }}>
          Choose a maker before a model, and pick the period from the list.
        </ReportState>
      );
    case "not-configured":
      return (
        <ReportState title="Hardware insights are not configured" label="Not configured" state="idle">
          No deployment database is connected to this console.
        </ReportState>
      );
    case "error":
      return (
        <ReportState title="Hardware insights could not be loaded" label="Read error" alert action={{ href: "/console/insights", label: "Try again" }}>
          The controller store could not be read. This is not an empty fleet.
        </ReportState>
      );
  }
  return (
    <Page data-insights-console="true">
      <InsightsHeaderBanner data={data} report={data.state === "ready" ? data.report : undefined} />
      {data.state === "pending" && (
        <ReportState title="Daily rollups are still running" label="Pending" state="pending">
          The controller has not finished summarising every day in this period. Try again in a few minutes, or choose a shorter period.
        </ReportState>
      )}
      {data.state === "too-large" && (
        <ReportState title="This period is too large to report" label="Too large" state="pending">
          Choose a shorter period or narrow the maker, model, or year.
        </ReportState>
      )}
      {data.state === "ready" && data.report && <Ready data={data} report={data.report} />}
      <StartupPanel data={data.startup} />
    </Page>
  );
}
