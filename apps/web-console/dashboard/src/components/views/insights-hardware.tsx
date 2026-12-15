"use client";

import { useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, Cell, Label, LabelList, Pie, PieChart, XAxis, YAxis } from "recharts";
import { cn } from "cn";
import { StatusText } from "@/components/status-text";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, type ChartConfig } from "@/components/ui/chart";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { colors } from "@/components/views/reports-kit";
import { formatCount, humanize, list, type List } from "@/components/views/view-kit";
import { percent } from "@/lib/format";

// Mirrors contracts.ReliabilityBreakdownV1.
export type Cause = { cause: string; issue_device_days: number };
export type Hardware = { category: string; issue_device_days: number; affected_devices: number; causes: List<Cause> };
export type Wear = {
  gauge: "battery_health" | "storage_endurance_used";
  unit: "percent";
  replacement_threshold: number;
  horizon_months: number;
  reporting_devices: number;
  measured_devices: number;
  past_threshold_devices: number;
  projected_devices: number;
  beyond_horizon_devices: number;
  status: "complete" | "insufficient_evidence";
  median_reading: number | null;
  median_wear_per_month: number | null;
  median_months_to_threshold: number | null;
  soonest_months_to_threshold: number | null;
};
export type Breakdown = { hardware: List<Hardware>; wear: List<Wear> };

export type LayerMetric = {
  layer: string;
  observed_devices: number;
  observed_device_days: number;
  issue_device_days: number;
  affected_devices: number;
  rate_per_1000_observed_device_days: number | null;
};

export const categoryLabels: Record<string, string> = {
  battery: "Battery",
  storage: "Storage",
  memory: "Memory (RAM)",
  cpu: "CPU",
  gpu: "GPU",
  thermal: "Cooling",
  network: "Network",
};

const categoryColors: Record<string, string> = {
  storage: "var(--chart-1)",
  battery: "var(--chart-4)",
  memory: "var(--chart-5)",
  cpu: "var(--chart-2)",
  gpu: "var(--status-bad)",
  thermal: "var(--status-warn)",
  network: "var(--chart-3)",
};

const layerLabels: Record<string, string> = {
  model_failure_forecasts: "Failure forecasts",
  hardware_wear_degradation: "Hardware wear",
  classified_recurrent_faults: "Recurring faults",
  corroborated_diagnostic_failures: "Diagnostic failures",
  operational_thermal_load: "Thermal & load",
};

const layerColors: Record<string, string> = {
  hardware_wear_degradation: "var(--chart-1)",
  operational_thermal_load: "var(--chart-4)",
  model_failure_forecasts: "var(--chart-5)",
  classified_recurrent_faults: "var(--status-warn)",
  corroborated_diagnostic_failures: "var(--status-bad)",
};

// Copy follows condition-rules.v1 (packages/health/condition.go) and the
// fleet-reliability.v1 layer causes. Update both together.
const causeText: Record<string, [label: string, why: string]> = {
  battery_health: ["Battery capacity", "Full charge holds under 80% of design capacity (critical under 60%)"],
  cycle_count: ["Battery charge cycles", "Charge cycle count recorded as aging context; cycle ratings differ by battery"],
  failure_predicted: ["Drive predicts failure", "SATA/ATA drive failure prediction reported an expected failure"],
  critical_warning_flags: ["NVMe critical warning", "Drive set a spare, reliability, read-only, temperature or backup warning bit"],
  percentage_used: ["SSD endurance high", "80% or more of rated write endurance used (critical at 100%)"],
  available_spare: ["Spare blocks low", "Available spare fell below the drive's own threshold"],
  media_errors: ["Media errors", "Drive recorded media or data integrity errors"],
  error_log_entries: ["NVMe error log entries", "Drive error log grew during the window"],
  reallocated_sectors: ["Reallocated sectors", "Drive remapped bad sectors to spares (SMART 5)"],
  pending_sectors: ["Pending sectors", "Unstable sectors waiting to be remapped (SMART 197)"],
  uncorrectable_sectors: ["Uncorrectable sectors", "Sectors could not be read or corrected (SMART 198)"],
  warning_temperature_minutes: ["Drive overheating", "Time above the drive's warning temperature grew during the window"],
  critical_temperature_minutes: ["Drive critical heat", "Drive spent time above its critical temperature"],
  temperature_c: ["Drive running hot", "Drive temperature reached 70 °C or more (critical at 80 °C)"],
  disk_used_percent: ["Disk almost full", "Fixed volumes 85% or more full (critical at 95%)"],
  cpu_load: ["Sustained CPU load", "CPU utilization averaged 85% or more over the window; workload, not wear"],
  memory_pressure: ["Sustained memory use", "Memory utilization averaged 90% or more over the window (critical at 95%); workload, not wear"],
  thermal_throttle: ["CPU thermal throttling", "ACPI passive cooling withheld 1% or more of processor performance (critical when it averages 25%)"],
  corrected_memory_errors: ["Corrected memory errors", "Windows recorded hardware-corrected memory errors (WHEA-Logger event 47)"],
  uncorrected_memory_errors: ["Uncorrected memory errors", "Windows recorded fatal memory errors (WHEA-Logger event 46)"],
  acpi_temperature_c: ["System running hot", "System thermal zone averaged 85 °C or more (critical at 95 °C)"],
  gpu_temperature_c: ["GPU running hot", "GPU averaged 85 °C or more (critical at 92 °C)"],
  model_forecast: ["Failure forecast", "A health model forecast a failure for this device"],
  recurrent_fault: ["Recurring faults", "The same classified fault recurred"],
  diagnostic_failure: ["Failed diagnostic", "A read-only diagnostic probe corroborated a failure"],
};

export const causeLabel = (cause: string) => causeText[cause]?.[0] ?? humanize(cause);
export const causeDetail = (cause: string) => causeText[cause]?.[1];

export function niceAxisScale(maxValue: number, pad = 1.1): { max: number; ticks: number[] } {
  if (!Number.isFinite(maxValue) || maxValue <= 0) return { max: 100, ticks: [0, 25, 50, 75, 100] };
  const target = maxValue * pad;
  const rawStep = target / 4;
  const exp = Math.floor(Math.log10(rawStep));
  const pow = 10 ** exp;
  const scaled = rawStep / pow;
  const niceBase =
    scaled <= 1 ? 1
    : scaled <= 1.25 ? 1.25
    : scaled <= 1.5 ? 1.5
    : scaled <= 2 ? 2
    : scaled <= 2.5 ? 2.5
    : scaled <= 3 ? 3
    : scaled <= 4 ? 4
    : scaled <= 5 ? 5
    : 10;
  const niceStep = niceBase * pow;
  const count = Math.max(3, Math.ceil(target / niceStep));
  const max = Math.round(niceStep * count * 1000) / 1000;
  const ticks = Array.from({ length: count + 1 }, (_, i) => Math.round(niceStep * i * 1000) / 1000);
  return { max, ticks };
}

const per1000 = (days: number, observed: number) => (observed ? (1000 * days) / observed : 0);
const partColor = (category: string) => categoryColors[category] ?? "var(--chart-3)";

const partsConfig = {
  days: { label: "Issue days" },
  storage: { label: "Storage", color: categoryColors.storage },
  battery: { label: "Battery", color: categoryColors.battery },
  memory: { label: "Memory (RAM)", color: categoryColors.memory },
  cpu: { label: "CPU", color: categoryColors.cpu },
  gpu: { label: "GPU", color: categoryColors.gpu },
  thermal: { label: "Cooling", color: categoryColors.thermal },
  network: { label: "Network", color: categoryColors.network },
} satisfies ChartConfig;

const signalsConfig = {
  rate: { label: "Issue rate", color: "var(--chart-1)" },
} satisfies ChartConfig;

// Donut breakdown of failing hardware parts, with a toggle to inspect evaluated signal layers.
export function FailingHardwareCard({
  breakdown,
  layers,
  observedDeviceDays,
  affectedDevices,
  selectedPart,
  onSelectPart,
}: {
  breakdown: Breakdown;
  layers: LayerMetric[];
  observedDeviceDays: number;
  affectedDevices: number;
  selectedPart: string;
  onSelectPart: (part: string) => void;
}) {
  const [mode, setMode] = useState<"parts" | "signals">("parts");
  const hardware = list(breakdown.hardware);
  const totalPartDays = hardware.reduce((sum, item) => sum + item.issue_device_days, 0);

  const partRows = useMemo(
    () =>
      hardware.map((item) => ({
        category: item.category,
        label: categoryLabels[item.category] ?? humanize(item.category),
        days: item.issue_device_days,
        affected: item.affected_devices,
        rate: per1000(item.issue_device_days, observedDeviceDays),
        share: percent(item.issue_device_days, totalPartDays),
        fill: partColor(item.category),
      })),
    [hardware, observedDeviceDays, totalPartDays],
  );

  const signalRows = useMemo(
    () =>
      layers
        .filter((layer) => layer.rate_per_1000_observed_device_days != null)
        .map((layer) => ({
          layer: layer.layer,
          label: layerLabels[layer.layer] ?? humanize(layer.layer),
          rate: layer.rate_per_1000_observed_device_days ?? 0,
          affected: layer.affected_devices,
          observed: layer.observed_devices,
          days: layer.issue_device_days,
          fill: layerColors[layer.layer] ?? "var(--chart-1)",
        }))
        .sort((a, b) => b.rate - a.rate),
    [layers],
  );

  const activeMode = signalRows.length > 0 ? mode : "parts";
  const signalAxis = niceAxisScale(Math.max(0, ...signalRows.map((row) => row.rate)));
  const signalYAxisWidth = Math.min(136, Math.max(96, Math.max(0, ...signalRows.map((row) => row.label.length)) * 7 + 12));

  return (
    <Card className="@container/card flex flex-col gap-2 py-3.5">
      <CardHeader className="items-center">
        <CardTitle className="text-sm font-semibold">{activeMode === "parts" ? "Failing hardware" : "Issue signals"}</CardTitle>
        <CardAction className="flex items-center gap-1.5">
          {activeMode === "parts" && selectedPart !== "all" && (
            <Button type="button" variant="ghost" size="sm" className="h-6 px-2 text-xs" onClick={() => onSelectPart("all")}>
              Show all
            </Button>
          )}
          {signalRows.length > 0 && (
            <ToggleGroup
              type="single"
              variant="outline"
              size="sm"
              aria-label="Breakdown mode"
              value={activeMode}
              onValueChange={(value) => {
                if (value === "parts" || value === "signals") setMode(value);
              }}
            >
              <ToggleGroupItem value="parts" className="h-6 px-2 text-xs">
                Parts
              </ToggleGroupItem>
              <ToggleGroupItem value="signals" className="h-6 px-2 text-xs">
                Signals
              </ToggleGroupItem>
            </ToggleGroup>
          )}
        </CardAction>
      </CardHeader>
      <CardContent className="flex flex-1 flex-col justify-center">
        {activeMode === "parts" ? (
          partRows.length > 0 ? (
            <div className="flex flex-col items-center gap-4 @md/card:flex-row">
              <ChartContainer
                config={partsConfig}
                className="aspect-square h-[156px] w-[156px] shrink-0"
                aria-label="Failing hardware share"
              >
                <PieChart accessibilityLayer>
                  <ChartTooltip
                    cursor={false}
                    content={({ active, payload }) => {
                      if (!active || !payload?.length) return null;
                      const row = payload[0]?.payload as (typeof partRows)[number] | undefined;
                      if (!row) return null;
                      return (
                        <div className="grid min-w-40 gap-1 rounded-lg border border-border/50 bg-background px-2.5 py-1.5 text-xs shadow-xl">
                          <div className="font-medium text-foreground">{row.label}</div>
                          <div className="flex items-center justify-between gap-4">
                            <span className="text-muted-foreground">Affected</span>
                            <span className="font-mono font-medium tabular-nums">
                              {formatCount(row.affected)} {row.affected === 1 ? "device" : "devices"}
                            </span>
                          </div>
                          <div className="flex items-center justify-between gap-4">
                            <span className="text-muted-foreground">Issue rate</span>
                            <span className="font-mono font-medium tabular-nums">{row.rate.toFixed(1)} / 1k</span>
                          </div>
                          <div className="flex items-center justify-between gap-4">
                            <span className="text-muted-foreground">Issue days</span>
                            <span className="font-mono font-medium tabular-nums">{formatCount(row.days)}</span>
                          </div>
                        </div>
                      );
                    }}
                  />
                  <Pie
                    data={partRows}
                    dataKey="days"
                    nameKey="category"
                    innerRadius="62%"
                    outerRadius="88%"
                    strokeWidth={3}
                    isAnimationActive={false}
                  >
                    {partRows.map((row) => (
                      <Cell key={row.category} fill={row.fill} />
                    ))}
                    <Label
                      position="center"
                      content={({ viewBox }) => {
                        if (!viewBox || !("x" in viewBox) || !("y" in viewBox)) return null;
                        const { x = 0, y = 0, width = 0, height = 0 } = viewBox;
                        const cx = x + width / 2;
                        const cy = y + height / 2;
                        return (
                          <text textAnchor="middle" dominantBaseline="central">
                            <tspan x={cx} y={cy - 8} className="fill-foreground text-2xl font-semibold tabular-nums">
                              {formatCount(affectedDevices)}
                            </tspan>
                            <tspan x={cx} y={cy + 14} className="fill-muted-foreground text-xs">
                              {affectedDevices === 1 ? "device" : "devices"}
                            </tspan>
                          </text>
                        );
                      }}
                    />
                  </Pie>
                </PieChart>
              </ChartContainer>
              <div className="grid w-full min-w-0 flex-1 gap-1.5" aria-label="Issue rate by hardware part">
                {partRows.map((row) => {
                  const selected = selectedPart === row.category;
                  return (
                    <button
                      key={row.category}
                      type="button"
                      onClick={() => onSelectPart(selected ? "all" : row.category)}
                      aria-pressed={selected}
                      className={cn(
                        "flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-xs transition-colors hover:bg-muted/60 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-1 focus-visible:outline-ring",
                        selected && "bg-muted ring-1 ring-border",
                      )}
                    >
                      <span className="size-2 shrink-0 rounded-full" style={{ background: row.fill }} aria-hidden="true" />
                      <span className="min-w-0 flex-1 truncate font-medium text-foreground">{row.label}</span>
                      <span className="shrink-0 text-right font-mono font-medium tabular-nums">
                        {formatCount(row.affected)} {row.affected === 1 ? "device" : "devices"}
                      </span>
                      <span className="w-9 shrink-0 text-right text-muted-foreground tabular-nums">{row.share}%</span>
                    </button>
                  );
                })}
              </div>
            </div>
          ) : (
            <p className="py-8 text-center text-sm text-muted-foreground">No hardware issues in this period.</p>
          )
        ) : (
          <ChartContainer
            config={signalsConfig}
            className="aspect-auto w-full"
            style={{ height: Math.max(176, 36 + signalRows.length * 46) }}
            aria-label="Fleet issue rate by signal"
          >
            <BarChart accessibilityLayer data={signalRows} layout="vertical" margin={{ left: 0, right: 44, top: 6, bottom: 0 }}>
              <CartesianGrid horizontal={false} strokeDasharray="3 3" />
              <YAxis
                dataKey="label"
                type="category"
                tickLine={false}
                axisLine={false}
                width={signalYAxisWidth}
                tickMargin={8}
                tick={{ fontSize: 12 }}
              />
              <XAxis
                type="number"
                domain={[0, signalAxis.max]}
                ticks={signalAxis.ticks}
                tickLine={false}
                axisLine={false}
                height={22}
                tick={{ fontSize: 11 }}
              />
              <ChartTooltip
                cursor={{ fill: "var(--muted)", opacity: 0.35 }}
                content={({ active, payload }) => {
                  if (!active || !payload?.length) return null;
                  const row = payload[0]?.payload as (typeof signalRows)[number] | undefined;
                  if (!row) return null;
                  return (
                    <div className="grid min-w-44 gap-1 rounded-lg border border-border/50 bg-background px-2.5 py-1.5 text-xs shadow-xl">
                      <div className="font-medium text-foreground">{row.label}</div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Issue rate</span>
                        <span className="font-mono font-medium tabular-nums">{row.rate.toFixed(1)} / 1k</span>
                      </div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Affected</span>
                        <span className="font-mono font-medium tabular-nums">
                          {formatCount(row.affected)} of {formatCount(row.observed)}
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Issue days</span>
                        <span className="font-mono font-medium tabular-nums">{formatCount(row.days)}</span>
                      </div>
                    </div>
                  );
                }}
              />
              <Bar dataKey="rate" radius={[0, 4, 4, 0]} barSize={22} minPointSize={3} isAnimationActive={false}>
                {signalRows.map((row) => (
                  <Cell key={row.layer} fill={row.fill} />
                ))}
                <LabelList
                  dataKey="rate"
                  position="right"
                  offset={8}
                  formatter={(value) => Number(value).toFixed(1)}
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
        )}
      </CardContent>
    </Card>
  );
}

const causesConfig = {
  value: { label: "Failure causes", color: "var(--chart-1)" },
} satisfies ChartConfig;

// Interactive horizontal bar chart of failure causes, filterable by hardware part.
export function FailureCausesCard({
  breakdown,
  selectedPart,
  onSelectPart,
}: {
  breakdown: Breakdown;
  selectedPart: string;
  onSelectPart: (part: string) => void;
}) {
  const hardware = list(breakdown.hardware);
  const validPart = selectedPart === "all" || hardware.some((item) => item.category === selectedPart) ? selectedPart : "all";

  const rows = useMemo(() => {
    const items = validPart === "all" ? hardware : hardware.filter((item) => item.category === validPart);
    return items
      .flatMap((part) =>
        list(part.causes).map((cause) => ({
          id: `${part.category}:${cause.cause}`,
          cause: cause.cause,
          label: causeLabel(cause.cause),
          detail: causeDetail(cause.cause),
          part: part.category,
          partLabel: categoryLabels[part.category] ?? humanize(part.category),
          days: cause.issue_device_days,
          sharePct: part.issue_device_days > 0 ? Math.round((cause.issue_device_days / part.issue_device_days) * 100) : 0,
          value: validPart === "all" ? cause.issue_device_days : part.issue_device_days > 0 ? Math.round((cause.issue_device_days / part.issue_device_days) * 100) : 0,
          fill: partColor(part.category),
        })),
      )
      .sort((a, b) => b.days - a.days)
      .slice(0, 8);
  }, [hardware, validPart]);

  const causesAxis = validPart === "all" ? niceAxisScale(Math.max(0, ...rows.map((row) => row.value))) : { max: 100, ticks: [0, 25, 50, 75, 100] };
  const yAxisWidth = Math.min(164, Math.max(112, Math.max(0, ...rows.map((row) => row.label.length)) * 7 + 12));

  return (
    <Card className="@container/card flex flex-col gap-2 py-3.5" data-failure-causes="true">
      <CardHeader className="items-center gap-2">
        <CardTitle className="text-sm font-semibold">Top failure causes</CardTitle>
        {hardware.length > 1 && (
          <CardAction>
            <ToggleGroup
              type="single"
              variant="outline"
              size="sm"
              aria-label="Filter failure causes by part"
              value={validPart}
              onValueChange={(value) => {
                if (value) onSelectPart(value);
              }}
            >
              <ToggleGroupItem value="all" className="h-6 px-2 text-xs">
                All
              </ToggleGroupItem>
              {hardware.map((part) => (
                <ToggleGroupItem key={part.category} value={part.category} className="h-6 px-2 text-xs">
                  {part.category === "memory" ? "RAM" : categoryLabels[part.category] ?? humanize(part.category)}
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
          </CardAction>
        )}
      </CardHeader>
      <CardContent className="flex flex-1 flex-col justify-center">
        {rows.length > 0 ? (
          <ChartContainer
            config={causesConfig}
            className="aspect-auto w-full"
            style={{ height: Math.max(216, 28 + rows.length * 32) }}
            aria-label="Top failure causes"
          >
            <BarChart accessibilityLayer data={rows} layout="vertical" margin={{ left: 0, right: 48, top: 4, bottom: 0 }}>
              <CartesianGrid horizontal={false} strokeDasharray="3 3" />
              <YAxis
                dataKey="label"
                type="category"
                tickLine={false}
                axisLine={false}
                width={yAxisWidth}
                tickMargin={8}
                tick={{ fontSize: 11.5 }}
              />
              <XAxis
                type="number"
                domain={[0, causesAxis.max]}
                ticks={causesAxis.ticks}
                tickLine={false}
                axisLine={false}
                height={22}
                tick={{ fontSize: 11 }}
                tickFormatter={(value: number) => (validPart === "all" ? formatCount(value) : `${value}%`)}
              />
              <ChartTooltip
                cursor={{ fill: "var(--muted)", opacity: 0.35 }}
                content={({ active, payload }) => {
                  if (!active || !payload?.length) return null;
                  const row = payload[0]?.payload as (typeof rows)[number] | undefined;
                  if (!row) return null;
                  return (
                    <div className="grid max-w-64 gap-1 rounded-lg border border-border/50 bg-background px-2.5 py-1.5 text-xs shadow-xl">
                      <div className="flex items-center justify-between gap-3">
                        <span className="font-medium text-foreground">{row.label}</span>
                        <span className="text-muted-foreground">{row.partLabel}</span>
                      </div>
                      {row.detail && <p className="text-muted-foreground">{row.detail}</p>}
                      <div className="flex items-center justify-between gap-4 pt-0.5">
                        <span className="text-muted-foreground">Share of {row.partLabel.toLowerCase()}</span>
                        <span className="font-mono font-medium tabular-nums">{row.sharePct}%</span>
                      </div>
                      <div className="flex items-center justify-between gap-4">
                        <span className="text-muted-foreground">Issue days</span>
                        <span className="font-mono font-medium tabular-nums">{formatCount(row.days)}</span>
                      </div>
                    </div>
                  );
                }}
              />
              <Bar dataKey="value" radius={[0, 4, 4, 0]} barSize={16} minPointSize={3} isAnimationActive={false}>
                {rows.map((row) => (
                  <Cell key={row.id} fill={row.fill} />
                ))}
                <LabelList
                  dataKey="value"
                  position="right"
                  offset={8}
                  formatter={(value) => (validPart === "all" ? `${formatCount(Number(value))} d` : `${Number(value)}%`)}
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
          <p className="py-8 text-center text-sm text-muted-foreground">No failure causes recorded in this period.</p>
        )}
      </CardContent>
    </Card>
  );
}

export function formatMonths(months: number) {
  if (months <= 0) return "Now";
  if (months < 1) return "Under 1 mo";
  if (months < 23.5) {
    const rounded = Math.round(months);
    return `${rounded} ${rounded === 1 ? "month" : "months"}`;
  }
  return `${(months / 12).toFixed(1)} years`;
}

const gaugeMeta = {
  battery_health: {
    title: "Batteries",
    target: "60% capacity",
    readingUnit: "%",
    readingSuffix: "",
  },
  storage_endurance_used: {
    title: "SSDs",
    target: "100% endurance",
    readingUnit: "%",
    readingSuffix: " used",
  },
} as const;

export function wearHeadline(w: Wear) {
  if (w.status !== "complete") return "Not enough data";
  if (w.median_months_to_threshold == null) return `Beyond ${w.horizon_months / 12} yrs`;
  return formatMonths(w.median_months_to_threshold);
}

const outlookConfig = {
  pastPct: { label: "Due now", color: colors.bad },
  withinPct: { label: "Within 5 yrs", color: colors.warn },
  beyondPct: { label: "5+ yrs / stable", color: colors.good },
} satisfies ChartConfig;

// Recharts 100%-stacked horizon chart + clean side-by-side battery & SSD metrics (no nested boxes).
export function ReplacementOutlookCard({ breakdown }: { breakdown: Breakdown }) {
  const wear = list(breakdown.wear);
  const horizonYears = wear[0] ? Math.round(wear[0].horizon_months / 12) : 5;

  const stackRows = useMemo(
    () =>
      wear
        .filter((item) => item.measured_devices > 0)
        .map((item) => ({
          gauge: item.gauge,
          label: gaugeMeta[item.gauge].title,
          measured: item.measured_devices,
          past: item.past_threshold_devices,
          within: item.projected_devices,
          beyond: item.beyond_horizon_devices,
          pastPct: (100 * item.past_threshold_devices) / item.measured_devices,
          withinPct: (100 * item.projected_devices) / item.measured_devices,
          beyondPct: (100 * item.beyond_horizon_devices) / item.measured_devices,
          horizon: Math.round(item.horizon_months / 12),
        })),
    [wear],
  );

  return (
    <Card className="@container/card flex flex-col gap-3 py-3.5" data-replacement-outlook="true">
      <CardHeader className="items-center">
        <CardTitle className="text-sm font-semibold">Replacement outlook</CardTitle>
        {stackRows.length > 0 && (
          <CardAction className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-full bg-status-bad" aria-hidden="true" />
              Due now
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-full bg-status-warn" aria-hidden="true" />
              &le; {horizonYears}y
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-full bg-status-good" aria-hidden="true" />
              {horizonYears}y+
            </span>
          </CardAction>
        )}
      </CardHeader>
      <CardContent className="flex flex-1 flex-col justify-between gap-4">
        {wear.length > 0 ? (
          <>
            {stackRows.length > 0 && (
              <ChartContainer
                config={outlookConfig}
                className="aspect-auto w-full"
                style={{ height: 32 + stackRows.length * 40 }}
                aria-label="Replacement horizon distribution"
              >
                <BarChart accessibilityLayer data={stackRows} layout="vertical" margin={{ left: 0, right: 8, top: 2, bottom: 0 }}>
                  <YAxis dataKey="label" type="category" tickLine={false} axisLine={false} width={72} tickMargin={8} tick={{ fontSize: 12 }} />
                  <XAxis type="number" domain={[0, 100]} hide />
                  <ChartTooltip
                    cursor={{ fill: "var(--muted)", opacity: 0.35 }}
                    content={({ active, payload }) => {
                      if (!active || !payload?.length) return null;
                      const row = payload[0]?.payload as (typeof stackRows)[number] | undefined;
                      if (!row) return null;
                      return (
                        <div className="grid min-w-44 gap-1 rounded-lg border border-border/50 bg-background px-2.5 py-1.5 text-xs shadow-xl">
                          <div className="font-medium text-foreground">
                            {row.label} ({formatCount(row.measured)} measured)
                          </div>
                          <div className="flex items-center justify-between gap-4">
                            <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                              <span className="size-2 rounded-full bg-status-bad" />
                              Due now
                            </span>
                            <span className="font-mono font-medium tabular-nums">
                              {formatCount(row.past)} ({Math.round(row.pastPct)}%)
                            </span>
                          </div>
                          <div className="flex items-center justify-between gap-4">
                            <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                              <span className="size-2 rounded-full bg-status-warn" />
                              Within {row.horizon} yrs
                            </span>
                            <span className="font-mono font-medium tabular-nums">
                              {formatCount(row.within)} ({Math.round(row.withinPct)}%)
                            </span>
                          </div>
                          <div className="flex items-center justify-between gap-4">
                            <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                              <span className="size-2 rounded-full bg-status-good" />
                              {row.horizon}+ yrs / stable
                            </span>
                            <span className="font-mono font-medium tabular-nums">
                              {formatCount(row.beyond)} ({Math.round(row.beyondPct)}%)
                            </span>
                          </div>
                        </div>
                      );
                    }}
                  />
                  <Bar dataKey="pastPct" stackId="horizon" fill="var(--color-pastPct)" radius={[4, 0, 0, 4]} barSize={20} isAnimationActive={false} />
                  <Bar dataKey="withinPct" stackId="horizon" fill="var(--color-withinPct)" barSize={20} isAnimationActive={false} />
                  <Bar dataKey="beyondPct" stackId="horizon" fill="var(--color-beyondPct)" radius={[0, 4, 4, 0]} barSize={20} isAnimationActive={false} />
                </BarChart>
              </ChartContainer>
            )}
            <div className="grid grid-cols-1 divide-y border-t pt-3 @md/card:grid-cols-2 @md/card:divide-x @md/card:divide-y-0">
              {wear.map((item, index) => {
                const meta = gaugeMeta[item.gauge];
                return (
                  <section
                    key={item.gauge}
                    aria-labelledby={`wear-${item.gauge}`}
                    data-wear-gauge={item.gauge}
                    className={cn(
                      "grid content-start gap-2.5",
                      index === 0 ? "pb-3 @md/card:pr-4 @md/card:pb-0" : "pt-3 @md/card:pt-0 @md/card:pl-4",
                    )}
                  >
                    <div className="flex items-baseline justify-between gap-2">
                      <h3 id={`wear-${item.gauge}`} className="text-sm font-semibold">
                        {meta.title}
                      </h3>
                      <span className="text-xs text-muted-foreground">{meta.target}</span>
                    </div>
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <p className="text-xl font-semibold tracking-tight tabular-nums" data-wear-median>
                        {wearHeadline(item)}
                      </p>
                      {item.past_threshold_devices > 0 ? (
                        <StatusText tone="bad" className="text-xs">
                          {formatCount(item.past_threshold_devices)} due now
                        </StatusText>
                      ) : (
                        <span className="text-xs text-muted-foreground">0 due now</span>
                      )}
                    </div>
                    <dl className="grid grid-cols-2 gap-x-3 gap-y-1 text-xs">
                      <dt className="text-muted-foreground">Soonest</dt>
                      <dd className="text-right font-medium tabular-nums">
                        {item.soonest_months_to_threshold != null ? formatMonths(item.soonest_months_to_threshold) : "—"}
                      </dd>
                      <dt className="text-muted-foreground">Wear rate</dt>
                      <dd className="text-right font-medium tabular-nums">
                        {item.median_wear_per_month != null ? `${item.median_wear_per_month.toFixed(1)}% / mo` : "—"}
                      </dd>
                      <dt className="text-muted-foreground">Median now</dt>
                      <dd className="text-right font-medium tabular-nums">
                        {item.median_reading != null ? `${item.median_reading.toFixed(0)}${meta.readingUnit}${meta.readingSuffix}` : "—"}
                      </dd>
                      <dt className="text-muted-foreground">Measured</dt>
                      <dd className="text-right font-medium tabular-nums">
                        {formatCount(item.measured_devices)} / {formatCount(item.reporting_devices)}
                      </dd>
                    </dl>
                  </section>
                );
              })}
            </div>
          </>
        ) : (
          <p className="py-8 text-center text-sm text-muted-foreground">No battery or SSD wear readings in this period.</p>
        )}
      </CardContent>
    </Card>
  );
}
