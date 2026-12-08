"use client";

import { Bar, BarChart, CartesianGrid, LabelList, XAxis, YAxis } from "recharts";
import { columnsFor, DataTable } from "@/components/data-table";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import { colors, dash } from "@/components/views/reports-kit";
import { formatCount, humanize, list, type List } from "@/components/views/view-kit";

// Mirrors contracts.ReliabilityBreakdownV1.
type Cause = { cause: string; issue_device_days: number };
type Hardware = { category: string; issue_device_days: number; affected_devices: number; causes: List<Cause> };
type Wear = {
  gauge: "battery_health" | "storage_endurance_used"; unit: "percent"; replacement_threshold: number; horizon_months: number;
  reporting_devices: number; measured_devices: number; past_threshold_devices: number; projected_devices: number;
  beyond_horizon_devices: number; status: "complete" | "insufficient_evidence";
  median_reading: number | null; median_wear_per_month: number | null;
  median_months_to_threshold: number | null; soonest_months_to_threshold: number | null;
};
export type Breakdown = { hardware: List<Hardware>; wear: List<Wear> };

export const categoryLabels: Record<string, string> = {
  battery: "Battery", storage: "Storage", memory: "Memory (RAM)", cpu: "CPU", gpu: "GPU", thermal: "Cooling", network: "Network",
};

// Each cause is a condition-rules.v1 signal or an evidence layer. The
// thresholds quoted here are the rules' degraded bounds.
const causeText: Record<string, [label: string, why: string]> = {
  battery_health: ["Battery capacity worn", "Full charge holds under 80% of design capacity"],
  cycle_count: ["Many charge cycles", "Charge cycle count is high for this battery"],
  failure_predicted: ["Drive predicts failure", "The drive's SMART self-check flags an expected failure"],
  critical_warning_flags: ["NVMe critical warning", "The drive raised a spare, reliability or read-only warning"],
  percentage_used: ["SSD endurance used up", "80% or more of the drive's rated write endurance is used"],
  available_spare: ["Spare blocks running out", "Replacement blocks are near the drive's own threshold"],
  media_errors: ["Media errors", "The drive recorded data integrity errors"],
  error_log_entries: ["NVMe error log entries", "The drive's error log grew in this period"],
  reallocated_sectors: ["Reallocated sectors", "Bad sectors were remapped to spares"],
  pending_sectors: ["Sectors pending reallocation", "Unstable sectors are waiting to be remapped"],
  uncorrectable_sectors: ["Unreadable sectors", "Sectors could not be read or corrected"],
  warning_temperature_minutes: ["Drive overheating", "The drive spent time above its warning temperature"],
  critical_temperature_minutes: ["Drive overheating", "The drive spent time above its critical temperature"],
  temperature_c: ["Drive running hot", "Drive temperature at 70 °C or more"],
  disk_used_percent: ["Disk almost full", "Fixed volumes are 85% or more full"],
  cpu_load: ["Sustained CPU load", "CPU averaged 85% or more across the day"],
  memory_pressure: ["Sustained memory pressure", "Memory averaged 90% or more in use across the day"],
  acpi_temperature_c: ["System running hot", "Thermal zone averaged 85 °C or more across the day"],
  gpu_temperature_c: ["GPU running hot", "GPU averaged 85 °C or more across the day"],
  model_forecast: ["Failure forecast", "The health model predicted a failure from usage and SMART trends"],
  recurrent_fault: ["Recurring faults", "The same fault class repeated in the device's error logs"],
  diagnostic_failure: ["Failed diagnostic", "A read-only diagnostic probe confirmed the problem"],
};
const causeLabel = (cause: string) => causeText[cause]?.[0] ?? humanize(cause);

const per1000 = (days: number, observed: number) => observed ? 1000 * days / observed : 0;
const hardwareConfig = { rate: { label: "Issue days per 1,000 device-days", color: colors.bad } } satisfies ChartConfig;

// Which parts fail most, as issue days per 1,000 observed device-days.
export function FailingHardware({ breakdown, observedDeviceDays }: { breakdown: Breakdown; observedDeviceDays: number }) {
  const rows = list(breakdown.hardware).map((h) => ({
    name: categoryLabels[h.category] ?? humanize(h.category), rate: per1000(h.issue_device_days, observedDeviceDays),
    devices: `${formatCount(h.affected_devices)} ${h.affected_devices === 1 ? "device" : "devices"}`,
  }));
  return <Card className="gap-2 py-3.5">
    <CardHeader>
      <CardTitle className="text-sm font-semibold">Failing hardware</CardTitle>
      <CardDescription>Issue days per 1,000 observed device-days for each part, most first.</CardDescription>
    </CardHeader>
    <CardContent>
      {rows.length ? <ChartContainer config={hardwareConfig} className="aspect-auto w-full" style={{ height: 48 + rows.length * 36 }}
        aria-label="Issue rate by hardware part">
        <BarChart accessibilityLayer data={rows} layout="vertical" margin={{ left: 0, right: 84 }}>
          <CartesianGrid horizontal={false} />
          <YAxis dataKey="name" type="category" tickLine={false} axisLine={false} width={110} tick={{ fontSize: 11 }} />
          <XAxis type="number" tickLine={false} axisLine={false} height={20} domain={[0, "auto"]} />
          <ChartTooltip content={<ChartTooltipContent hideIndicator formatter={(value) => <span>{Number(value).toFixed(1)} per 1,000 device-days</span>} />} />
          <Bar dataKey="rate" fill="var(--color-rate)" radius={3} barSize={14} minPointSize={2} isAnimationActive={false}>
            <LabelList dataKey="devices" position="right" offset={8} fill="var(--muted-foreground)" fontSize={11} />
          </Bar>
        </BarChart>
      </ChartContainer> : <p className="py-6 text-sm text-muted-foreground">No part had an issue in this period.</p>}
    </CardContent>
    <CardFooter className="text-sm text-muted-foreground">
      A device-day counts once per part, however many checks reported it.
    </CardFooter>
  </Card>;
}

// Why each part fails: the checks behind its issue days, with the rule that fired.
export function FailureCauses({ breakdown }: { breakdown: Breakdown }) {
  const hardware = list(breakdown.hardware);
  return <Card className="gap-2 py-3.5">
    <CardHeader>
      <CardTitle className="text-sm font-semibold">Why it fails</CardTitle>
      <CardDescription>The checks behind each part&apos;s issue days. One day can have several causes.</CardDescription>
    </CardHeader>
    <CardContent className="grid gap-4">
      {hardware.length ? hardware.map((h) => {
        const causes = list(h.causes);
        return <section key={h.category} aria-labelledby={`cause-${h.category}`} className="grid gap-2">
          <h3 id={`cause-${h.category}`} className="flex flex-wrap items-baseline justify-between gap-x-3 text-sm font-semibold">
            {categoryLabels[h.category] ?? humanize(h.category)}
            <span className="text-xs font-normal text-muted-foreground tabular-nums">
              {formatCount(h.affected_devices)} {h.affected_devices === 1 ? "device" : "devices"} · {formatCount(h.issue_device_days)} issue days
            </span>
          </h3>
          {causes.length ? <ul className="grid gap-2">
            {causes.map((c) => {
              const share = c.issue_device_days / h.issue_device_days;
              return <li key={c.cause} className="grid gap-1">
                <div className="flex items-baseline justify-between gap-3 text-sm">
                  <span>{causeLabel(c.cause)}</span>
                  <span className="text-xs text-muted-foreground tabular-nums">{Math.round(share * 100)}% of days</span>
                </div>
                <div className="h-1.5 overflow-hidden rounded-full bg-muted" aria-hidden="true">
                  <div className="h-full rounded-full" style={{ width: `${Math.max(2, share * 100)}%`, background: colors.bad }} />
                </div>
                {causeText[c.cause] && <p className="text-xs text-muted-foreground">{causeText[c.cause][1]}.</p>}
              </li>;
            })}
          </ul> : <p className="text-xs text-muted-foreground">These days were rolled up before causes were recorded.</p>}
        </section>;
      }) : <p className="py-6 text-sm text-muted-foreground">No part had an issue in this period.</p>}
    </CardContent>
  </Card>;
}

export function formatMonths(months: number) {
  if (months <= 0) return "Now";
  if (months < 1) return "Under a month";
  if (months < 23.5) return `${Math.round(months)} ${Math.round(months) === 1 ? "month" : "months"}`;
  return `${(months / 12).toFixed(1)} years`;
}

const gaugeText = {
  battery_health: { title: "Batteries", reading: "capacity", threshold: "capacity falls to 60% of design", unit: "points of capacity" },
  storage_endurance_used: { title: "SSDs", reading: "endurance used", threshold: "100% of rated write endurance is used", unit: "points of endurance" },
} as const;

function wearHeadline(w: Wear) {
  if (w.status !== "complete") return "Not enough readings";
  if (w.median_months_to_threshold == null) return `Beyond ${w.horizon_months / 12} years`;
  return formatMonths(w.median_months_to_threshold);
}

function WearGauge({ wear: w }: { wear: Wear }) {
  const text = gaugeText[w.gauge];
  const segments = [
    { label: "Past threshold", count: w.past_threshold_devices, color: colors.bad },
    { label: `Within ${w.horizon_months / 12} years`, count: w.projected_devices, color: colors.warn },
    { label: `Beyond ${w.horizon_months / 12} years or not wearing`, count: w.beyond_horizon_devices, color: colors.good },
  ];
  return <section aria-labelledby={`wear-${w.gauge}`} className="grid content-start gap-3 rounded-lg border p-3" data-wear-gauge={w.gauge}>
    <div className="grid gap-0.5">
      <h3 id={`wear-${w.gauge}`} className="text-sm font-semibold">{text.title}</h3>
      <p className="text-xs text-muted-foreground">Typical time until {text.threshold}</p>
    </div>
    <p className="text-2xl font-semibold tabular-nums" data-wear-median>{wearHeadline(w)}</p>
    {w.measured_devices > 0 && <>
      <div className="flex h-2 overflow-hidden rounded-full bg-muted" role="img"
        aria-label={segments.map((s) => `${s.count} ${s.label.toLowerCase()}`).join(", ")}>
        {segments.map((s) => s.count > 0 && <div key={s.label} style={{ width: `${100 * s.count / w.measured_devices}%`, background: s.color }} />)}
      </div>
      <ul className="grid gap-1 text-xs">
        {segments.map((s) => <li key={s.label} className="flex items-center justify-between gap-3">
          <span className="flex items-center gap-1.5"><span className="size-2 rounded-full" style={{ background: s.color }} aria-hidden="true" />{s.label}</span>
          <span className="tabular-nums">{formatCount(s.count)}</span>
        </li>)}
      </ul>
    </>}
    <dl className="grid grid-cols-2 gap-x-3 gap-y-1 text-xs">
      <dt className="text-muted-foreground">Soonest</dt>
      <dd className="text-right tabular-nums">{w.soonest_months_to_threshold != null ? formatMonths(w.soonest_months_to_threshold) : "—"}</dd>
      <dt className="text-muted-foreground">Typical wear</dt>
      <dd className="text-right tabular-nums">{w.median_wear_per_month != null ? `${w.median_wear_per_month.toFixed(1)} a month` : "—"}</dd>
      <dt className="text-muted-foreground">Typical {text.reading} now</dt>
      <dd className="text-right tabular-nums">{w.median_reading != null ? `${w.median_reading.toFixed(0)}%` : "—"}</dd>
      <dt className="text-muted-foreground">Devices measured</dt>
      <dd className="text-right tabular-nums">{formatCount(w.measured_devices)} of {formatCount(w.reporting_devices)}</dd>
    </dl>
  </section>;
}

// How long batteries and SSDs last if each device keeps wearing as it did in
// the selected period.
export function ReplacementOutlook({ breakdown }: { breakdown: Breakdown }) {
  const wear = list(breakdown.wear);
  return <Card className="gap-2 py-3.5" data-replacement-outlook="true">
    <CardHeader>
      <CardTitle className="text-sm font-semibold">Replacement outlook</CardTitle>
      <CardDescription>If each device keeps the workload and wear rate it had in this period.</CardDescription>
    </CardHeader>
    <CardContent>
      {wear.length ? <div className="grid gap-3 @xl/main:grid-cols-2">
        {wear.map((w) => <WearGauge key={w.gauge} wear={w} />)}
      </div> : <p className="py-6 text-sm text-muted-foreground">No battery or SSD wear readings in this period.</p>}
    </CardContent>
    <CardFooter className="text-sm text-muted-foreground">
      Each device&apos;s rate is a straight line through its readings, which must be at least 14 days apart. It is an estimate, not a failure date.
      CPU, memory and cooling have no wear gauge; their causes above show load, not wear-out.
    </CardFooter>
  </Card>;
}

export type ReplacementRow = { name: string; breakdown: Breakdown };
const column = columnsFor<ReplacementRow>();
const gaugeOf = (row: ReplacementRow, gauge: Wear["gauge"]) => list(row.breakdown.wear).find((w) => w.gauge === gauge);
const sortMonths = (w?: Wear) => w?.status !== "complete" ? Number.MAX_VALUE : w.median_months_to_threshold ?? Number.MAX_VALUE / 2;

function gaugeCell(w?: Wear) {
  if (!w) return dash;
  return <span className="tabular-nums">{wearHeadline(w)}
    <span className="text-xs text-muted-foreground"> · {formatCount(w.measured_devices)} measured</span>
  </span>;
}

const replacementColumns = [
  column.accessor((row) => row.name, {
    id: "cohort", header: "Hardware", filterFn: "includesString", sortFn: "alphanumeric", enableHiding: false,
    cell: ({ getValue }) => <span className="font-medium">{getValue()}</span>,
  }),
  column.accessor((row) => list(row.breakdown.hardware)[0]?.category ?? "", {
    id: "part", header: "Fails most", sortFn: "alphanumeric",
    cell: ({ row }) => {
      const top = list(row.original.breakdown.hardware)[0];
      if (!top) return <span className="text-muted-foreground">No issues</span>;
      const cause = list(top.causes)[0];
      return <span>{categoryLabels[top.category] ?? humanize(top.category)}
        {cause && <span className="text-xs text-muted-foreground"> · {causeLabel(cause.cause)}</span>}</span>;
    },
  }),
  column.accessor((row) => sortMonths(gaugeOf(row, "battery_health")), {
    id: "battery", header: "Battery replacement", sortFn: "basic", cell: ({ row }) => gaugeCell(gaugeOf(row.original, "battery_health")),
  }),
  column.accessor((row) => sortMonths(gaugeOf(row, "storage_endurance_used")), {
    id: "ssd", header: "SSD replacement", sortFn: "basic", cell: ({ row }) => gaugeCell(gaugeOf(row.original, "storage_endurance_used")),
  }),
  column.accessor((row) => list(row.breakdown.wear).reduce((sum, w) => sum + w.past_threshold_devices, 0), {
    id: "past", header: "Due now", sortFn: "basic", sortDescFirst: true,
    cell: ({ getValue }) => getValue() ? <span className="tabular-nums font-medium" style={{ color: colors.bad }}>{formatCount(getValue())}</span>
      : <span className="tabular-nums text-muted-foreground">0</span>,
  }),
];
const replacementAlign = { past: "right" } as const;

export function ReplacementTable({ rows, label }: { rows: ReplacementRow[]; label: string }) {
  return <DataTable label={label} data={rows} columns={replacementColumns} getRowId={(row) => row.name}
    search={{ column: "cohort", placeholder: "Search hardware" }} align={replacementAlign}
    empty="No group has battery or SSD readings in this period." />;
}
