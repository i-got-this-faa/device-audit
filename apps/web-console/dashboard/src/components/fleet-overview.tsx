"use client";

import { Bar, BarChart, CartesianGrid, Cell, Label, LabelList, Pie, PieChart, XAxis, YAxis } from "recharts";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartLegend, ChartLegendContent, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import { DeviceTable } from "@/components/device-table";
import { SectionCards } from "@/components/section-cards";
import type { Snapshot } from "@/lib/dashboard";
import { formatCount, formatDuration, percent } from "@/lib/format";

const freshnessConfig = {
  count: { label: "Devices" },
  current: { label: "Current", color: "var(--status-good)" },
  stale: { label: "Stale", color: "var(--status-warn)" },
  offline: { label: "Offline", color: "var(--status-bad)" },
  "no-sample": { label: "No sample", color: "var(--chart-3)" },
  revoked: { label: "Revoked", color: "var(--status-revoked)" },
} satisfies ChartConfig;

const conditionConfig = {
  count: { label: "Devices" },
  critical: { label: "Critical", color: "var(--status-bad)" },
  degraded: { label: "Degraded", color: "var(--status-warn)" },
  healthy: { label: "Healthy", color: "var(--status-good)" },
  unknown: { label: "Unknown", color: "var(--chart-3)" },
  "not-reported": { label: "Not reported", color: "var(--muted-foreground)" },
} satisfies ChartConfig;

function FreshnessChart({ snapshot }: { snapshot: Snapshot }) {
  const data = snapshot.counts.filter(({ count }) => count > 0)
    .map(({ state, count }) => ({ state, count, fill: `var(--color-${state})` }));
  const current = snapshot.counts.find(({ state }) => state === "current")?.count ?? 0;
  return <Card className="flex flex-col">
    <CardHeader>
      <CardTitle>Fleet freshness</CardTitle>
      <CardDescription>Stale after {formatDuration(snapshot.staleSeconds)}, offline after {formatDuration(snapshot.offlineSeconds)} without a sample</CardDescription>
    </CardHeader>
    <CardContent className="flex-1 pb-0">
      <ChartContainer config={freshnessConfig} className="mx-auto aspect-square max-h-[250px]" aria-label="Fleet freshness distribution">
        <PieChart accessibilityLayer>
          <ChartTooltip cursor={false} content={<ChartTooltipContent nameKey="state" hideLabel />} />
          <Pie data={data} dataKey="count" nameKey="state" innerRadius={62} strokeWidth={5} isAnimationActive={false}>
            <Label content={({ viewBox }) => viewBox && "cx" in viewBox && "cy" in viewBox ? <text x={viewBox.cx} y={viewBox.cy} textAnchor="middle" dominantBaseline="middle">
              <tspan x={viewBox.cx} y={viewBox.cy} className="fill-foreground text-3xl font-semibold">{percent(current, snapshot.total)}%</tspan>
              <tspan x={viewBox.cx} y={(viewBox.cy ?? 0) + 24} className="fill-muted-foreground text-sm">current</tspan>
            </text> : null} />
          </Pie>
          <ChartLegend content={<ChartLegendContent nameKey="state" />} className="flex-wrap gap-2 *:basis-1/4 *:justify-center" />
        </PieChart>
      </ChartContainer>
    </CardContent>
    <CardFooter className="text-sm text-muted-foreground tabular-nums">
      {formatCount(current)} of {formatCount(snapshot.total)} devices reported within {formatDuration(snapshot.staleSeconds)}
    </CardFooter>
  </Card>;
}

function ConditionChart({ snapshot }: { snapshot: Snapshot }) {
  const { condition, total } = snapshot;
  const data = ([
    ["critical", condition.critical], ["degraded", condition.degraded], ["healthy", condition.healthy],
    ["unknown", condition.unknown], ["not-reported", condition.notReported],
  ] as const).map(([state, count]) => ({ state, label: conditionConfig[state].label, count, fill: `var(--color-${state})` }));
  return <Card className="flex flex-col">
    <CardHeader>
      <CardTitle>Component condition</CardTitle>
      <CardDescription>Worst reported component per device</CardDescription>
    </CardHeader>
    <CardContent className="flex-1">
      <ChartContainer config={conditionConfig} className="aspect-auto h-[250px] w-full" aria-label="Devices by component condition">
        <BarChart accessibilityLayer data={data} layout="vertical" margin={{ left: 0, right: 32 }}>
          <CartesianGrid horizontal={false} />
          <YAxis dataKey="label" type="category" tickLine={false} axisLine={false} width={92} tickMargin={8} />
          <XAxis type="number" dataKey="count" allowDecimals={false} hide />
          <ChartTooltip cursor={false} content={<ChartTooltipContent nameKey="state" hideLabel />} />
          <Bar dataKey="count" radius={5} isAnimationActive={false}>
            {data.map((row) => <Cell key={row.state} fill={row.fill} />)}
            <LabelList dataKey="count" position="right" offset={8} className="fill-foreground" fontSize={12} />
          </Bar>
        </BarChart>
      </ChartContainer>
    </CardContent>
    <CardFooter className="text-sm text-muted-foreground tabular-nums">
      {formatCount(total - condition.notReported)} of {formatCount(total)} devices reported component health
    </CardFooter>
  </Card>;
}

export function FleetOverview({ snapshot }: { snapshot: Snapshot }) {
  const count = (state: string) => snapshot.counts.find((item) => item.state === state)?.count ?? 0;
  const current = count("current");
  const stale = count("stale");
  const offline = count("offline");
  const { condition } = snapshot;
  return <div className="flex flex-col gap-4 py-4 md:gap-6 md:py-6">
    <SectionCards items={[
      {
        label: "Enrolled devices", value: formatCount(snapshot.total),
        summary: snapshot.fixtureCount > 0 ? `${formatCount(snapshot.fixtureCount)} reporting fixture telemetry` : "All reporting device telemetry",
        detail: snapshot.partial ? `Counts cover the first ${formatCount(snapshot.total)} devices` : "Active enrollments in this deployment",
      },
      {
        label: "Reporting current", value: `${percent(current, snapshot.total)}%`,
        summary: `${formatCount(current)} of ${formatCount(snapshot.total)} devices`,
        detail: `Sampled within the last ${formatDuration(snapshot.staleSeconds)}`,
      },
      {
        label: "Stale or offline", value: formatCount(stale + offline),
        summary: `${formatCount(stale)} stale, ${formatCount(offline)} offline`,
        detail: `Offline after ${formatDuration(snapshot.offlineSeconds)} without a sample`,
      },
      {
        label: "Critical or degraded", value: formatCount(condition.critical + condition.degraded),
        summary: `${formatCount(condition.critical)} critical, ${formatCount(condition.degraded)} degraded`,
        detail: `${formatCount(condition.notReported)} devices have not reported component health`,
      },
    ]} />
    <div className="grid grid-cols-1 gap-4 px-4 lg:px-6 @3xl/main:grid-cols-2">
      <FreshnessChart snapshot={snapshot} />
      <ConditionChart snapshot={snapshot} />
    </div>
    <div className="px-4 lg:px-6">
      <DeviceTable rows={snapshot.rows} counts={snapshot.counts} />
    </div>
  </div>;
}
