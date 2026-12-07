"use client";

import { useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, Cell, Label, LabelList, Pie, PieChart, XAxis, YAxis } from "recharts";
import { cn } from "cn";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import { DeviceTable } from "@/components/device-table";
import { SectionCards } from "@/components/section-cards";
import { StatusText, type Tone } from "@/components/status-text";
import type { DeviceRow, Freshness, Snapshot } from "@/lib/dashboard";
import { formatCount, formatDuration, percent } from "@/lib/format";

const freshnessConfig = {
  count: { label: "Devices" },
  current: { label: "Current", color: "var(--status-good)" },
  stale: { label: "Stale", color: "var(--status-warn)" },
  offline: { label: "Offline", color: "var(--status-bad)" },
  "no-sample": { label: "No sample", color: "var(--chart-3)" },
  revoked: { label: "Revoked", color: "var(--status-revoked)" },
} satisfies ChartConfig;

const freshnessSwatch: Record<Freshness, string> = {
  current: "bg-status-good",
  stale: "bg-status-warn",
  offline: "bg-status-bad",
  "no-sample": "bg-chart-3",
  revoked: "bg-status-revoked",
};

const conditionConfig = {
  count: { label: "Devices" },
  critical: { label: "Critical", color: "var(--status-bad)" },
  degraded: { label: "Degraded", color: "var(--status-warn)" },
  healthy: { label: "Healthy", color: "var(--status-good)" },
  unknown: { label: "Unknown", color: "var(--chart-3)" },
  "not-reported": { label: "Not reported", color: "var(--muted-foreground)" },
} satisfies ChartConfig;

function averageReading(rows: DeviceRow[], short: string) {
  let sum = 0;
  let count = 0;
  for (const row of rows) {
    const reading = row.readings.find((item) => item.short === short);
    if (!reading || reading.value == null) continue;
    const n = Number(reading.value);
    if (Number.isFinite(n)) {
      sum += n;
      count += 1;
    }
  }
  return count > 0 ? { avg: Math.round(sum / count), count } : undefined;
}

function utcClock(value: string) {
  const match = value.match(/T(\d{2}:\d{2}:\d{2})/);
  return match ? `${match[1]} UTC` : value.replace("T", " ").replace(/Z$/, "");
}

function FreshnessCard({ snapshot, activeView, onSelectView }: {
  snapshot: Snapshot;
  activeView: string;
  onSelectView: (view: string) => void;
}) {
  const data = snapshot.counts.filter(({ count }) => count > 0)
    .map(({ state, count }) => ({ state, count, fill: `var(--color-${state})` }));
  const current = snapshot.counts.find(({ state }) => state === "current")?.count ?? 0;
  const rows = snapshot.counts.filter(({ count, state }) => count > 0 || state === "current" || state === "stale" || state === "offline");

  return (
    <Card className="@container/card flex flex-col gap-2 py-3.5">
      <CardHeader className="items-center">
        <CardTitle className="text-sm font-semibold">Fleet freshness</CardTitle>
        {activeView !== "all" && (
          <CardAction>
            <Button type="button" variant="ghost" size="sm" className="h-6 px-2 text-xs" onClick={() => onSelectView("all")}>
              Show all
            </Button>
          </CardAction>
        )}
      </CardHeader>
      <CardContent className="flex flex-1 flex-col items-center gap-4 @md/card:flex-row">
        <ChartContainer
          config={freshnessConfig}
          className="aspect-square h-[164px] w-[164px] shrink-0"
          aria-label="Fleet freshness distribution"
        >
          <PieChart accessibilityLayer>
            <ChartTooltip cursor={false} content={<ChartTooltipContent nameKey="state" hideLabel />} />
            <Pie data={data} dataKey="count" nameKey="state" innerRadius="60%" outerRadius="88%" strokeWidth={3} isAnimationActive={false}>
              <Label position="center" content={({ viewBox }) => {
                if (!viewBox || !("x" in viewBox) || !("y" in viewBox)) return null;
                const { x = 0, y = 0, width = 0, height = 0 } = viewBox;
                const cx = x + width / 2;
                const cy = y + height / 2;
                return (
                  <text textAnchor="middle" dominantBaseline="central">
                    <tspan x={cx} y={cy - 8} className="fill-foreground text-2xl font-semibold tabular-nums">{percent(current, snapshot.total)}%</tspan>
                    <tspan x={cx} y={cy + 14} className="fill-muted-foreground text-xs">current</tspan>
                  </text>
                );
              }} />
            </Pie>
          </PieChart>
        </ChartContainer>
        <div className="grid w-full min-w-0 flex-1 gap-1.5">
          {rows.map(({ state, label, count }) => {
            const share = percent(count, snapshot.total);
            const selected = activeView === state;
            return (
              <button
                key={state}
                type="button"
                onClick={() => onSelectView(selected ? "all" : state)}
                aria-pressed={selected}
                className={cn(
                  "flex items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-left text-xs transition-colors hover:bg-muted/60 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-1 focus-visible:outline-ring",
                  selected && "bg-muted ring-1 ring-border"
                )}
              >
                <span className={cn("size-2 shrink-0 rounded-full", freshnessSwatch[state])} aria-hidden="true" />
                <span className="min-w-0 flex-1 truncate font-medium text-foreground">{label}</span>
                <span className="hidden h-1.5 w-16 shrink-0 overflow-hidden rounded-full bg-muted sm:block" aria-hidden="true">
                  <span className={cn("block h-full rounded-full", freshnessSwatch[state])} style={{ width: `${share}%` }} />
                </span>
                <span className="w-8 shrink-0 text-right font-mono font-medium tabular-nums">{formatCount(count)}</span>
                <span className="w-10 shrink-0 text-right text-muted-foreground tabular-nums">{share}%</span>
              </button>
            );
          })}
        </div>
      </CardContent>
    </Card>
  );
}

function ConditionCard({ snapshot }: { snapshot: Snapshot }) {
  const { condition, total } = snapshot;
  const reported = total - condition.notReported;
  const data = ([
    ["critical", condition.critical],
    ["degraded", condition.degraded],
    ["healthy", condition.healthy],
    ["unknown", condition.unknown],
    ["not-reported", condition.notReported],
  ] as const).map(([state, count]) => ({ state, label: conditionConfig[state].label, count, fill: `var(--color-${state})` }));

  return (
    <Card className="@container/card flex flex-col gap-2 py-3.5">
      <CardHeader className="items-center">
        <CardTitle className="text-sm font-semibold">Component condition</CardTitle>
        <CardAction className="text-xs text-muted-foreground tabular-nums">
          {formatCount(reported)} / {formatCount(total)} reported
        </CardAction>
      </CardHeader>
      <CardContent className="flex-1">
        <ChartContainer config={conditionConfig} className="aspect-auto h-[168px] w-full" aria-label="Devices by component condition">
          <BarChart accessibilityLayer data={data} layout="vertical" margin={{ left: 0, right: 32, top: 2, bottom: 2 }}>
            <CartesianGrid horizontal={false} strokeDasharray="3 3" />
            <YAxis dataKey="label" type="category" tickLine={false} axisLine={false} width={88} tickMargin={8} tick={{ fontSize: 12 }} />
            <XAxis type="number" dataKey="count" allowDecimals={false} hide />
            <ChartTooltip cursor={false} content={<ChartTooltipContent nameKey="state" hideLabel />} />
            <Bar dataKey="count" radius={4} barSize={16} isAnimationActive={false}>
              {data.map((row) => <Cell key={row.state} fill={row.fill} />)}
              <LabelList dataKey="count" position="right" offset={8} className="fill-foreground" fontSize={12} />
            </Bar>
          </BarChart>
        </ChartContainer>
      </CardContent>
    </Card>
  );
}

export function FleetOverview({ snapshot }: { snapshot: Snapshot }) {
  const [view, setView] = useState("all");
  const count = (state: Freshness) => snapshot.counts.find((item) => item.state === state)?.count ?? 0;
  const stale = count("stale");
  const offline = count("offline");
  const { condition } = snapshot;

  const { attentionCount, attentionParts, attentionTone, cpuAvg, memAvg, diskAvg } = useMemo(() => {
    const flagged = snapshot.rows.filter(
      (row) => row.freshness === "offline" || row.freshness === "stale" || row.condition === "critical" || row.condition === "degraded"
    ).length;
    const totalIssues = snapshot.attentionCount ?? (snapshot.partial ? Math.max(stale + offline, condition.critical + condition.degraded) : flagged);
    const parts = [
      offline > 0 ? `${formatCount(offline)} offline` : null,
      stale > 0 ? `${formatCount(stale)} stale` : null,
      condition.critical > 0 ? `${formatCount(condition.critical)} critical` : null,
      condition.degraded > 0 ? `${formatCount(condition.degraded)} degraded` : null,
    ].filter(Boolean);
    const tone: Tone = offline > 0 || condition.critical > 0 ? "bad" : stale > 0 || condition.degraded > 0 ? "warn" : "good";
    const avgFor = (short: string) => {
      const serverAvg = snapshot.averages?.find((item) => item.short === short);
      if (serverAvg) return { avg: serverAvg.avg, count: serverAvg.count };
      return averageReading(snapshot.rows, short);
    };
    return {
      attentionCount: totalIssues,
      attentionParts: parts,
      attentionTone: tone,
      cpuAvg: avgFor("CPU"),
      memAvg: avgFor("Mem"),
      diskAvg: avgFor("Disk"),
    };
  }, [snapshot, stale, offline, condition]);

  const utilSummary = [
    memAvg ? `${memAvg.avg}% mem` : null,
    diskAvg ? `${diskAvg.avg}% disk` : null,
  ].filter(Boolean).join(" · ");

  return (
    <div className="flex flex-col gap-4 py-4 md:gap-5 md:py-5">
      <SectionCards items={[
        {
          label: "Enrolled devices",
          value: formatCount(snapshot.total),
          badge: snapshot.partial ? "Partial count" : undefined,
          summary: snapshot.fixtureCount > 0 ? `${formatCount(snapshot.fixtureCount)} reporting fixture telemetry` : "All reporting device telemetry",
        },
        {
          label: "Attention needed",
          value: attentionCount > 0
            ? <StatusText tone={attentionTone}>{formatCount(attentionCount)}</StatusText>
            : <StatusText tone="good">0</StatusText>,
          summary: attentionParts.length > 0 ? attentionParts.join(" · ") : "No offline, stale, or degraded devices",
          onClick: offline > 0 ? () => setView(view === "offline" ? "all" : "offline") : stale > 0 ? () => setView(view === "stale" ? "all" : "stale") : undefined,
          active: (offline > 0 && view === "offline") || (offline === 0 && stale > 0 && view === "stale"),
        },
        {
          label: "Fleet CPU average",
          value: cpuAvg ? `${cpuAvg.avg}%` : "—",
          meter: cpuAvg ? { percent: cpuAvg.avg, tone: cpuAvg.avg >= 85 ? "bad" : cpuAvg.avg >= 65 ? "warn" : "default" } : undefined,
          summary: cpuAvg ? (utilSummary || `${formatCount(cpuAvg.count)} reporting`) : "No readings",
        },
        {
          label: "Audit snapshot",
          value: <span className="font-mono text-base font-semibold whitespace-nowrap">{utcClock(snapshot.evaluatedAt)}</span>,
          summary: `${formatDuration(snapshot.staleSeconds)} / ${formatDuration(snapshot.offlineSeconds)}`,
        },
      ]} />

      <div className="grid grid-cols-1 gap-4 px-4 lg:px-6 @3xl/main:grid-cols-2">
        <FreshnessCard snapshot={snapshot} activeView={view} onSelectView={setView} />
        <ConditionCard snapshot={snapshot} />
      </div>

      <div className="px-4 lg:px-6">
        <DeviceTable rows={snapshot.rows} counts={snapshot.counts} view={view} onViewChange={setView} />
      </div>
    </div>
  );
}
