"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { ArrowRightIcon } from "lucide-react";
import { Bar, BarChart, CartesianGrid, Cell, Label, LabelList, Pie, PieChart, XAxis, YAxis } from "recharts";
import { cn } from "cn";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import { DeviceTable } from "@/components/device-table";
import { SectionCards } from "@/components/section-cards";
import { StatusText, type Tone } from "@/components/status-text";
import type { Freshness, SignalSummary, Snapshot, SubsystemSummary } from "@/lib/dashboard";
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

// subsystemStatus words a tile from the server's fleet-wide counts. CPU is
// graded only by thermal throttling and RAM only by OS-reported memory errors,
// so a fleet that reports neither reading says so instead of "healthy".
function subsystemStatus(sub: SubsystemSummary): [string, Tone] {
  if (sub.checked === 0 && sub.flagged === 0) return ["Not reported", "idle"];
  const tone: Tone = sub.critical > 0 ? "bad" : sub.flagged > 0 ? "warn" : "good";
  const n = formatCount(sub.flagged);
  switch (sub.key) {
    case "cpu":
      return [sub.flagged > 0 ? `${n} throttling` : "No throttling", tone];
    case "ram":
      return [sub.flagged > 0 ? `${n} with memory errors` : "No memory errors", tone];
    default:
      return [sub.flagged > 0 ? `${n} flagged` : "Healthy", tone];
  }
}

const signalDisplayLabel: Record<string, string> = {
  cpu_load: "High CPU utilization",
  acpi_temperature_c: "High system temperature",
  memory_pressure: "High memory utilization",
};

function SubsystemStrip({
  subsystems,
  total,
  activeSubsystem,
  onSelectSubsystem,
}: {
  subsystems: SubsystemSummary[];
  total: number;
  activeSubsystem: string;
  onSelectSubsystem: (key: string) => void;
}) {
  if (subsystems.length <= 1) return null;
  const cols =
    subsystems.length >= 7
      ? "grid-cols-2 @xl/main:grid-cols-4 @5xl/main:grid-cols-7"
      : subsystems.length === 6
        ? "grid-cols-2 @xl/main:grid-cols-3 @4xl/main:grid-cols-6"
        : subsystems.length === 5
          ? "grid-cols-2 @xl/main:grid-cols-3 @4xl/main:grid-cols-5"
          : subsystems.length === 4
            ? "grid-cols-2 @4xl/main:grid-cols-4"
            : "grid-cols-1 @xl/main:grid-cols-3";
  return (
    <div className="px-4 lg:px-6" data-dashboard-subsystems="true">
      <div className={cn("grid gap-px overflow-hidden rounded-xl border bg-border shadow-2xs", cols)}>
        {subsystems.map((sub) => {
          const [statusLabel, tone] = subsystemStatus(sub);
          const selected = activeSubsystem === sub.key;
          return (
            <button
              key={sub.key}
              type="button"
              onClick={() => onSelectSubsystem(selected ? "" : sub.key)}
              aria-pressed={selected}
              className={cn(
                "flex min-w-0 flex-col justify-between gap-1 bg-card/95 px-3 py-2.5 text-left backdrop-blur-[2px] transition-colors hover:bg-muted/60 focus-visible:z-10 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-1 focus-visible:outline-ring",
                selected && "bg-muted/85 ring-1 ring-inset ring-ring/50",
              )}
            >
              <div className="flex w-full items-center justify-between gap-1.5">
                <span className="truncate text-[11px] font-medium text-muted-foreground">{sub.label}</span>
                <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                  {formatCount(sub.reporting)}/{formatCount(total)}
                </span>
              </div>
              <div className="flex w-full flex-wrap items-baseline justify-between gap-x-1.5 gap-y-0.5">
                <span className="text-sm font-semibold tracking-tight tabular-nums">{sub.average ?? "—"}</span>
                <StatusText tone={tone} className="text-[11px]">
                  {statusLabel}
                </StatusText>
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
}

function ActiveSignalsCard({
  signals,
  total,
  activeSignal,
  onSelectSignal,
}: {
  signals: SignalSummary[];
  total: number;
  activeSignal: string;
  onSelectSignal: (signal: string) => void;
}) {
  if (!signals.length) return null;
  const maxDevices = Math.max(1, ...signals.map((s) => s.devices));

  return (
    <div className="px-4 lg:px-6">
      <Card className="@container/card flex flex-col gap-2 py-3.5" data-dashboard-signals="true">
        <CardHeader className="items-center">
          <CardTitle className="text-sm font-semibold">Active hardware failure signals</CardTitle>
          <CardAction className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
            <span className="hidden items-center gap-1.5 sm:inline-flex">
              <span className="size-2 rounded-full bg-status-bad" aria-hidden="true" />
              Critical
            </span>
            <span className="hidden items-center gap-1.5 sm:inline-flex">
              <span className="size-2 rounded-full bg-status-warn" aria-hidden="true" />
              Degraded
            </span>
            {activeSignal !== "" && (
              <Button type="button" variant="ghost" size="sm" className="h-6 px-2 text-xs" onClick={() => onSelectSignal("")}>
                Show all
              </Button>
            )}
            <Link href="/console/insights" className="inline-flex items-center gap-1 font-medium text-chart-1 hover:underline">
              Insights
              <ArrowRightIcon className="size-3.5" aria-hidden="true" />
            </Link>
          </CardAction>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 gap-1.5 @3xl/main:grid-cols-2 @3xl/main:gap-x-6">
            {signals.map((sig) => {
              const selected = activeSignal === sig.signal;
              const critWidth = (100 * sig.critical) / maxDevices;
              const degWidth = (100 * sig.degraded) / maxDevices;
              const detail = [
                sig.critical > 0 ? `${formatCount(sig.critical)} crit` : null,
                sig.degraded > 0 ? `${formatCount(sig.degraded)} deg` : null,
              ]
                .filter(Boolean)
                .join(" · ");
              return (
                <button
                  key={sig.signal}
                  type="button"
                  onClick={() => onSelectSignal(selected ? "" : sig.signal)}
                  aria-pressed={selected}
                  title={`${sig.tier}-Tier signal · ${formatCount(sig.devices)} of ${formatCount(total)} devices (${detail})`}
                  className={cn(
                    "flex items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-left text-xs transition-colors hover:bg-muted/60 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-1 focus-visible:outline-ring",
                    selected && "bg-muted ring-1 ring-border",
                  )}
                >
                  <span
                    className={cn(
                      "w-4 shrink-0 font-mono text-[11px] font-semibold",
                      sig.tier === "S" ? "text-foreground" : "text-muted-foreground",
                    )}
                  >
                    {sig.tier}
                  </span>
                  <span className="min-w-0 flex-1 truncate font-medium text-foreground">
                    {sig.label}
                  </span>
                  <span className="hidden h-1.5 w-24 shrink-0 overflow-hidden rounded-full bg-muted sm:flex" aria-hidden="true">
                    {sig.critical > 0 && <span className="h-full bg-status-bad" style={{ width: `${Math.max(4, critWidth)}%` }} />}
                    {sig.degraded > 0 && <span className="h-full bg-status-warn" style={{ width: `${Math.max(4, degWidth)}%` }} />}
                  </span>
                  <span className="w-16 shrink-0 text-right font-mono font-medium tabular-nums">
                    {formatCount(sig.devices)} {sig.devices === 1 ? "dev" : "devs"}
                  </span>
                </button>
              );
            })}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}

export function FleetOverview({
  snapshot,
  view: controlledView,
  onViewChange,
  activeSignal: controlledSignal,
  onSelectSignal,
  activeSubsystem: controlledSubsystem,
  onSelectSubsystem,
  search: controlledSearch,
  onSearchChange,
  serverSearchEnabled = false,
  onClearFilter,
}: {
  snapshot: Snapshot;
  view?: string;
  onViewChange?: (view: string) => void;
  activeSignal?: string;
  onSelectSignal?: (signal: string) => void;
  activeSubsystem?: string;
  onSelectSubsystem?: (subsystem: string) => void;
  search?: string;
  onSearchChange?: (search: string) => void;
  serverSearchEnabled?: boolean;
  onClearFilter?: () => void;
}) {
  const [internalView, setInternalView] = useState("all");
  const [internalSignal, setInternalSignal] = useState("");
  const [internalSubsystem, setInternalSubsystem] = useState("");
  const [internalSearch, setInternalSearch] = useState("");
  const view = controlledView ?? internalView;
  const setView = onViewChange ?? setInternalView;
  const activeSignal = controlledSignal ?? internalSignal;
  const activeSubsystem = controlledSubsystem ?? internalSubsystem;
  const search = controlledSearch ?? internalSearch;
  const setSearch = onSearchChange ?? setInternalSearch;
  const trimmedSearch = search.trim();
  const selectSignal = (sig: string) => {
    if (onSelectSignal) {
      onSelectSignal(sig);
    } else {
      setInternalSignal(sig);
      if (sig) setInternalSubsystem("");
    }
    if (sig) {
      document.getElementById("dashboard-devices")?.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  };
  const selectSubsystem = (sub: string) => {
    if (onSelectSubsystem) {
      onSelectSubsystem(sub);
    } else {
      setInternalSubsystem(sub);
      if (sub) setInternalSignal("");
    }
    if (sub) {
      document.getElementById("dashboard-devices")?.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  };
  const clearFilter = () => {
    if (onClearFilter) {
      onClearFilter();
    } else {
      setInternalSignal("");
      setInternalSubsystem("");
      setInternalSearch("");
    }
  };
  const expectedServerSearch = serverSearchEnabled ? trimmedSearch : "";
  const serverFiltered =
    Boolean(activeSignal || activeSubsystem || view !== "all" || expectedServerSearch) &&
    (snapshot.filter?.signal ?? "") === activeSignal &&
    (snapshot.filter?.subsystem ?? "") === activeSubsystem &&
    (snapshot.filter?.freshness ?? "all") === view &&
    (snapshot.filter?.search ?? "") === expectedServerSearch;
  const count = (state: Freshness) => snapshot.counts.find((item) => item.state === state)?.count ?? 0;
  const stale = count("stale");
  const offline = count("offline");
  const { condition } = snapshot;

  const { attentionCount, attentionParts, attentionTone, cpuAvg, memAvg, diskAvg } = useMemo(() => {
    const parts = [
      offline > 0 ? `${formatCount(offline)} offline` : null,
      stale > 0 ? `${formatCount(stale)} stale` : null,
      condition.critical > 0 ? `${formatCount(condition.critical)} critical` : null,
      condition.degraded > 0 ? `${formatCount(condition.degraded)} degraded` : null,
    ].filter(Boolean);
    const tone: Tone = offline > 0 || condition.critical > 0 ? "bad" : stale > 0 || condition.degraded > 0 ? "warn" : "good";
    // Fleet-wide server averages; the 12-row roster is never averaged.
    const avgFor = (short: string) => snapshot.averages?.find((item) => item.short === short);
    return {
      attentionCount: snapshot.attentionCount,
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

  const subsystems = snapshot.subsystems ?? [];

  return (
    <div className="flex min-w-0 flex-col gap-4 py-4 md:gap-5 md:py-5">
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
          meter: cpuAvg ? { percent: cpuAvg.avg, tone: "default" } : undefined,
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

      <SubsystemStrip
        subsystems={subsystems}
        total={snapshot.total}
        activeSubsystem={activeSubsystem}
        onSelectSubsystem={selectSubsystem}
      />

      {snapshot.signals && snapshot.signals.length > 0 && (
        <ActiveSignalsCard
          signals={snapshot.signals}
          total={snapshot.total}
          activeSignal={activeSignal}
          onSelectSignal={selectSignal}
        />
      )}

      <div id="dashboard-devices" className="px-4 lg:px-6">
        <DeviceTable
          rows={snapshot.rows}
          counts={snapshot.counts}
          view={view}
          onViewChange={setView}
          activeSignal={activeSignal}
          activeSubsystem={activeSubsystem}
          subsystemFlagged={subsystems.find((s) => s.key === activeSubsystem)?.flagged ?? 0}
          search={search}
          onSearchChange={setSearch}
          serverSearch={serverSearchEnabled && serverFiltered}
          serverFiltered={serverFiltered}
          total={snapshot.total}
          partial={snapshot.partial}
          moreRows={snapshot.moreRows}
          onClearFilter={clearFilter}
        />
      </div>
    </div>
  );
}
