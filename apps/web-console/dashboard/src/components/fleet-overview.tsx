"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { ArrowRightIcon } from "lucide-react";
import { cn } from "cn";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { DeviceTable } from "@/components/device-table";
import { SectionCards } from "@/components/section-cards";
import { StatusText, type Tone } from "@/components/status-text";
import type { DeviceRow, Freshness, SignalSummary, Snapshot, SubsystemSummary } from "@/lib/dashboard";
import { formatCount } from "@/lib/format";

function utcClock(value: string) {
  const match = value.match(/T(\d{2}:\d{2}:\d{2})/);
  return match ? `${match[1]} UTC` : value.replace("T", " ").replace(/Z$/, "");
}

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
  if (subsystems.length === 0) return null;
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
  const noSample = count("no-sample");
  const { condition } = snapshot;

  const blindSpots = condition.unknown + condition.notReported;
  const { attentionCount, attentionParts, attentionTone } = useMemo(() => {
    const flagged = snapshot.rows.filter(
      (row) => row.freshness === "offline" || row.freshness === "stale" || row.condition === "critical" || row.condition === "degraded"
    ).length;
    const totalIssues = snapshot.attentionCount ?? (snapshot.partial ? Math.max(stale + offline, condition.critical + condition.degraded) : flagged);
    const parts = [
      offline > 0 ? `${formatCount(offline)} offline` : null,
      noSample > 0 ? `${formatCount(noSample)} never reported` : null,
      stale > 0 ? `${formatCount(stale)} stale` : null,
      condition.critical > 0 ? `${formatCount(condition.critical)} critical` : null,
      condition.degraded > 0 ? `${formatCount(condition.degraded)} degraded` : null,
      (snapshot.operationalCount ?? 0) > 0 ? `${formatCount(snapshot.operationalCount ?? 0)} full disk, memory pressure or heat` : null,
    ].filter(Boolean);
    const tone: Tone = offline > 0 || condition.critical > 0 ? "bad" : stale > 0 || noSample > 0 || condition.degraded > 0 || (snapshot.operationalCount ?? 0) > 0 ? "warn" : "good";
    return { attentionCount: totalIssues, attentionParts: parts, attentionTone: tone };
  }, [snapshot, stale, offline, noSample, condition]);

  // The attention card opens the most urgent freshness view that has devices.
  const attentionView = offline > 0 ? "offline" : stale > 0 ? "stale" : noSample > 0 ? "no-sample" : undefined;
  const subsystems = snapshot.subsystems ?? [];

  return (
    <div className="flex min-w-0 flex-col gap-4 py-4 md:gap-5 md:py-5">
      <SectionCards items={[
        {
          label: "Enrolled devices",
          value: formatCount(snapshot.total),
          badge: snapshot.partial ? "Partial count" : undefined,
          summary: snapshot.fixtureCount > 0 ? `${formatCount(snapshot.fixtureCount)} reporting fixture telemetry` : `Checked ${utcClock(snapshot.evaluatedAt)}`,
        },
        {
          label: "Attention needed",
          value: attentionCount > 0
            ? <StatusText tone={attentionTone}>{formatCount(attentionCount)}</StatusText>
            : <StatusText tone="good">0</StatusText>,
          summary: attentionParts.length > 0 ? attentionParts.join(" · ") : "No offline, stale, or degraded devices",
          onClick: attentionView ? () => setView(view === attentionView ? "all" : attentionView) : undefined,
          active: attentionView !== undefined && view === attentionView,
        },
        ...(blindSpots > 0 ? [{
          label: "Not yet judged",
          value: <StatusText tone="idle">{formatCount(blindSpots)}</StatusText>,
          summary: "No hardware condition from these agents yet. Open a device to see why.",
        }] : []),
      ]} />

      <SubsystemStrip
        subsystems={subsystems.filter((sub) => sub.flagged > 0 || sub.key === activeSubsystem)}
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

      {snapshot.partial && <div className="px-4 lg:px-6">
        <Alert>
          <AlertTitle>Partial scan</AlertTitle>
          <AlertDescription>Counts and the list below cover the first {formatCount(snapshot.total)} enrolled devices. Devices beyond them are not counted or searched here. <Link className="underline underline-offset-4" href="/console/devices">Open Devices</Link> to find one.</AlertDescription>
        </Alert>
      </div>}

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
          attention={attentionCount}
          unjudged={blindSpots}
          partial={snapshot.partial}
          moreRows={snapshot.moreRows}
          onClearFilter={clearFilter}
        />
      </div>
    </div>
  );
}
