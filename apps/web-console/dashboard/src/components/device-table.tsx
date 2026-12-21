"use client";

import { useMemo, useState } from "react";
import { DeviceLink } from "@/components/device-name";
import { cn } from "cn";
import { columnsFor, DataTable } from "@/components/data-table";
import { StatusText, type Tone } from "@/components/status-text";
import { Button } from "@/components/ui/button";
import type { DeviceRow, Freshness } from "@/lib/dashboard";
import { formatAge, formatCount } from "@/lib/format";

const column = columnsFor<DeviceRow>();

const conditionLabel: Record<DeviceRow["condition"], [string, Tone]> = {
  critical: ["Critical", "bad"], degraded: ["Degraded", "warn"], healthy: ["Reported wear within limits", "good"],
  unknown: ["No graded wear", "idle"], "not-reported": ["Not reported", "idle"],
};
const freshnessTone: Record<Freshness, Tone> = {
  current: "good", stale: "warn", offline: "bad", "no-sample": "idle", revoked: "revoked",
};
const readings = [["CPU", "CPU"], ["Mem", "Memory"], ["Disk", "Disk used"]] as const;

function ReadingCell({ value, unit }: { value: string | null | undefined; unit: string | undefined }) {
  if (value == null) {
    return <><span className="text-muted-foreground" aria-hidden="true">—</span><span className="sr-only">Unknown</span></>;
  }
  const numeric = Number(value);
  if (unit === "%" && Number.isFinite(numeric)) {
    const clamped = Math.max(0, Math.min(100, numeric));
    const barTone = clamped >= 90 ? "bg-status-bad" : clamped >= 75 ? "bg-status-warn" : "bg-chart-1/80";
    return (
      <span className="inline-flex items-center justify-end gap-2">
        <span className="hidden h-1.5 w-8 shrink-0 overflow-hidden rounded-full bg-muted @5xl/main:inline-block" aria-hidden="true">
          <span className={cn("block h-full rounded-full", barTone)} style={{ width: `${clamped}%` }} />
        </span>
        <span className="w-10 shrink-0 text-right font-mono text-[13px] tabular-nums">{value}{unit}</span>
      </span>
    );
  }
  return <span className="font-mono text-[13px] tabular-nums">{value}{unit}</span>;
}

const baseColumns = [
  column.accessor((row) => row.name || row.id, {
    id: "id",
    header: "Device",
    filterFn: "includesString",
    sortFn: "alphanumeric",
    sortDescFirst: false,
    enableHiding: false,
    cell: ({ row }) => <span className="flex items-baseline gap-2">
      <DeviceLink id={row.original.id} name={row.original.name} href={row.original.url} />
      {row.original.fixtureSource && <span className="rounded bg-muted px-1.5 py-0.5 text-[11px] font-medium text-muted-foreground">Fixture</span>}
    </span>,
  }),
  column.accessor("freshness", {
    header: "Status",
    enableSorting: false,
    enableHiding: false,
    cell: ({ row }) => <StatusText tone={freshnessTone[row.original.freshness]} className="device-status">{row.original.freshnessLabel}</StatusText>,
  }),
  column.accessor("condition", {
    header: "Condition",
    enableSorting: false,
    cell: ({ row }) => {
      if (row.original.freshness !== "current") return <span className="text-muted-foreground">{row.original.freshness === "no-sample" ? "Check agent" : "No current reading"}</span>;
      const [label, tone] = conditionLabel[row.original.condition];
      return tone === "idle" ? <span className="text-muted-foreground">{label}</span> : <StatusText tone={tone}>{label}</StatusText>;
    },
  }),
];

const signalColumn = column.accessor((row) => row.topSignal ?? "", {
  id: "signal",
  header: "Primary signal",
  enableSorting: false,
  cell: ({ row }) =>
    row.original.topSignal ? (
      <span className="text-xs font-medium text-foreground">{row.original.topSignal}</span>
    ) : (
      <span className="text-muted-foreground">—</span>
    ),
});

const batteryColumn = column.accessor((row) => row.batteryHealth ?? "", {
  id: "battery",
  header: "Battery",
  enableSorting: false,
  cell: ({ row }) =>
    row.original.batteryHealth ? (
      <span className="font-mono text-[13px] tabular-nums">{row.original.batteryHealth}</span>
    ) : (
      <span className="text-muted-foreground">—</span>
    ),
});

const ssdWearColumn = column.accessor((row) => row.ssdWear ?? "", {
  id: "ssdWear",
  header: "SSD wear",
  enableSorting: false,
  cell: ({ row }) =>
    row.original.ssdWear ? (
      <span className="font-mono text-[13px] tabular-nums">{row.original.ssdWear}</span>
    ) : (
      <span className="text-muted-foreground">—</span>
    ),
});

const tempColumn = column.display({
  id: "Temp",
  header: "Temp",
  cell: ({ row }) => {
    const reading = row.original.readings.find((item) => item.short === "Temp");
    return <ReadingCell value={reading?.value} unit={reading?.unit} />;
  },
});

const gpuColumn = column.display({
  id: "GPU",
  header: "GPU",
  cell: ({ row }) => {
    const reading = row.original.readings.find((item) => item.short === "GPU") ?? row.original.readings.find((item) => item.short === "GPUTemp");
    return <ReadingCell value={reading?.value} unit={reading?.unit} />;
  },
});

const tailColumns = [
  column.accessor((row) => row.hasSample && row.ageLabel !== "ahead of clock" ? row.ageSeconds : undefined, {
    id: "ageSeconds",
    header: "Last sample",
    sortFn: "basic",
    sortDescFirst: true,
    sortUndefined: "last",
    enableHiding: false,
    cell: ({ row }) => !row.original.hasSample ? <span className="text-muted-foreground">Never</span> :
      row.original.ageLabel === "ahead of clock" ? "Clock ahead" :
        <span className="tabular-nums" title={row.original.ageLabel}>{formatAge(row.original.ageSeconds)}</span>,
  }),
  ...readings.map(([short, label]) => column.display({
    id: short,
    header: label,
    cell: ({ row }) => {
      const reading = row.original.readings.find((item) => item.short === short);
      return <ReadingCell value={reading?.value} unit={reading?.unit} />;
    },
  })),
];

// "all" is the landing action queue: the server lists only devices that need
// action unless a view, signal or search asks for more.
const views: [string, string][] = [["all", "Needs action"], ["current", "Current"], ["stale", "Stale"], ["offline", "Offline"], ["no-sample", "No sample"]];

// matchesSubsystem reads the server's per-row classification. With any device
// flagged fleet-wide the filter lists the flagged rows, otherwise the rows that
// report the subsystem.
function matchesSubsystem(row: DeviceRow, subsystem: string, onlyFlagged: boolean): boolean {
  return (onlyFlagged ? row.flaggedSubsystems : row.reportingSubsystems).includes(subsystem);
}

export function DeviceTable({
  rows,
  counts,
  view: controlledView,
  onViewChange,
  activeSignal = "",
  activeSubsystem = "",
  subsystemFlagged = 0,
  search: controlledSearch,
  onSearchChange,
  serverSearch = false,
  serverFiltered = false,
  total,
  attention = 0,
  unjudged = 0,
  partial = false,
  moreRows = 0,
  onClearFilter,
}: {
  rows: DeviceRow[];
  counts: { state: Freshness; count: number }[];
  view?: string;
  onViewChange?: (value: string) => void;
  activeSignal?: string;
  activeSubsystem?: string;
  subsystemFlagged?: number;
  search?: string;
  onSearchChange?: (value: string) => void;
  serverSearch?: boolean;
  serverFiltered?: boolean;
  total?: number;
  attention?: number;
  unjudged?: number;
  partial?: boolean;
  moreRows?: number;
  onClearFilter?: () => void;
}) {
  const [internalView, setInternalView] = useState("all");
  const [internalSearch, setInternalSearch] = useState("");
  const view = controlledView ?? internalView;
  const setView = onViewChange ?? setInternalView;
  const search = controlledSearch ?? internalSearch;
  const setSearch = onSearchChange ?? setInternalSearch;
  const trimmedSearch = search.trim();
  const hasSignal = useMemo(() => rows.some((row) => Boolean(row.topSignal)), [rows]);
  const hasBattery = useMemo(() => rows.some((row) => Boolean(row.batteryHealth)), [rows]);
  const hasSSDWear = useMemo(() => rows.some((row) => Boolean(row.ssdWear)), [rows]);
  const hasTemp = useMemo(
    () => rows.some((row) => row.readings.some((item) => item.short === "Temp" && item.value != null)),
    [rows],
  );
  const hasGPU = useMemo(
    () => rows.some((row) => row.readings.some((item) => (item.short === "GPU" || item.short === "GPUTemp") && item.value != null)),
    [rows],
  );
  const columns = useMemo(
    () => [
      ...baseColumns,
      ...(hasSignal ? [signalColumn] : []),
      ...(hasBattery ? [batteryColumn] : []),
      ...(hasSSDWear ? [ssdWearColumn] : []),
      ...tailColumns,
      ...(hasTemp ? [tempColumn] : []),
      ...(hasGPU ? [gpuColumn] : []),
    ],
    [hasSignal, hasBattery, hasSSDWear, hasTemp, hasGPU],
  );
  const data = useMemo(() => {
    const searchLower = trimmedSearch.toLowerCase();
    const matches = (row: DeviceRow) => row.id.toLowerCase().includes(searchLower) || row.name?.includes(searchLower);
    if (serverFiltered) {
      if (!searchLower || serverSearch) return rows;
      return rows.filter(matches);
    }
    return rows.filter((row) => {
      if (view !== "all" && row.freshness !== view) return false;
      if (activeSignal && !row.activeSignals?.includes(activeSignal)) return false;
      if (activeSubsystem && !matchesSubsystem(row, activeSubsystem, subsystemFlagged > 0)) return false;
      if (searchLower && !matches(row)) return false;
      return true;
    });
  }, [rows, view, activeSignal, activeSubsystem, subsystemFlagged, trimmedSearch, serverFiltered, serverSearch]);
  const hasActiveFilter = Boolean(activeSignal || activeSubsystem);
  const anyFilter = hasActiveFilter || view !== "all" || Boolean(trimmedSearch);
  const fleetTotal = total ?? rows.length;
  const statusNote = useMemo(() => {
    if (anyFilter && partial) {
      return `Showing ${formatCount(data.length)} matching in the first ${formatCount(fleetTotal)} enrolled devices (partial scan)`;
    }
    if (anyFilter) {
      return `Showing ${formatCount(data.length)} matching of ${formatCount(fleetTotal)} enrolled devices`;
    }
    if (moreRows > 0) {
      return `Showing the worst ${formatCount(data.length)} of ${formatCount(attention)} needing action${partial ? " (partial scan)" : ""}`;
    }
    return undefined;
  }, [anyFilter, partial, data.length, fleetTotal, moreRows, attention]);
  // An empty queue says why, and never claims health it has not seen.
  const revoked = counts.find((item) => item.state === "revoked")?.count ?? 0;
  const active = fleetTotal - revoked;
  const empty = anyFilter ? "No devices in this view."
    : unjudged > 0 ? `No offline or flagged devices${partial ? ` in the first ${formatCount(fleetTotal)} enrolled devices` : ""}, but ${formatCount(unjudged)} of ${formatCount(active)} active devices${partial ? " checked" : ""} have not reported hardware condition yet.`
      : partial ? `Nothing needs action in the first ${formatCount(fleetTotal)} enrolled devices. Devices beyond them were not checked.`
        : active === 0 ? "No active devices: every enrolled device is revoked."
          : `All ${formatCount(active)} active devices are reporting. No flags in reported readings.`;
  const clear = (hasActiveFilter || Boolean(trimmedSearch)) && onClearFilter;
  return <DataTable label="Devices" data={data} columns={columns} getRowId={(row) => row.id} pageSize={20}
    search={{ column: "id", placeholder: "Search devices", value: search, onChange: setSearch, serverSide: true }}
    statusNote={statusNote}
    views={views.map(([value, label]) => ({ value, label, count: value === "all" ? undefined : counts.find((item) => item.state === value)?.count }))}
    view={view} onViewChange={setView}
    toolbar={clear ? (
      <Button type="button" variant="outline" size="sm" onClick={onClearFilter}>
        Clear filter
      </Button>
    ) : undefined}
    align={{ battery: "right", ssdWear: "right", CPU: "right", Mem: "right", Disk: "right", Temp: "right", GPU: "right" }}
    columnLabels={{ condition: "Condition", signal: "Primary signal", battery: "Battery", ssdWear: "SSD wear", CPU: "CPU", Mem: "Memory", Disk: "Disk used", Temp: "Temp", GPU: "GPU" }}
    empty={empty} />;
}
