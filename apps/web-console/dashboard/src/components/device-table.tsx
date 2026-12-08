"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { cn } from "cn";
import { columnsFor, DataTable } from "@/components/data-table";
import { StatusText, type Tone } from "@/components/status-text";
import { Button } from "@/components/ui/button";
import type { DeviceRow, Freshness } from "@/lib/dashboard";
import { formatAge } from "@/lib/format";

const column = columnsFor<DeviceRow>();

const conditionLabel: Record<DeviceRow["condition"], [string, Tone]> = {
  critical: ["Critical", "bad"], degraded: ["Degraded", "warn"], healthy: ["Healthy", "good"],
  unknown: ["Unknown", "idle"], "not-reported": ["Not reported", "idle"],
};
const freshnessTone: Record<Freshness, Tone> = {
  current: "good", stale: "warn", offline: "bad", "no-sample": "idle", revoked: "revoked",
};
const readings = [["CPU", "CPU"], ["Mem", "Memory"], ["Disk", "Disk used"], ["Temp", "Temp"]] as const;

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
  column.accessor("id", {
    header: "Device",
    filterFn: "includesString",
    sortFn: "alphanumeric",
    sortDescFirst: false,
    enableHiding: false,
    cell: ({ row }) => <span className="flex items-baseline gap-2">
      <Link className="device-id max-w-64 truncate font-mono text-[13px] font-medium hover:underline" title={row.original.id} href={row.original.url}>{row.original.id}</Link>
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

const views: [string, string][] = [["all", "All"], ["current", "Current"], ["stale", "Stale"], ["offline", "Offline"], ["no-sample", "No sample"]];

const storageSignals = new Set([
  "failure_predicted",
  "reallocated_sectors",
  "pending_sectors",
  "percentage_used",
  "available_spare",
  "media_errors",
  "uncorrectable_sectors",
  "critical_warning_flags",
  "warning_temperature_minutes",
  "critical_temperature_minutes",
  "error_log_entries",
]);

function readingNum(row: DeviceRow, short: string): number | undefined {
  const val = row.readings.find((item) => item.short === short)?.value;
  if (val == null) return undefined;
  const n = Number(val);
  return Number.isFinite(n) ? n : undefined;
}

function matchesSubsystem(row: DeviceRow, subsystem: string, onlyFlagged: boolean): boolean {
  const signals = row.activeSignals ?? [];
  switch (subsystem) {
    case "battery":
      return onlyFlagged ? signals.includes("battery_health") : Boolean(row.batteryHealth) || signals.includes("battery_health");
    case "storage":
      return onlyFlagged
        ? signals.some((s) => storageSignals.has(s))
        : Boolean(row.ssdWear) || signals.some((s) => storageSignals.has(s));
    case "disk": {
      const n = readingNum(row, "Disk");
      return onlyFlagged ? signals.includes("disk_used_percent") || (n !== undefined && n >= 85) : n !== undefined;
    }
    case "ram": {
      const n = readingNum(row, "Mem");
      return onlyFlagged ? signals.includes("memory_pressure") || (n !== undefined && n >= 90) : n !== undefined;
    }
    case "cpu": {
      const n = readingNum(row, "CPU");
      return onlyFlagged ? signals.includes("cpu_load") || (n !== undefined && n >= 85) : n !== undefined;
    }
    case "thermal": {
      const n = readingNum(row, "Temp");
      return onlyFlagged ? signals.includes("acpi_temperature_c") || (n !== undefined && n >= 85) : n !== undefined;
    }
    case "gpu": {
      const util = readingNum(row, "GPU");
      const temp = readingNum(row, "GPUTemp");
      return onlyFlagged
        ? signals.includes("gpu_temperature_c") || signals.includes("gpu_utilization") || (temp !== undefined && temp >= 85) || (util !== undefined && util >= 90)
        : util !== undefined || temp !== undefined;
    }
    default:
      return true;
  }
}

export function DeviceTable({
  rows,
  counts,
  view: controlledView,
  onViewChange,
  activeSignal = "",
  activeSubsystem = "",
  subsystemFlagged = 0,
  onClearFilter,
}: {
  rows: DeviceRow[];
  counts: { state: Freshness; count: number }[];
  view?: string;
  onViewChange?: (value: string) => void;
  activeSignal?: string;
  activeSubsystem?: string;
  subsystemFlagged?: number;
  onClearFilter?: () => void;
}) {
  const [internalView, setInternalView] = useState("all");
  const view = controlledView ?? internalView;
  const setView = onViewChange ?? setInternalView;
  const hasSignal = useMemo(() => rows.some((row) => Boolean(row.topSignal)), [rows]);
  const hasBattery = useMemo(() => rows.some((row) => Boolean(row.batteryHealth)), [rows]);
  const hasSSDWear = useMemo(() => rows.some((row) => Boolean(row.ssdWear)), [rows]);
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
      ...(hasGPU ? [gpuColumn] : []),
    ],
    [hasSignal, hasBattery, hasSSDWear, hasGPU],
  );
  const data = useMemo(
    () =>
      rows.filter((row) => {
        if (view !== "all" && row.freshness !== view) return false;
        if (activeSignal && !row.activeSignals?.includes(activeSignal)) return false;
        if (activeSubsystem && !matchesSubsystem(row, activeSubsystem, subsystemFlagged > 0)) return false;
        return true;
      }),
    [rows, view, activeSignal, activeSubsystem, subsystemFlagged],
  );
  const hasActiveFilter = Boolean(activeSignal || activeSubsystem);
  return <DataTable label="Devices" data={data} columns={columns} getRowId={(row) => row.id}
    search={{ column: "id", placeholder: "Search devices" }}
    views={views.map(([value, label]) => ({ value, label, count: value === "all" ? undefined : counts.find((item) => item.state === value)?.count }))}
    view={view} onViewChange={setView}
    toolbar={hasActiveFilter && onClearFilter ? (
      <Button type="button" variant="outline" size="sm" onClick={onClearFilter}>
        Clear filter
      </Button>
    ) : undefined}
    align={{ battery: "right", ssdWear: "right", CPU: "right", Mem: "right", Disk: "right", Temp: "right", GPU: "right" }}
    columnLabels={{ condition: "Condition", signal: "Primary signal", battery: "Battery", ssdWear: "SSD wear", CPU: "CPU", Mem: "Memory", Disk: "Disk used", Temp: "Temp", GPU: "GPU" }}
    empty="No devices in this view." />;
}
