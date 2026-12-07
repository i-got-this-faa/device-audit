"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { cn } from "cn";
import { columnsFor, DataTable } from "@/components/data-table";
import { StatusText, type Tone } from "@/components/status-text";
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
        <span className="hidden h-1.5 w-10 shrink-0 overflow-hidden rounded-full bg-muted sm:inline-block" aria-hidden="true">
          <span className={cn("block h-full rounded-full", barTone)} style={{ width: `${clamped}%` }} />
        </span>
        <span className="w-10 shrink-0 text-right font-mono text-[13px] tabular-nums">{value}{unit}</span>
      </span>
    );
  }
  return <span className="font-mono text-[13px] tabular-nums">{value}{unit}</span>;
}

const columns = [
  column.accessor("id", {
    header: "Device",
    filterFn: "includesString",
    sortFn: "alphanumeric",
    sortDescFirst: false,
    enableHiding: false,
    cell: ({ row }) => <span className="flex items-baseline gap-2">
      <Link className="device-id max-w-72 truncate font-mono text-[13px] font-medium hover:underline" title={row.original.id} href={row.original.url}>{row.original.id}</Link>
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

export function DeviceTable({ rows, counts, view: controlledView, onViewChange }: {
  rows: DeviceRow[];
  counts: { state: Freshness; count: number }[];
  view?: string;
  onViewChange?: (value: string) => void;
}) {
  const [internalView, setInternalView] = useState("all");
  const view = controlledView ?? internalView;
  const setView = onViewChange ?? setInternalView;
  const data = useMemo(() => view === "all" ? rows : rows.filter((row) => row.freshness === view), [rows, view]);
  return <DataTable label="Devices" data={data} columns={columns} getRowId={(row) => row.id}
    search={{ column: "id", placeholder: "Search devices" }}
    views={views.map(([value, label]) => ({ value, label, count: value === "all" ? undefined : counts.find((item) => item.state === value)?.count }))}
    view={view} onViewChange={setView}
    align={{ CPU: "right", Mem: "right", Disk: "right", Temp: "right" }}
    columnLabels={{ condition: "Condition", CPU: "CPU", Mem: "Memory", Disk: "Disk used", Temp: "Temp" }}
    empty="No devices in this view." />;
}
