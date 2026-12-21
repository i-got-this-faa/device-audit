"use client";

import { useEffect, useMemo, useState, type FormEvent } from "react";
import Link from "next/link";
import { DeviceLink } from "@/components/device-name";
import { ArrowRightIcon, ChevronLeftIcon, ChevronRightIcon, SlidersHorizontal } from "lucide-react";
import { Bar, BarChart, CartesianGrid, LabelList, XAxis, YAxis } from "recharts";
import { columnsFor, DataTable } from "@/components/data-table";
import { LinkTabs } from "@/components/link-tabs";
import { SectionCards } from "@/components/section-cards";
import { StatusText, toneOf, type Tone } from "@/components/status-text";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartLegend, ChartLegendContent, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { colors, FactList, monoClass, linkClass, Padded, Page, ReasonList, ReportState, TableSection } from "@/components/views/reports-kit";
import { formatCount, humanize, list, parsePercent, type List, type ScenarioLink } from "@/components/views/view-kit";
import { percent } from "@/lib/format";

export type InventoryComponentRow = { id: string; type: string; model?: string; missing_model: boolean };
export type FleetFilterOptions = { groups: List<string>; network_segments: List<string>; component_types: List<string> };
export type FleetMetadataSummary = {
  enrolled_devices_in_scope: number; inventoried_devices_in_scope: number; missing_inventory_devices: number;
  missing_group_devices: number; missing_network_segment_devices: number; components_without_model_count: number;
};
export type ComponentCohortDenominators = {
  enrolled_devices_in_scope: number; inventoried_devices_in_scope: number; eligible_devices_in_scope: number;
  missing_inventory_devices: number; missing_group_devices: number; missing_network_segment_devices: number;
  components_without_model_count: number;
  baseline_failure_reports_raw: number; baseline_failure_reports_deduplicated: number; baseline_duplicate_reports_removed: number;
  current_failure_reports_raw: number; current_failure_reports_deduplicated: number; current_duplicate_reports_removed: number;
  missing_component_metadata_reports: number; unmatched_component_reports: number; ambiguous_component_reports: number;
  missing_model_reports: number; failed_diagnostic_probes_excluded: number; unattributed_reasons?: List<string>;
};
export type FleetDiagnosticEvidenceRef = { reference_id: string; sha256: string; size_bytes: number };

export type FleetDeviceViewRow = {
  DeviceID: string; Name?: string; SigningKeyID: string; EnrolledAt: string; RevokedAt: string; HasSample: boolean;
  LastObservedAt: string; FixtureSource: boolean; HasInventory: boolean; InventoryRevision: number;
  InventoryObservedAt: string; GroupID: string; NetworkSegmentID: string; Components: List<InventoryComponentRow>;
  MissingModelCount: number; DiagnosticCount: number; LatestDiagnosticAt: string; LatestDiagnosticStatus: string;
  DeviceURL: string; DiagnosticsURL: string; LifecycleURL: string; FleetDeviceURL: string;
  FleetGroupURL: string; FleetSegmentURL: string;
};
export type FleetDiagnosticViewRow = {
  AssignmentID: string; DeviceID: string; DeviceName?: string; GroupID: string; NetworkSegmentID: string; ProbeID: string;
  ProbeLabel: string; ComponentID: string; Status: string; StatusLabel: string; ResultState: string;
  ResultReason: string; IssuedAt: string; TerminalAt: string; RawEvidenceCount: number;
  DeduplicatedEvidence: number; DuplicateEvidenceRemoved: number; Evidence: List<FleetDiagnosticEvidenceRef>;
  ManifestID: string; ManifestURL: string; DeviceURL: string; DiagnosticsURL: string; LifecycleURL: string;
};
export type FleetCohortEvidenceRow = {
  EvidenceID: string; DeviceID: string; ComponentID: string; Window: string; ObservedAt: string;
  SourceKind: string; SourceReference: string; EvidenceSHA256: string; DuplicateReportCount: number;
  AssignmentID: string; ManifestID: string; DeviceURL: string; DiagnosticsURL: string; LifecycleURL: string; ManifestURL: string;
};
export type FleetCohortViewRow = {
  CohortID: string; GroupBy: string; GroupID: string; NetworkSegmentID: string; ComponentType: string;
  ComponentModel: string; Status: string; Classification: string; InventoriedDevices: number;
  ComponentInstances: number; CurrentAffectedDevices: number; CurrentDeduplicatedFailures: number;
  CurrentDuplicateReportsRemoved: number; CurrentFailureRateText: string; BaselineInventoriedDevices: string;
  BaselineAffectedDevices: string; BaselineDeduplicatedFailures: string; BaselineDuplicateReportsRemoved: string;
  BaselineFailureRateText: string; ChangePercentagePointsText: string; Reasons: List<string>;
  Evidence: List<FleetCohortEvidenceRow>;
};
export type FleetBatchRecViewRow = {
  BatchID: string; CohortID: string; ComponentType: string; ComponentModel: string; GroupID: string;
  NetworkSegmentID: string; Status: string; Action: string; AffectedDeviceCount: number;
  CurrentFailureRateText: string; BaselineFailureRateText: string; ChangePointsText: string;
  CurrentFailureDays: number; BaselineFailureDays: number; CurrentCoverageText: string;
  BaselineCoverageText: string; Rationale: List<string>; Uncertainty: List<string>; EvidenceCount: number;
};

export type FleetData = {
  State: "ready" | "denied" | "error" | "not-configured" | "not-found" | "invalid" | string;
  CanAdmin: boolean; Scope: string; GroupID: string; NetworkSegmentID: string; DeviceID: string;
  ComponentType: string; GroupBy: string; WindowDays: number; Limit: number; After: string; DiagAfter: string;
  WindowStart: string; WindowEnd: string; BaselineStart: string; BaselineEnd: string;
  Filters: FleetFilterOptions; ScopeLinks: List<ScenarioLink>; GroupLinks: List<ScenarioLink>; SegmentLinks: List<ScenarioLink>;
  EmptyGroup: boolean; TotalMatching: number; Metadata: FleetMetadataSummary; Devices: List<FleetDeviceViewRow>;
  FirstPageURL: string; NextDevicesURL: string; PagedDevices: boolean;
  TotalDiagnostics: number; DiagRawEvidenceCount: number; DiagDedupEvidenceCount: number; DiagDuplicateRemovedCount: number;
  Diagnostics: List<FleetDiagnosticViewRow>; NextDiagnosticsURL: string; PagedDiagnostics: boolean;
  CohortsDenied: boolean; CohortsNotice: string; CohortStatus: string; CohortDenominators: ComponentCohortDenominators;
  CohortReasons: List<string>; Cohorts: List<FleetCohortViewRow>; BatchStatus: string; BatchPolicyVersion: string;
  BatchReasons: List<string>; BatchRecommendations: List<FleetBatchRecViewRow>;
};

// ---------- Filters (rendered by the shared page header) ----------

function Field({ id, label, children }: { id: string; label: string; children: React.ReactNode }) {
  return <div className="grid gap-2"><Label htmlFor={id}>{label}</Label>{children}</div>;
}

function pushFleetQuery(href: string) {
  const next = new URL(href, window.location.href);
  if (next.href !== window.location.href) window.history.pushState(null, "", next);
}

export function FleetFilters({ fleet }: { fleet: FleetData }) {
  const [open, setOpen] = useState(false);
  if (fleet.State !== "ready") return null;
  const options = fleet.Filters ?? { groups: [], network_segments: [], component_types: [] };

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const params = new URLSearchParams();
    for (const [name, value] of new FormData(event.currentTarget)) {
      if (typeof value === "string" && value.trim()) params.append(name, value.trim());
    }
    setOpen(false);
    const query = params.toString();
    pushFleetQuery(query ? `/console/fleet?${query}` : "/console/fleet");
  }

  const formKey = [
    fleet.Scope,
    fleet.GroupID,
    fleet.NetworkSegmentID,
    fleet.DeviceID,
    fleet.ComponentType,
    fleet.GroupBy,
    fleet.WindowDays,
    fleet.Limit,
  ].join("|");

  return <Sheet open={open} onOpenChange={setOpen}>
    <SheetTrigger asChild>
      <Button variant="outline" size="sm" aria-label="Filters"><SlidersHorizontal aria-hidden="true" />Filters</Button>
    </SheetTrigger>
    <SheetContent className="w-[min(100%,28rem)] overflow-y-auto data-[side=right]:sm:max-w-md">
      <SheetHeader>
        <SheetTitle>Filters</SheetTitle>
        <SheetDescription>Scope, cohort aggregation and trend window for the fleet view.</SheetDescription>
      </SheetHeader>
      <form key={formKey} method="get" action="/console/fleet" onSubmit={submit} className="flex flex-1 flex-col gap-4" data-fleet-filter-form="true">
        <div className="grid gap-4 px-4">
          <Field id="fleet-scope" label="Hierarchy scope">
            <NativeSelect id="fleet-scope" name="scope" className="w-full" defaultValue={fleet.Scope}>
              <NativeSelectOption value="enterprise">Enterprise (group/segment IDs below still narrow results)</NativeSelectOption>
              <NativeSelectOption value="group">Device group</NativeSelectOption>
              <NativeSelectOption value="network_segment">Network segment</NativeSelectOption>
              <NativeSelectOption value="device">Single device</NativeSelectOption>
            </NativeSelect>
          </Field>
          <Field id="fleet-group-id" label="Group ID">
            <Input id="fleet-group-id" name="group_id" list="fleet-groups-list" defaultValue={fleet.GroupID} placeholder="e.g. group:west" autoComplete="off" />
            <datalist id="fleet-groups-list">{list(options.groups).map((value) => <option key={value} value={value} />)}</datalist>
          </Field>
          <Field id="fleet-segment-id" label="Network segment ID">
            <Input id="fleet-segment-id" name="network_segment_id" list="fleet-segments-list" defaultValue={fleet.NetworkSegmentID} placeholder="e.g. seg:rack-a" autoComplete="off" />
            <datalist id="fleet-segments-list">{list(options.network_segments).map((value) => <option key={value} value={value} />)}</datalist>
          </Field>
          <Field id="fleet-device-id" label="Device ID (for device scope)">
            <Input id="fleet-device-id" name="device_id" defaultValue={fleet.DeviceID} placeholder="e.g. endpoint:browser-a" autoComplete="off" />
          </Field>
          <Field id="fleet-component-type" label="Component type filter">
            <Input id="fleet-component-type" name="component_type" list="fleet-components-list" defaultValue={fleet.ComponentType} placeholder="e.g. storage" autoComplete="off" />
            <datalist id="fleet-components-list">{list(options.component_types).map((value) => <option key={value} value={value} />)}</datalist>
          </Field>
          <Field id="fleet-group-by" label="Cohort aggregation">
            <NativeSelect id="fleet-group-by" name="group_by" className="w-full" defaultValue={fleet.GroupBy}>
              <NativeSelectOption value="component">By component model</NativeSelectOption>
              <NativeSelectOption value="group_and_component">By group and component</NativeSelectOption>
              <NativeSelectOption value="segment_and_component">By segment and component</NativeSelectOption>
            </NativeSelect>
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field id="fleet-window-days" label="Trend window (days, 1-90)">
              <Input id="fleet-window-days" name="window_days" type="number" min={1} max={90} defaultValue={fleet.WindowDays} />
            </Field>
            <Field id="fleet-limit" label="Page size (1-100)">
              <Input id="fleet-limit" name="limit" type="number" min={1} max={100} defaultValue={fleet.Limit} />
            </Field>
          </div>
        </div>
        <SheetFooter className="flex-row">
          <Button type="submit">Apply filters</Button>
          <Button asChild variant="ghost"><Link href="/console/fleet" prefetch={false} onNavigate={(event) => {
            event.preventDefault();
            setOpen(false);
            pushFleetQuery("/console/fleet");
          }}>Reset filters</Link></Button>
        </SheetFooter>
      </form>
    </SheetContent>
  </Sheet>;
}

// ---------- Charts ----------

const rateConfig = {
  current: { label: "Current window", color: colors.primary },
  baseline: { label: "Baseline window", color: colors.muted },
} satisfies ChartConfig;

function cohortName(cohort: FleetCohortViewRow) {
  const scope = cohort.GroupID || cohort.NetworkSegmentID;
  return `${cohort.ComponentType} · ${cohort.ComponentModel}${scope ? ` (${scope})` : ""}`;
}

// Current vs baseline failure incidence per cohort. A window whose rate the
// server reports as insufficient evidence is left without a bar.
function CohortRateChart({ fleet, cohorts }: { fleet: FleetData; cohorts: FleetCohortViewRow[] }) {
  const rows = cohorts.map((cohort) => ({
    name: cohortName(cohort),
    current: parsePercent(cohort.CurrentFailureRateText) ?? null,
    baseline: parsePercent(cohort.BaselineFailureRateText) ?? null,
  })).filter((row) => row.current !== null || row.baseline !== null).slice(0, 12);
  if (!rows.length) return null;
  const format = (value: unknown) => typeof value === "number" ? `${value.toFixed(2)}%` : "";
  return <Card className="gap-2 py-3.5">
    <CardHeader>
      <CardTitle className="text-sm font-semibold">Failure incidence by cohort</CardTitle>
    </CardHeader>
    <CardContent>
      <ChartContainer config={rateConfig} className="aspect-auto w-full" style={{ height: 64 + rows.length * 44 }} aria-label="Failure incidence by cohort, current and baseline windows">
        <BarChart accessibilityLayer data={rows} layout="vertical" margin={{ left: 0, right: 56 }} barGap={2}>
          <CartesianGrid horizontal={false} />
          <YAxis dataKey="name" type="category" tickLine={false} axisLine={false} width={168} tick={{ fontSize: 11 }} />
          <XAxis type="number" tickLine={false} axisLine={false} height={20} unit="%" domain={[0, "auto"]} />
          <ChartTooltip content={<ChartTooltipContent formatter={(value, name) => <span>{rateConfig[name as keyof typeof rateConfig]?.label}: {format(value)}</span>} />} />
          <ChartLegend content={<ChartLegendContent />} />
          <Bar dataKey="current" fill="var(--color-current)" radius={3} barSize={12} isAnimationActive={false}>
            <LabelList dataKey="current" position="right" formatter={format} fill="var(--muted-foreground)" fontSize={11} />
          </Bar>
          <Bar dataKey="baseline" fill="var(--color-baseline)" radius={3} barSize={12} isAnimationActive={false}>
            <LabelList dataKey="baseline" position="right" formatter={format} fill="var(--muted-foreground)" fontSize={11} />
          </Bar>
        </BarChart>
      </ChartContainer>
    </CardContent>
    <CardFooter className="text-sm text-muted-foreground">
      {cohorts.length > rows.length
        ? `${formatCount(cohorts.length - rows.length)} cohort(s) omitted: no rate in either window, or beyond the first 12.`
        : `Current ${fleet.WindowStart} to ${fleet.WindowEnd}; baseline ${fleet.BaselineStart} to ${fleet.BaselineEnd} (UTC).`}
    </CardFooter>
  </Card>;
}

const dedupConfig = {
  unique: { label: "Unique failures counted", color: colors.primary },
  removed: { label: "Duplicate reports removed", color: colors.warn },
} satisfies ChartConfig;

// Raw failure reports split into what was counted and what deduplication removed.
function DedupChart({ fleet }: { fleet: FleetData }) {
  const d = fleet.CohortDenominators;
  if (!d || d.current_failure_reports_raw + d.baseline_failure_reports_raw === 0) return null;
  const rows = [
    { window: "Current", unique: d.current_failure_reports_deduplicated, removed: d.current_duplicate_reports_removed, raw: d.current_failure_reports_raw },
    { window: "Baseline", unique: d.baseline_failure_reports_deduplicated, removed: d.baseline_duplicate_reports_removed, raw: d.baseline_failure_reports_raw },
  ];
  return <Card className="gap-2 py-3.5">
    <CardHeader>
      <CardTitle className="text-sm font-semibold">Failure report deduplication</CardTitle>
    </CardHeader>
    <CardContent>
      <ChartContainer config={dedupConfig} className="aspect-auto h-[170px] w-full" aria-label="Failure reports, unique and duplicates removed, per window">
        <BarChart accessibilityLayer data={rows} layout="vertical" margin={{ left: 0, right: 48 }}>
          <CartesianGrid horizontal={false} />
          <YAxis dataKey="window" type="category" tickLine={false} axisLine={false} width={72} />
          <XAxis type="number" allowDecimals={false} tickLine={false} axisLine={false} height={20} />
          <ChartTooltip content={<ChartTooltipContent />} />
          <ChartLegend content={<ChartLegendContent />} />
          <Bar dataKey="unique" stackId="raw" fill="var(--color-unique)" barSize={18} isAnimationActive={false} />
          <Bar dataKey="removed" stackId="raw" fill="var(--color-removed)" radius={[0, 3, 3, 0]} barSize={18} isAnimationActive={false}>
            <LabelList dataKey="raw" position="right" formatter={(value) => typeof value === "number" ? `${formatCount(value)} raw` : value} fill="var(--muted-foreground)" fontSize={11} />
          </Bar>
        </BarChart>
      </ChartContainer>
      <ul className="sr-only">{rows.map((row) => <li key={row.window}>{row.window}: {row.raw} raw, {row.unique} unique, {row.removed} removed</li>)}</ul>
    </CardContent>
  </Card>;
}

// ---------- Overview ----------

export function FleetScopeTabs({ fleet }: { fleet: FleetData }) {
  const tabs = [
    ...list(fleet.ScopeLinks).map((link) => ({ href: link.URL, label: link.Label, current: link.Selected, group: "scope" })),
    ...list(fleet.GroupLinks).map((link) => ({ href: link.URL, label: `Group: ${link.Label}`, current: link.Selected, group: "group" })),
    ...list(fleet.SegmentLinks).map((link) => ({ href: link.URL, label: `Segment: ${link.Label}`, current: link.Selected, group: "segment" })),
    ...(fleet.Scope === "device" && fleet.DeviceID ? [{
      href: `/console/fleet?scope=device&device_id=${encodeURIComponent(fleet.DeviceID)}`, label: `Device: ${list(fleet.Devices).find((d) => d.DeviceID === fleet.DeviceID)?.Name || fleet.DeviceID}`, current: true, group: "device",
    }] : []),
  ];
  if (!tabs.length) return null;
  return <LinkTabs label="Fleet hierarchy scope" variant="pills" className="max-h-24 overflow-y-auto py-0.5" tabs={tabs} onNavigate={pushFleetQuery} />;
}

function Overview({ fleet }: { fleet: FleetData }) {
  const m = fleet.Metadata;
  const enrolled = m.enrolled_devices_in_scope;
  const grouped = enrolled - m.missing_group_devices;
  const segmented = enrolled - m.missing_network_segment_devices;
  const invPct = percent(m.inventoried_devices_in_scope, enrolled);
  const groupPct = percent(grouped, enrolled);
  const segPct = percent(segmented, enrolled);
  return <>
    <SectionCards items={[
      {
        label: "Devices in scope",
        value: <span data-fleet-total-matching>{formatCount(fleet.TotalMatching)}</span>,
        summary: <>{formatCount(enrolled)} enrolled · <span data-missing-model>{formatCount(m.components_without_model_count)}</span> missing model</>,
      },
      {
        label: "Durable inventory",
        value: `${invPct}%`,
        meter: { percent: invPct, tone: m.missing_inventory_devices > 0 ? "warn" : "good" },
        summary: <span data-missing-inventory>{formatCount(m.missing_inventory_devices)} missing inventory</span>,
      },
      {
        label: "Group attribution",
        value: `${groupPct}%`,
        meter: { percent: groupPct, tone: m.missing_group_devices > 0 ? "warn" : "good" },
        summary: <span data-missing-group>{formatCount(m.missing_group_devices)} without a group</span>,
      },
      {
        label: "Segment attribution",
        value: `${segPct}%`,
        meter: { percent: segPct, tone: m.missing_network_segment_devices > 0 ? "warn" : "good" },
        summary: <span data-missing-segment>{formatCount(m.missing_network_segment_devices)} without a segment</span>,
      },
    ]} />
  </>;
}

// ---------- Devices ----------

const deviceColumn = columnsFor<FleetDeviceViewRow>();
const diagnosticTone = (status: string) => status === "succeeded" ? "good" : status === "failed" ? "bad" : "idle";

function ComponentsSheet({ device }: { device: FleetDeviceViewRow }) {
  const components = list(device.Components);
  if (!components.length) return <span className="text-muted-foreground">None</span>;
  return <Sheet>
    <SheetTrigger asChild><Button variant="link" size="sm" className="h-auto p-0 tabular-nums">{components.length} components</Button></SheetTrigger>
    <SheetContent className="overflow-y-auto data-[side=right]:sm:max-w-md">
      <SheetHeader>
        <SheetTitle className={monoClass}>{device.Name || device.DeviceID}</SheetTitle>
        <SheetDescription>{device.Name && <span className={`${monoClass} block`}>{device.DeviceID}</span>}Inventory revision {device.InventoryRevision}, observed {device.InventoryObservedAt}</SheetDescription>
      </SheetHeader>
      <div className="px-4 pb-6">
        <FactList className="grid-cols-1" items={components.map((component): [string, React.ReactNode, boolean] => [
          component.type || "component",
          <>{component.id}{component.missing_model ? <span className="font-sans text-muted-foreground"> · model missing</span> : component.model ? ` · ${component.model}` : ""}</>,
          true,
        ])} />
      </div>
    </SheetContent>
  </Sheet>;
}

const deviceColumns = (canAdmin: boolean) => [
  deviceColumn.accessor((row) => [row.Name, row.DeviceID].filter(Boolean).join(" "), {
    id: "DeviceID",
    header: "Device", filterFn: "includesString", sortFn: "alphanumeric", enableHiding: false,
    cell: ({ row }) => {
      const device = row.original;
      return <span className="flex items-baseline gap-2" data-device={device.DeviceID}>
        <DeviceLink id={device.DeviceID} name={device.Name} href={device.DeviceURL} />
        {device.RevokedAt && <StatusText tone="revoked" className="text-xs">Revoked</StatusText>}
        {device.FixtureSource && <span className="text-xs text-muted-foreground">Fixture</span>}
        <Link className={`text-xs ${linkClass}`} href={device.FleetDeviceURL}>Scope</Link>
      </span>;
    },
  }),
  deviceColumn.accessor("GroupID", {
    header: "Group", enableSorting: false,
    cell: ({ row }) => row.original.GroupID ? <Link className={linkClass} href={row.original.FleetGroupURL}>{row.original.GroupID}</Link> : <span className="text-muted-foreground">Unassigned</span>,
  }),
  deviceColumn.accessor("NetworkSegmentID", {
    header: "Network segment", enableSorting: false,
    cell: ({ row }) => row.original.NetworkSegmentID ? <Link className={linkClass} href={row.original.FleetSegmentURL}>{row.original.NetworkSegmentID}</Link> : <span className="text-muted-foreground">Unassigned</span>,
  }),
  deviceColumn.accessor("InventoryRevision", {
    id: "inventory", header: "Inventory", enableSorting: false,
    cell: ({ row }) => row.original.HasInventory ? <span className="tabular-nums">
      Revision {row.original.InventoryRevision}{row.original.MissingModelCount > 0 && <span className="text-muted-foreground">, {row.original.MissingModelCount} missing model</span>}
    </span> : <span className="text-muted-foreground">None recorded</span>,
  }),
  deviceColumn.display({ id: "components", header: "Components", cell: ({ row }) => <ComponentsSheet device={row.original} /> }),
  deviceColumn.accessor("DiagnosticCount", {
    id: "diagnostics", header: "Diagnostics", sortFn: "basic", sortDescFirst: true,
    cell: ({ row }) => {
      const device = row.original;
      return <span className="flex flex-wrap items-baseline gap-x-2">
        <Link className={`${linkClass} tabular-nums`} href={device.DiagnosticsURL}>{formatCount(device.DiagnosticCount)} recorded</Link>
        {device.LatestDiagnosticAt && <span className="text-xs text-muted-foreground"><StatusText tone={diagnosticTone(device.LatestDiagnosticStatus)}>{device.LatestDiagnosticStatus}</StatusText> <time>{device.LatestDiagnosticAt}</time></span>}
        {canAdmin && <Link className={`text-xs ${linkClass}`} href={device.LifecycleURL}>Lifecycle</Link>}
      </span>;
    },
  }),
];

function Devices({ fleet }: { fleet: FleetData }) {
  const devices = list(fleet.Devices);
  if (fleet.EmptyGroup) {
    return <div data-empty-group="true"><ReportState title="No enrolled devices match this group or segment" label="Empty group" state="idle"
      action={{ href: "/console/fleet", label: "Return to enterprise view" }}>
      The selected filter resolved to zero enrolled devices, so the full fleet is not shown instead.
    </ReportState></div>;
  }
  if (!devices.length) return <ReportState title="No further devices on this page" action={{ href: fleet.FirstPageURL || "/console/fleet", label: "Return to first page" }} />;
  return <Padded className="grid grid-cols-1 gap-3">
    <div data-fleet-devices-list>
      <DataTable label="Hierarchy devices" data={devices} columns={deviceColumns(fleet.CanAdmin)} getRowId={(row) => row.DeviceID}
        search={{ column: "DeviceID", placeholder: "Search devices" }} empty="No devices in this scope."
        columnLabels={{ inventory: "Inventory", components: "Components", diagnostics: "Diagnostics", GroupID: "Group", NetworkSegmentID: "Network segment" }} />
    </div>
    {fleet.NextDevicesURL && <div><Button asChild size="sm" variant="outline"><Link href={fleet.NextDevicesURL} data-next-devices-page>Next devices page</Link></Button></div>}
  </Padded>;
}

// ---------- Components ----------

const cohortColumn = columnsFor<FleetCohortViewRow>();
const batchColumn = columnsFor<FleetBatchRecViewRow>();
const cohortTone = (status: string): Tone => status === "complete" ? "good" : "warn";

function CohortEvidenceSheet({ cohort }: { cohort: FleetCohortViewRow }) {
  const evidence = list(cohort.Evidence);
  if (!evidence.length) return <span className="text-muted-foreground">None</span>;
  return <Sheet>
    <SheetTrigger asChild><Button variant="link" size="sm" className="h-auto p-0 tabular-nums">{evidence.length} linked</Button></SheetTrigger>
    <SheetContent className="overflow-y-auto data-[side=right]:sm:max-w-lg">
      <SheetHeader>
        <SheetTitle>{cohort.ComponentType} · {cohort.ComponentModel}</SheetTitle>
        <SheetDescription>Deduplicated evidence behind this cohort</SheetDescription>
      </SheetHeader>
      <div className="grid gap-4 px-4 pb-6">
        {evidence.map((item) => <div key={item.EvidenceID} className="grid gap-2">
          <FactList className="grid-cols-1" items={[
            ["Evidence", item.EvidenceID, true],
            ["Window and source", `${item.Window}, ${item.SourceKind}`],
            ["Source reference", item.SourceReference, true],
            ["SHA-256", item.EvidenceSHA256, true],
            ["Duplicates merged", formatCount(item.DuplicateReportCount)],
          ]} />
          <span className="flex flex-wrap gap-x-3 text-sm">
            <Link className={linkClass} href={item.DeviceURL}>{item.DeviceID}</Link>
            <Link className={linkClass} href={item.DiagnosticsURL}>Diagnostics</Link>
            <Link className={linkClass} href={item.LifecycleURL}>Lifecycle</Link>
            {item.ManifestURL && <Link className={linkClass} href={item.ManifestURL}>Manifest {item.ManifestID}</Link>}
          </span>
        </div>)}
      </div>
    </SheetContent>
  </Sheet>;
}

const cohortColumns = [
  cohortColumn.accessor((row) => `${row.ComponentType} ${row.ComponentModel} ${row.GroupID} ${row.NetworkSegmentID}`, {
    id: "cohort", header: "Cohort", filterFn: "includesString", sortFn: "alphanumeric", enableHiding: false,
    cell: ({ row }) => <span className="grid" data-cohort-id={row.original.CohortID}>
      <span className="font-medium">{row.original.ComponentType} · {row.original.ComponentModel}</span>
      {(row.original.GroupID || row.original.NetworkSegmentID) && <span className="text-xs text-muted-foreground">{[row.original.GroupID, row.original.NetworkSegmentID].filter(Boolean).join(" · ")}</span>}
    </span>,
  }),
  cohortColumn.accessor("Status", {
    header: "Status", enableSorting: false,
    cell: ({ row }) => <StatusText tone={cohortTone(row.original.Status)}>{humanize(row.original.Status)}</StatusText>,
  }),
  cohortColumn.accessor("Classification", { header: "Classification", enableSorting: false, cell: ({ row }) => humanize(row.original.Classification) }),
  cohortColumn.accessor("CurrentAffectedDevices", {
    id: "affected", header: "Affected / inventoried", sortFn: "basic", sortDescFirst: true,
    cell: ({ row }) => <span title={`${row.original.ComponentInstances} instance(s)`}>{row.original.CurrentAffectedDevices} / {row.original.InventoriedDevices}</span>,
  }),
  cohortColumn.accessor("CurrentFailureRateText", { id: "current", header: "Current rate", enableSorting: false }),
  cohortColumn.accessor("BaselineFailureRateText", { id: "baseline", header: "Baseline rate", enableSorting: false }),
  cohortColumn.accessor("ChangePercentagePointsText", { id: "delta", header: "Change", enableSorting: false }),
  cohortColumn.accessor("CurrentDeduplicatedFailures", {
    id: "failures", header: "Unique failures", sortFn: "basic", sortDescFirst: true,
    cell: ({ row }) => <span title={`${row.original.CurrentDuplicateReportsRemoved} duplicate report(s) removed`}>{row.original.CurrentDeduplicatedFailures}</span>,
  }),
  cohortColumn.display({ id: "evidence", header: "Evidence", cell: ({ row }) => <CohortEvidenceSheet cohort={row.original} /> }),
];
const cohortAlign = { affected: "right", current: "right", baseline: "right", delta: "right", failures: "right" } as const;

function BatchSheet({ batch }: { batch: FleetBatchRecViewRow }) {
  const rationale = list(batch.Rationale);
  const uncertainty = list(batch.Uncertainty);
  if (!rationale.length && !uncertainty.length) return <span className="text-muted-foreground">None</span>;
  return <Sheet>
    <SheetTrigger asChild><Button variant="link" size="sm" className="h-auto p-0">Details</Button></SheetTrigger>
    <SheetContent className="overflow-y-auto data-[side=right]:sm:max-w-md">
      <SheetHeader>
        <SheetTitle>{batch.Action} · {batch.ComponentType} {batch.ComponentModel}</SheetTitle>
        <SheetDescription>Batch <span className={monoClass}>{batch.BatchID}</span></SheetDescription>
      </SheetHeader>
      <div className="grid gap-4 px-4 pb-6">
        <FactList className="grid-cols-1" items={[
          ["Sampling coverage, current", batch.CurrentCoverageText], ["Sampling coverage, baseline", batch.BaselineCoverageText],
          ["Evidence citations", `${batch.EvidenceCount} anonymized reference(s)`],
        ]} />
        {rationale.length > 0 && <div className="grid gap-1"><h4 className="text-sm font-semibold">Rationale</h4><ReasonList reasons={rationale} /></div>}
        {uncertainty.length > 0 && <div className="grid gap-1"><h4 className="text-sm font-semibold">Uncertainty</h4><ReasonList reasons={uncertainty} /></div>}
      </div>
    </SheetContent>
  </Sheet>;
}

const batchColumns = [
  batchColumn.accessor((row) => `${row.Action} ${row.ComponentType} ${row.ComponentModel}`, {
    id: "batch", header: "Recommendation", filterFn: "includesString", sortFn: "alphanumeric", enableHiding: false,
    cell: ({ row }) => <span className="grid" data-batch-id={row.original.BatchID} data-cohort-id={row.original.CohortID}>
      <span className="font-medium">{row.original.Action} · {row.original.ComponentType} {row.original.ComponentModel}</span>
      <span className="text-xs text-muted-foreground">{[row.original.GroupID, row.original.NetworkSegmentID].filter(Boolean).join(" · ") || row.original.BatchID}</span>
    </span>,
  }),
  batchColumn.accessor("Status", {
    header: "Evidence", enableSorting: false,
    cell: ({ row }) => <StatusText tone={row.original.Status === "sufficient_evidence" ? "good" : "warn"}>{humanize(row.original.Status)}</StatusText>,
  }),
  batchColumn.accessor("AffectedDeviceCount", { id: "devices", header: "Affected devices", sortFn: "basic", sortDescFirst: true }),
  batchColumn.accessor("CurrentFailureRateText", { id: "current", header: "Current rate", enableSorting: false }),
  batchColumn.accessor("BaselineFailureRateText", { id: "baseline", header: "Baseline rate", enableSorting: false }),
  batchColumn.accessor("ChangePointsText", { id: "change", header: "Change", enableSorting: false }),
  batchColumn.display({ id: "days", header: "Failure days", cell: ({ row }) => `${row.original.CurrentFailureDays}d / ${row.original.BaselineFailureDays}d` }),
  batchColumn.display({ id: "notes", header: "Rationale", cell: ({ row }) => <BatchSheet batch={row.original} /> }),
];
const batchAlign = { devices: "right", current: "right", baseline: "right", change: "right", days: "right" } as const;

function Cohorts({ fleet }: { fleet: FleetData }) {
  if (fleet.CohortsDenied) {
    return <ReportState title="Administrator access required for component cohorts and batch recommendations" label="Access denied">{fleet.CohortsNotice}</ReportState>;
  }
  const d = fleet.CohortDenominators;
  const cohorts = list(fleet.Cohorts);
  const batches = list(fleet.BatchRecommendations);
  const reasons = list(fleet.CohortReasons);
  const batchReasons = list(fleet.BatchReasons);
  return <>
    <Padded>
      <Card className="gap-2 py-3.5">
        <CardHeader>
          <CardTitle className="text-sm font-semibold">Cohort accounting</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-3">
          <FactList items={[
            ["Trend window (UTC)", <><time>{fleet.WindowStart}</time> → <time>{fleet.WindowEnd}</time></>],
            ["Baseline window (UTC)", <><time>{fleet.BaselineStart}</time> → <time>{fleet.BaselineEnd}</time></>],
            ["Cohort report status", fleet.CohortStatus, true],
            ["Duplicate reports removed", <span key="d" data-cohort-duplicates-removed>Current: {d?.current_duplicate_reports_removed ?? 0} · Baseline: {d?.baseline_duplicate_reports_removed ?? 0}</span>],
            ["Failed probes excluded", formatCount(d?.failed_diagnostic_probes_excluded ?? 0)],
            ["Batch policy", `${fleet.BatchPolicyVersion} · ${fleet.BatchStatus}`, true],
          ]} />
          {reasons.length > 0 && <p className="text-xs text-muted-foreground">Accounting notes: <span className={monoClass}>{reasons.join(", ")}</span></p>}
        </CardContent>
      </Card>
    </Padded>
    <div className="grid grid-cols-1 gap-4 px-4 lg:px-6 @3xl/main:grid-cols-2">
      <CohortRateChart fleet={fleet} cohorts={cohorts} />
      <DedupChart fleet={fleet} />
    </div>
    <Padded>
      <TableSection id="fleet-cohort-list" title="Component failure cohorts">
        <DataTable label="Component cohorts" data={cohorts} columns={cohortColumns} getRowId={(row) => row.CohortID}
          search={{ column: "cohort", placeholder: "Search cohorts" }} align={cohortAlign}
          empty="No modelled component cohorts matched this scope and window." />
      </TableSection>
    </Padded>
    <Padded>
      <TableSection id="fleet-batch-list" title="Batch recommendations" description={batchReasons.length ? batchReasons.join("; ") : undefined}>
        <DataTable label="Batch recommendations" data={batches} columns={batchColumns} getRowId={(row) => row.BatchID}
          search={{ column: "batch", placeholder: "Search recommendations" }} align={batchAlign}
          empty="No batch recommendations produced for this scope." />
      </TableSection>
    </Padded>
  </>;
}

// ---------- Diagnostics ----------

const diagColumn = columnsFor<FleetDiagnosticViewRow>();
const diagColumns = [
  diagColumn.accessor((row) => `${row.ProbeLabel} ${row.DeviceName ?? ""} ${row.DeviceID} ${row.AssignmentID}`, {
    id: "probe", header: "Probe", filterFn: "includesString", sortFn: "alphanumeric", enableHiding: false,
    cell: ({ row }) => <span className="grid" data-assignment={row.original.AssignmentID} data-device={row.original.DeviceID} data-status={row.original.Status}>
      <span className="font-medium">{row.original.ProbeLabel}</span>
      <span className="text-xs text-muted-foreground">{row.original.AssignmentID}{row.original.ComponentID && ` · ${row.original.ComponentID}`}</span>
    </span>,
  }),
  diagColumn.accessor("DeviceID", {
    header: "Device", enableSorting: false,
    cell: ({ row }) => <span className="grid">
      <Link className={`${monoClass} ${linkClass}`} href={row.original.DeviceURL} title={row.original.DeviceID}>{row.original.DeviceName || row.original.DeviceID}</Link>
      {row.original.DeviceName && <span className="font-mono text-[11px] text-muted-foreground">{row.original.DeviceID}</span>}
      <span className="text-xs text-muted-foreground">{row.original.GroupID || "No group"} · {row.original.NetworkSegmentID || "No segment"}</span>
    </span>,
  }),
  diagColumn.accessor("Status", {
    header: "Status", enableSorting: false,
    cell: ({ row }) => <StatusText state={row.original.Status}>{row.original.StatusLabel}</StatusText>,
  }),
  diagColumn.accessor("IssuedAt", { header: "Issued", sortFn: "alphanumeric", sortDescFirst: true, cell: ({ row }) => <time className="tabular-nums">{row.original.IssuedAt}</time> }),
  diagColumn.accessor("TerminalAt", {
    header: "Finished", enableSorting: false,
    cell: ({ row }) => row.original.TerminalAt ? <time className="tabular-nums">{row.original.TerminalAt}</time> : <span className="text-muted-foreground">Open</span>,
  }),
  diagColumn.accessor("ResultState", {
    header: "Device result", enableSorting: false,
    cell: ({ row }) => row.original.ResultState ? `${row.original.ResultState}${row.original.ResultReason ? ` (${row.original.ResultReason})` : ""}` : <span className="text-muted-foreground">None</span>,
  }),
  diagColumn.accessor("DeduplicatedEvidence", {
    id: "evidence", header: "Evidence", sortFn: "basic", sortDescFirst: true,
    cell: ({ row }) => <span title={`${row.original.DuplicateEvidenceRemoved} duplicate(s) removed`}>{row.original.DeduplicatedEvidence}</span>,
  }),
  diagColumn.display({
    id: "links", header: "Open",
    cell: ({ row }) => <span className="flex flex-wrap gap-x-3">
      <Link className={linkClass} href={row.original.DiagnosticsURL}>Diagnostics</Link>
      <Link className={linkClass} href={row.original.LifecycleURL}>Lifecycle</Link>
      {row.original.ManifestURL && <Link className={linkClass} href={row.original.ManifestURL} title={`Verify manifest ${row.original.ManifestID}`}>Manifest</Link>}
    </span>,
  }),
];

function Diagnostics({ fleet }: { fleet: FleetData }) {
  const rows = list(fleet.Diagnostics);
  const failed = rows.filter((row) => toneOf(row.Status) === "bad").length;
  return <>
    <SectionCards items={[
      { label: "Diagnostics", value: formatCount(fleet.TotalDiagnostics), summary: `${formatCount(rows.length)} shown` },
      {
        label: "Unique evidence", value: <span data-diag-dedup-summary>{formatCount(fleet.DiagDedupEvidenceCount)}</span>,
        summary: `${formatCount(fleet.DiagRawEvidenceCount)} raw`,
      },
      { label: "Duplicates removed", value: formatCount(fleet.DiagDuplicateRemovedCount) },
      { label: "Failed or rejected", value: formatCount(failed), summary: `of ${formatCount(rows.length)} on this page` },
    ]} />
    {rows.length === 0 ? <ReportState title={`No diagnostics ${fleet.PagedDiagnostics ? "before this cursor" : "in this scope"}`}>
      No diagnostic assignments matched the selected hierarchy scope.
    </ReportState> : (
      <Padded className="grid grid-cols-1 gap-3">
        <div data-fleet-diagnostics-list>
          <DataTable label="Fleet diagnostic history" data={rows} columns={diagColumns} getRowId={(row) => row.AssignmentID}
            search={{ column: "probe", placeholder: "Search diagnostics" }} align={{ evidence: "right" }} empty="No diagnostics." />
        </div>
        {fleet.NextDiagnosticsURL && <div><Button asChild size="sm" variant="outline"><Link href={fleet.NextDiagnosticsURL} data-next-diagnostics-page>Next diagnostics page</Link></Button></div>}
      </Padded>
    )}
  </>;
}

const tabs = [
  { value: "devices", label: "Devices", heading: "Devices in scope", attr: "data-fleet-devices-section" },
  { value: "components", label: "Components", heading: "Component cohorts & batch recommendations", attr: "data-fleet-cohorts-section" },
  { value: "diagnostics", label: "Diagnostics", heading: "Fleet diagnostic history", attr: "data-fleet-diagnostics-section" },
] as const;

type FleetTab = (typeof tabs)[number]["value"];

// Links such as /console/fleet#fleet-diagnostics-heading open the matching tab.
function useHashTab() {
  const [tab, setTab] = useState<FleetTab>("devices");
  useEffect(() => {
    const pick = () => {
      const match = tabs.find((item) => location.hash === `#fleet-${item.value}-heading`);
      if (match) setTab(match.value);
    };
    pick();
    window.addEventListener("hashchange", pick);
    return () => window.removeEventListener("hashchange", pick);
  }, []);
  return [tab, setTab] as const;
}

type FleetTip = {
  id: string;
  headline: string;
  body: string;
  href?: string;
  actionLabel?: string;
  onAction?: () => void;
};

type InsightsSummaryPayload = {
  Insights?: {
    state: string;
    report?: {
      fleet: {
        enrolled_devices: number;
        any_issue: {
          observed_devices: number;
          observed_device_days: number;
          affected_devices: number;
          rate_per_1000_observed_device_days: number | null;
        };
      };
      fleet_breakdown: {
        hardware: List<{ category: string; issue_device_days: number; affected_devices: number; causes: List<{ cause: string; issue_device_days: number }> }>;
        wear: List<{ gauge: string; replacement_threshold: number; past_threshold_devices: number; projected_devices: number; median_months_to_threshold: number | null; status: string }>;
      };
      cohorts: List<{
        key: { manufacturer: string; model: string };
        summary: {
          status: string;
          any_issue: {
            observed_devices: number;
            observed_device_days: number;
            affected_devices: number;
            rate_per_1000_observed_device_days: number | null;
            affected_device_share: number | null;
          };
        };
        highest_issue_rank: number | null;
        lowest_issue_rank: number | null;
        breakdown: {
          hardware: List<{ category: string; issue_device_days: number; affected_devices: number }>;
          wear: List<{ gauge: string; past_threshold_devices: number }>;
        };
      }>;
    };
  };
};

const brandNames: Record<string, string> = { hp: "HP", asus: "ASUS", acer: "Acer", dell: "Dell", lenovo: "Lenovo", ibm: "IBM", msi: "MSI" };
const partNames: Record<string, string> = {
  storage: "Storage", battery: "Battery", memory: "Memory (RAM)", cpu: "CPU", gpu: "GPU", thermal: "Cooling", network: "Network",
};

function niceName(maker: string, model?: string) {
  const m = brandNames[maker.toLowerCase()] ?? (maker ? maker[0]!.toUpperCase() + maker.slice(1) : "");
  if (!model) return m;
  const formattedModel = model
    .split(/\s+/)
    .map((t) => (/^[a-z0-9-]+$/i.test(t) && /\d/.test(t) && /[a-z]/i.test(t) ? t.toUpperCase() : t ? t[0]!.toUpperCase() + t.slice(1) : ""))
    .join(" ");
  return [m, formattedModel].filter(Boolean).join(" ");
}

function FleetNextSteps({ fleet, onSelectTab }: { fleet: FleetData; onSelectTab: (tab: FleetTab) => void }) {
  const [page, setPage] = useState(0);
  const [insights, setInsights] = useState<InsightsSummaryPayload["Insights"] | null>(null);

  // Brand cards read the same group and segment the fleet view is narrowed to,
  // through the insights inventory filters. A device scope shows them fleet-wide.
  const scopeFilter = useMemo(() => {
    const params = new URLSearchParams();
    if (fleet.Scope !== "device") {
      if (fleet.GroupID) params.set("group", fleet.GroupID);
      if (fleet.NetworkSegmentID) params.set("segment", fleet.NetworkSegmentID);
    }
    return params.toString();
  }, [fleet.Scope, fleet.GroupID, fleet.NetworkSegmentID]);
  const insightsQuery = scopeFilter ? `?${scopeFilter}` : "";

  useEffect(() => {
    const controller = new AbortController();
    fetch(`/console/api/views/insights${insightsQuery}`, {
      cache: "no-store",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
      signal: controller.signal,
    })
      .then((res) => (res.ok ? res.json() : null))
      .then((raw: InsightsSummaryPayload | null) => {
        if (!controller.signal.aborted && raw?.Insights?.state === "ready" && raw.Insights.report) {
          setInsights(raw.Insights);
        }
      })
      .catch(() => {});
    return () => controller.abort();
  }, [insightsQuery]);

  const tips = useMemo<FleetTip[]>(() => {
    const report = insights?.report;
    if (!report) return [];
    const items: FleetTip[] = [];
    const hardware = list(report.fleet_breakdown.hardware);
    const wear = list(report.fleet_breakdown.wear);
    const cohorts = list(report.cohorts);
    const noun = "brand";
    const pluralNoun = "brands";
    const insightsHref = `/console/insights${insightsQuery}`;
    const brandHref = (manufacturer: string) =>
      `/console/insights?${new URLSearchParams([...new URLSearchParams(scopeFilter), ["manufacturer", manufacturer], ["group_by", "model"]])}`;

    // 1. X components failing across Y devices
    const totalFailingParts = hardware.reduce((sum, h) => sum + h.affected_devices, 0);
    if (totalFailingParts > 0) {
      const breakdown = hardware
        .slice(0, 3)
        .map((h) => `${partNames[h.category] ?? humanize(h.category)} (${formatCount(h.affected_devices)})`)
        .join(", ");
      items.push({
        id: "failing-components",
        headline: `${formatCount(totalFailingParts)} failing components across ${formatCount(report.fleet.any_issue.affected_devices)} devices`,
        body: `Breakdown by part: ${breakdown}. Out of ${formatCount(report.fleet.enrolled_devices)} devices in scope.`,
        href: insightsHref,
        actionLabel: "Inspect failing hardware",
      });
    }

    // 2. Which brand/model has the most failing components
    const byFailingParts = cohorts
      .map((c) => ({
        cohort: c,
        name: niceName(c.key.manufacturer, c.key.model),
        parts: list(c.breakdown.hardware).reduce((sum, h) => sum + h.affected_devices, 0),
        topPart: list(c.breakdown.hardware)[0],
      }))
      .filter((entry) => entry.parts > 0)
      .sort((a, b) => b.parts - a.parts);

    if (byFailingParts.length > 0) {
      const top = byFailingParts[0]!;
      const topPartName = top.topPart ? (partNames[top.topPart.category] ?? humanize(top.topPart.category)) : "hardware";
      const rate = top.cohort.summary.any_issue.rate_per_1000_observed_device_days;
      items.push({
        id: "most-failing-brand",
        headline: `${top.name} has the most failing components (${formatCount(top.parts)})`,
        body: `${formatCount(top.cohort.summary.any_issue.affected_devices)} of ${formatCount(top.cohort.summary.any_issue.observed_devices)} devices affected${rate != null ? ` (${rate.toFixed(1)} / 1k issue rate)` : ""}. Most failures are in ${topPartName}.`,
        href: brandHref(top.cohort.key.manufacturer),
        actionLabel: `Inspect ${top.name}`,
      });
    }

    // 3. Which brand/model is most reliable
    const best = cohorts.find((c) => c.lowest_issue_rank === 1);
    const worst = cohorts.find((c) => c.highest_issue_rank === 1);
    if (best && best.summary.any_issue.rate_per_1000_observed_device_days != null && best.summary.any_issue.affected_device_share != null && best !== worst) {
      const bestName = niceName(best.key.manufacturer, best.key.model);
      const bestRate = best.summary.any_issue.rate_per_1000_observed_device_days;
      const worstRate = worst?.summary.any_issue.rate_per_1000_observed_device_days;
      const healthyPct = Math.round((1 - (best.summary.any_issue.affected_device_share)) * 100);
      const compareText =
        worst && worstRate != null && bestRate > 0 && worstRate / bestRate >= 1.2
          ? ` ${(worstRate / bestRate).toFixed(1)}× fewer issues than ${niceName(worst.key.manufacturer, worst.key.model)}.`
          : "";
      items.push({
        id: "most-reliable",
        headline: `${bestName} has the lowest observed issue rate by ${noun}`,
        body: `${healthyPct}% of ${formatCount(best.summary.any_issue.observed_devices)} devices had no recorded issues (${bestRate.toFixed(1)} per 1,000 observed device-days).${compareText}`,
        href: brandHref(best.key.manufacturer),
        actionLabel: `View ${bestName}`,
      });
    }

    // 4. Highest issue rate brand/model (if different from most-failing-count brand)
    if (worst && worst.summary.any_issue.rate_per_1000_observed_device_days != null && worst.summary.any_issue.affected_device_share != null && (!byFailingParts[0] || worst !== byFailingParts[0].cohort)) {
      const worstName = niceName(worst.key.manufacturer, worst.key.model);
      const worstRate = worst.summary.any_issue.rate_per_1000_observed_device_days;
      const sharePct = Math.round((worst.summary.any_issue.affected_device_share) * 100);
      items.push({
        id: "highest-rate",
        headline: `${worstName} has the highest observed issue rate (${worstRate.toFixed(1)} per 1,000 observed device-days)`,
        body: `${sharePct}% of ${worstName} devices (${formatCount(worst.summary.any_issue.affected_devices)} of ${formatCount(worst.summary.any_issue.observed_devices)}) logged hardware or thermal issues vs. other ${pluralNoun}.`,
        href: brandHref(worst.key.manufacturer),
        actionLabel: `Inspect ${worstName}`,
      });
    }

    // 5. Parts past replacement threshold right now
    const battWear = wear.find((w) => w.gauge === "battery_health");
    const ssdWear = wear.find((w) => w.gauge === "storage_endurance_used");
    const dueBatt = battWear?.past_threshold_devices ?? 0;
    const dueSSD = ssdWear?.past_threshold_devices ?? 0;
    const totalDue = dueBatt + dueSSD;
    if (totalDue > 0) {
      const parts = [
        dueBatt > 0 ? `${formatCount(dueBatt)} ${dueBatt === 1 ? "battery" : "batteries"} under ${battWear!.replacement_threshold}% capacity` : null,
        dueSSD > 0 ? `${formatCount(dueSSD)} ${dueSSD === 1 ? "SSD" : "SSDs"} at ${ssdWear!.replacement_threshold}% endurance used` : null,
      ]
        .filter(Boolean)
        .join(" and ");
      items.push({
        id: "due-now",
        headline: `${formatCount(totalDue)} ${totalDue === 1 ? "part needs" : "parts need"} replacement now`,
        body: `${parts}. Prioritize these swaps before unplanned downtime.`,
        href: insightsHref,
        actionLabel: "Open replacement outlook",
      });
    }

    // 6. Batch recommendations if present
    const batches = list(fleet.BatchRecommendations);
    if (batches.length > 0) {
      const top = batches[0]!;
      items.push({
        id: "batch-rec",
        headline: `${formatCount(batches.length)} batch ${batches.length === 1 ? "recommendation" : "recommendations"} ready`,
        body: `Top action: ${top.Action} for ${top.ComponentModel || top.ComponentType} (${formatCount(top.AffectedDeviceCount)} devices).`,
        actionLabel: "View Components",
        onAction: () => onSelectTab("components"),
      });
    }

    return items;
  }, [insights, fleet.BatchRecommendations, insightsQuery, scopeFilter, onSelectTab]);

  if (!tips.length) return null;
  const perPage = 3;
  const totalPages = Math.max(1, Math.ceil(tips.length / perPage));
  const safePage = Math.min(page, totalPages - 1);
  const start = safePage * perPage;
  const visible = tips.slice(start, start + perPage);

  return (
    <Padded>
      <section aria-label="Insights and next steps" data-fleet-tips="true" className="grid gap-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-baseline gap-2">
            <h2 className="text-sm font-semibold">Insights &amp; next steps</h2>
            <span className="text-xs text-muted-foreground tabular-nums">
              {start + 1}–{Math.min(start + perPage, tips.length)} of {tips.length}
            </span>
          </div>
          {totalPages > 1 && (
            <div className="flex items-center gap-1">
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 gap-1 px-2 text-xs"
                onClick={() => setPage((c) => (c - 1 + totalPages) % totalPages)}
                aria-label="Previous insights"
              >
                <ChevronLeftIcon className="size-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">Prev</span>
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 gap-1 px-2 text-xs"
                onClick={() => setPage((c) => (c + 1) % totalPages)}
                aria-label="Next insights"
              >
                <span className="hidden sm:inline">Next</span>
                <ChevronRightIcon className="size-3.5" aria-hidden="true" />
              </Button>
            </div>
          )}
        </div>
        <div className="grid grid-cols-1 gap-3 @3xl/main:grid-cols-3">
          {visible.map((tip) => (
            <Card key={tip.id} className="flex flex-col justify-between gap-2 py-3.5">
              <CardContent className="flex flex-1 flex-col gap-1.5">
                <p className="text-sm leading-snug font-semibold text-foreground">{tip.headline}</p>
                <p className="text-xs leading-relaxed text-muted-foreground">{tip.body}</p>
                {(tip.href || tip.onAction) && (
                  <div className="mt-auto pt-1.5">
                    {tip.href ? (
                      <Button asChild variant="ghost" size="sm" className="-ml-2 h-7 px-2 text-xs font-medium text-chart-1 hover:text-chart-1">
                        <Link href={tip.href}>
                          {tip.actionLabel}
                          <ArrowRightIcon className="size-3.5" aria-hidden="true" />
                        </Link>
                      </Button>
                    ) : (
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        className="-ml-2 h-7 px-2 text-xs font-medium text-chart-1 hover:text-chart-1"
                        onClick={tip.onAction}
                      >
                        {tip.actionLabel}
                        <ArrowRightIcon className="size-3.5" aria-hidden="true" />
                      </Button>
                    )}
                  </div>
                )}
              </CardContent>
            </Card>
          ))}
        </div>
      </section>
    </Padded>
  );
}

export function FleetView({ fleet: data }: { fleet: FleetData }) {
  const [tab, setTab] = useHashTab();
  switch (data.State) {
    case "denied": return <ReportState title="Fleet scope access denied" label="Access denied" alert action={{ href: "/console/fleet", label: "Return to fleet overview" }}>
      The requested tenant or deployment scope does not match this controller deployment.
    </ReportState>;
    case "error": return <ReportState title="Fleet hierarchy could not be loaded" label="Read error" alert action={{ href: "/console/fleet", label: "Try again" }}>
      The durable controller store could not be read. This is not an empty fleet or group.
    </ReportState>;
    case "not-configured": return <ReportState title="Fleet hierarchy is not configured" label="Not configured" state="idle">
      No repository is wired into this console instance.
    </ReportState>;
    case "not-found": return <ReportState title="Device not found" action={{ href: "/console/fleet", label: "Open enterprise fleet" }}>
      No enrolled device matched the requested device scope in this deployment.
    </ReportState>;
    case "invalid": return <ReportState title="Fleet filter selection is not valid" action={{ href: "/console/fleet", label: "Reset fleet filters" }}>
      Check scope identifiers, window days (1-90), page size (1-100), and pagination cursors.
    </ReportState>;
  }

  const body = { devices: <Devices fleet={data} />, components: <Cohorts fleet={data} />, diagnostics: <Diagnostics fleet={data} /> };
  return <Page data-fleet-console="true" data-can-admin={data.CanAdmin ? "true" : "false"} data-scope={data.Scope}>
    <Overview fleet={data} />
    <FleetNextSteps fleet={data} onSelectTab={setTab} />
    <Tabs value={tab} onValueChange={(value) => setTab(value as FleetTab)} className="gap-4">
      <Padded><TabsList variant="line" aria-label="Fleet views">
        {tabs.map((item) => <TabsTrigger key={item.value} value={item.value}>{item.label}</TabsTrigger>)}
      </TabsList></Padded>
      {tabs.map((item) => <TabsContent key={item.value} value={item.value} forceMount className="data-[state=inactive]:hidden">
        <section aria-labelledby={`fleet-${item.value}-heading`} className="flex flex-col gap-4 md:gap-6" {...{ [item.attr]: true }}>
          <h2 id={`fleet-${item.value}-heading`} className="sr-only">{item.heading}</h2>
          {body[item.value]}
        </section>
      </TabsContent>)}
    </Tabs>
  </Page>;
}
