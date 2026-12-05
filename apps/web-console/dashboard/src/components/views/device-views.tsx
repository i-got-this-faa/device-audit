"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, LabelList, XAxis, YAxis } from "recharts";
import { columnsFor, DataTable } from "@/components/data-table";
import { LinkTabs } from "@/components/link-tabs";
import { SectionCards } from "@/components/section-cards";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import {
  ChartContainer, ChartLegend, ChartLegendContent, ChartTooltip, ChartTooltipContent, type ChartConfig,
} from "@/components/ui/chart";
import { formatAge, formatCount } from "@/lib/format";
import {
  DeviceDisclosure, DeviceEmpty, DeviceNotFound, DeviceStatus, Fact, FactGrid, NextPage, Page, SensorList, Warning,
  measuredValue, secondsBetween, unitSymbol, utc, type Sensor,
} from "./device-ui";

export { HistoryView, PredictionsView, type DeviceHistory, type DevicePredictions } from "./device-history";
export { DiagnosticsView, type DeviceDiagnostics } from "./device-diagnostics";

type InventoryState = "ready" | "empty" | "not-configured" | "not-found" | "invalid" | "error";
type ComponentRecord = { id: string; type: string; model?: string; missing_model?: boolean };

type EnrolledDevice = {
  ID: string;
  URL: string;
  Freshness: "current" | "stale" | "offline" | "no-sample";
  FreshnessLabel: string;
  Age: string;
  Source: string;
  FixtureSource: boolean;
  ObservedAt: string;
  ReceivedAt: string;
  EnrolledAt: string;
  RevokedAt: string;
  SigningKeyID: string;
  RequestSHA256: string;
  Sequence: number | string;
  LastSequence: number | string;
  HasSample: boolean;
  Sensors: Sensor[] | null;
  Measured: string;
  InventoryAware: boolean;
  InventoryError: boolean;
  HasInventory: boolean;
  GroupID: string;
  NetworkSegmentID: string;
  InventoryRevision: number | string;
  InventoryObservedAt: string;
  Components: ComponentRecord[] | null;
  MissingModelCount: number;
  FleetDeviceURL: string;
  FleetGroupURL: string;
  FleetSegmentURL: string;
};

export type DeviceInventory = {
  State: InventoryState;
  EvaluatedAt: string;
  StaleAfter: string;
  OfflineAfter: string;
  Rows: EnrolledDevice[] | null;
  Detail: EnrolledDevice | null;
  IsDetail: boolean;
  NextURL: string;
  Paged: boolean;
};

type FixtureDevice = {
  ID: string;
  Name: string;
  State: string;
  Status: string;
  URL: string;
  CollectedAt: string;
  Inventory: { group_id?: string; network_segment_id?: string; components: ComponentRecord[] | null } | null;
  Sensors: Sensor[] | null;
  Measured: string;
};

export type DeviceFixtures = {
  State: "ready" | "loading" | "empty" | "error" | "not-found";
  FixedTime: string;
  ListURL: string;
  Scenarios: { Label: string; URL: string; Selected: boolean }[] | null;
  Rows: FixtureDevice[] | null;
  Detail: FixtureDevice | null;
  IsDetail: boolean;
};

const stateOf = (device: EnrolledDevice) => device.RevokedAt ? "revoked" : device.Freshness;
const labelOf = (device: EnrolledDevice) => device.RevokedAt ? "Revoked" : device.FreshnessLabel;

// ---- charts -------------------------------------------------------------

const readingsConfig = { value: { label: "Reading", color: "var(--chart-1)" } } satisfies ChartConfig;

// Latest measured percent readings (CPU, memory, disk, battery). Unmeasured sensors are omitted, never drawn as zero.
function ReadingsChart({ sensors, description }: { sensors: Sensor[] | null; description: string }) {
  const data = (sensors ?? []).flatMap((sensor) => {
    const value = sensor.Unit === "percent" ? measuredValue(sensor) : undefined;
    return value === undefined ? [] : [{ label: sensor.Name, value }];
  });
  if (data.length < 2) return null;
  return <Card className="flex flex-col">
    <CardHeader>
      <CardTitle><h2>Utilization</h2></CardTitle>
      <CardDescription>{description}</CardDescription>
    </CardHeader>
    <CardContent className="flex-1">
      <ChartContainer config={readingsConfig} className="aspect-auto w-full" style={{ height: 48 + data.length * 40 }} aria-label="Latest percent readings">
        <BarChart accessibilityLayer data={data} layout="vertical" margin={{ left: 0, right: 40 }}>
          <CartesianGrid horizontal={false} />
          <YAxis dataKey="label" type="category" tickLine={false} axisLine={false} width={132} tickMargin={8} />
          <XAxis type="number" domain={[0, 100]} hide />
          <ChartTooltip cursor={false} content={<ChartTooltipContent hideLabel formatter={(value) => <span className="font-mono tabular-nums">{value}%</span>} />} />
          <Bar dataKey="value" fill="var(--color-value)" radius={5} isAnimationActive={false}>
            <LabelList dataKey="value" position="right" offset={8} className="fill-foreground" fontSize={12} formatter={(value: unknown) => `${value}%`} />
          </Bar>
        </BarChart>
      </ChartContainer>
    </CardContent>
  </Card>;
}

const componentConfig = {
  withModel: { label: "Model reported", color: "var(--chart-1)" },
  missing: { label: "Model missing", color: "var(--status-warn)" },
} satisfies ChartConfig;

function ComponentsChart({ components, missingLabel }: { components: ComponentRecord[]; missingLabel: string }) {
  const byType = new Map<string, { type: string; withModel: number; missing: number }>();
  for (const component of components) {
    const type = component.type || "unknown";
    const row = byType.get(type) ?? { type, withModel: 0, missing: 0 };
    if (component.model && !component.missing_model) row.withModel += 1; else row.missing += 1;
    byType.set(type, row);
  }
  const data = Array.from(byType.values());
  if (!data.length) return null;
  const missing = data.reduce((total, row) => total + row.missing, 0);
  return <Card className="flex flex-col">
    <CardHeader>
      <CardTitle><h2>Components by type</h2></CardTitle>
      <CardDescription>{formatCount(components.length)} reported, grouped by component type</CardDescription>
    </CardHeader>
    <CardContent className="flex-1">
      <ChartContainer config={componentConfig} className="aspect-auto w-full" style={{ height: 72 + data.length * 40 }} aria-label="Components by type">
        <BarChart accessibilityLayer data={data} layout="vertical" margin={{ left: 0, right: 16 }}>
          <CartesianGrid horizontal={false} />
          <YAxis dataKey="type" type="category" tickLine={false} axisLine={false} width={92} tickMargin={8} />
          <XAxis type="number" allowDecimals={false} hide />
          <ChartTooltip cursor={false} content={<ChartTooltipContent hideLabel />} />
          <ChartLegend content={<ChartLegendContent />} />
          <Bar dataKey="withModel" stackId="a" fill="var(--color-withModel)" radius={[5, 0, 0, 5]} isAnimationActive={false} />
          <Bar dataKey="missing" stackId="a" fill="var(--color-missing)" radius={[0, 5, 5, 0]} isAnimationActive={false} />
        </BarChart>
      </ChartContainer>
    </CardContent>
    <CardFooter className="text-sm text-muted-foreground tabular-nums">
      {missing === 0 ? "Every component reports a model" : `${formatCount(missing)} of ${formatCount(components.length)} ${missingLabel}`}
    </CardFooter>
  </Card>;
}

// ---- components table ---------------------------------------------------

const componentColumn = columnsFor<ComponentRecord>();

function ComponentsTable({ components, missingModel }: { components: ComponentRecord[]; missingModel: string }) {
  const columns = useMemo(() => [
    componentColumn.accessor("id", {
      header: "Component", filterFn: "includesString", sortFn: "alphanumeric", sortDescFirst: false, enableHiding: false,
      cell: ({ row }) => <span className="font-mono text-[13px] font-medium whitespace-nowrap">{row.original.id}</span>,
    }),
    componentColumn.accessor((row) => row.type, {
      id: "type", header: "Type", sortFn: "alphanumeric", sortDescFirst: false,
      cell: ({ row }) => row.original.type || <span className="text-muted-foreground">—</span>,
    }),
    componentColumn.display({
      id: "model", header: "Model",
      cell: ({ row }) => row.original.model && !row.original.missing_model
        ? <span className="whitespace-nowrap">{row.original.model}</span>
        : <span className="whitespace-nowrap text-muted-foreground">{missingModel}</span>,
    }),
  ], [missingModel]);
  return <DataTable label="Components" className="component-list" data={components} columns={columns} getRowId={(row) => row.id}
    search={components.length > 10 ? { column: "id", placeholder: "Search components" } : undefined} empty="No components." />;
}

// ---- measurements -------------------------------------------------------

function Measurements({ sensors, description }: { sensors: Sensor[] | null; description: string }) {
  return <Card>
    <CardHeader>
      <CardTitle><h2>Measurements</h2></CardTitle>
      <CardDescription>{description}</CardDescription>
    </CardHeader>
    <CardContent><SensorList sensors={sensors} className="@xl/main:grid-cols-3" /></CardContent>
  </Card>;
}

// ---- enrolled device detail --------------------------------------------

function EnrolledDetail({ device, evaluatedAt }: { device: EnrolledDevice; evaluatedAt: string }) {
  const components = device.Components ?? [];
  const lastSequence = device.LastSequence && device.LastSequence !== "0" ? device.LastSequence : null;
  const age = device.HasSample ? secondsBetween(evaluatedAt, device.ObservedAt) : undefined;
  const hasInventory = device.InventoryAware && device.HasInventory;
  return <Page>
    <SectionCards items={[
      {
        label: "Status", value: <DeviceStatus state={stateOf(device)}>{labelOf(device)}</DeviceStatus>,
        summary: device.HasSample ? `Source ${device.Source}` : "No retained sample",
        detail: device.RevokedAt ? <>Revoked <time>{utc(device.RevokedAt)}</time></> : <>Enrolled <time>{utc(device.EnrolledAt)}</time></>,
      },
      {
        label: "Last sample", value: device.HasSample ? (age === undefined ? <time>{utc(device.ObservedAt)}</time> : formatAge(age)) : "None",
        summary: device.HasSample ? <>Observed <time>{utc(device.ObservedAt)}</time></> : "Unknown: no retained sample",
        detail: device.HasSample ? <>Received <time>{utc(device.ReceivedAt)}</time></> : lastSequence ? `Last accepted sequence ${lastSequence}` : "No sample accepted since enrollment",
      },
      {
        label: "Sequence", value: device.HasSample ? device.Sequence : lastSequence ?? "—",
        summary: device.HasSample ? "Latest accepted sample" : "Last accepted",
        detail: lastSequence && Number(lastSequence) !== Number(device.Sequence) ? `Last accepted ${lastSequence}` : undefined,
      },
      {
        label: "Components", value: hasInventory ? formatCount(components.length) : "—",
        summary: hasInventory ? `${formatCount(device.MissingModelCount)} missing model metadata` : device.InventoryError ? "Inventory could not be loaded" : "No inventory recorded",
        detail: hasInventory ? <>Revision {device.InventoryRevision}, <time>{utc(device.InventoryObservedAt)}</time></> : undefined,
      },
    ]} />
    {device.RevokedAt && <Warning>Revoked at <time>{device.RevokedAt}</time>. This device can no longer submit evidence; values below are historical.</Warning>}
    {device.Freshness === "stale" && <Warning>Stale: no newer observation has been accepted. These values are historical; current device condition is unknown.</Warning>}
    {device.Freshness === "offline" && <Warning>Offline: the endpoint has not reported recently. These values are historical; current device condition is unknown.</Warning>}
    {device.Freshness === "no-sample" && <Warning>
      {lastSequence ? `The sample for sequence ${lastSequence} is no longer retained.` : "No sample has been accepted since enrollment."} Device condition is unknown.
    </Warning>}
    {device.FixtureSource && <Warning>This signed sample declares a fixture source. Its values are synthetic, not endpoint collection.</Warning>}
    <div className="grid grid-cols-1 gap-4 @3xl/main:grid-cols-2 *:data-[slot=card]:min-w-0">
      <Measurements sensors={device.Sensors} description={device.Measured || "Unknown: no retained sample"} />
      <ReadingsChart sensors={device.Sensors} description={device.HasSample ? `Latest sample from ${device.Source}` : "Latest retained sample"} />
      {hasInventory && <ComponentsChart components={components} missingLabel="components have no model metadata" />}
    </div>
    {device.InventoryAware ? <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
        <h2 className="text-base font-medium">Component inventory</h2>
        {hasInventory && <p className="flex flex-wrap gap-x-4 text-sm text-muted-foreground">
          <span>Group {device.GroupID ? <Link className="font-medium text-foreground hover:underline" href={device.FleetGroupURL}>{device.GroupID}</Link> : "unassigned"}</span>
          <span>Segment {device.NetworkSegmentID ? <Link className="font-medium text-foreground hover:underline" href={device.FleetSegmentURL}>{device.NetworkSegmentID}</Link> : "unassigned"}</span>
        </p>}
      </div>
      {hasInventory ? components.length > 0
        ? <ComponentsTable components={components} missingModel="Missing model metadata" />
        : <p className="text-sm text-muted-foreground">Durable inventory contains zero component entries.</p>
        : <p className="text-sm text-muted-foreground">{device.InventoryError ? "Inventory could not be loaded; try again" : "No durable inventory revision recorded"}</p>}
    </div> : <p className="text-sm text-muted-foreground">Component inventory metadata is read through the inventory API and is not shown here.</p>}
    <DeviceDisclosure label="Signature and digest">
      <FactGrid className="@xl/main:grid-cols-2">
        <Fact label="Signing key" valueClass="font-mono text-[13px] break-all">{device.SigningKeyID}</Fact>
        {device.RequestSHA256 && <Fact label="Request SHA-256" valueClass="font-mono text-[13px] break-all">{device.RequestSHA256}</Fact>}
      </FactGrid>
    </DeviceDisclosure>
  </Page>;
}

// ---- enrolled inventory list -------------------------------------------

type EnrolledRow = EnrolledDevice & { ageSeconds?: number };
const rowColumn = columnsFor<EnrolledRow>();

const readingColumns = [
  ["cpu", "CPU", "CPU utilization"], ["memory", "Memory", "Memory utilization"], ["disk", "Disk used", "Disk space used"],
  ["battery", "Battery", "Battery charge"], ["temp", "Temp", "Temperature"], ["latency", "Latency", "Network latency"],
] as const;

function EnrolledTable({ rows, evaluatedAt }: { rows: EnrolledDevice[]; evaluatedAt: string }) {
  const [view, setView] = useState("all");
  const data = useMemo<EnrolledRow[]>(() => rows.map((row) => ({ ...row, ageSeconds: row.HasSample ? secondsBetween(evaluatedAt, row.ObservedAt) : undefined })), [rows, evaluatedAt]);
  const shown = useMemo(() => view === "all" ? data : data.filter((row) => stateOf(row) === view), [data, view]);
  const columns = useMemo(() => {
    const present = readingColumns.filter(([, , name]) => rows.some((row) => measuredValue(row.Sensors?.find((sensor) => sensor.Name === name)) !== undefined));
    return [
      rowColumn.accessor((row) => row.ID, {
        id: "id", header: "Device", filterFn: "includesString", sortFn: "alphanumeric", sortDescFirst: false, enableHiding: false,
        cell: ({ row }) => <span className="flex items-baseline gap-2">
          <Link className="max-w-72 truncate font-mono text-[13px] font-medium hover:underline" title={row.original.ID} href={row.original.URL}>{row.original.ID}</Link>
          {row.original.FixtureSource && <span className="fixture-badge text-xs text-muted-foreground">Fixture source</span>}
        </span>,
      }),
      rowColumn.display({
        id: "status", header: "Status", enableHiding: false,
        cell: ({ row }) => <DeviceStatus state={stateOf(row.original)}>{labelOf(row.original)}</DeviceStatus>,
      }),
      rowColumn.accessor((row) => row.ageSeconds, {
        id: "lastSample", header: "Last sample", sortFn: "basic", sortDescFirst: true, sortUndefined: "last", enableHiding: false,
        cell: ({ row }) => !row.original.HasSample ? <span className="text-muted-foreground">Never</span>
          : row.original.ageSeconds === undefined ? <time>{utc(row.original.ObservedAt)}</time>
            : <time className="tabular-nums" dateTime={row.original.ObservedAt} title={utc(row.original.ObservedAt)}>{formatAge(row.original.ageSeconds)}</time>,
      }),
      ...present.map(([id, header, name]) => rowColumn.display({
        id, header,
        cell: ({ row }) => {
          const sensor = row.original.Sensors?.find((item) => item.Name === name);
          return measuredValue(sensor) === undefined ? <span className="text-muted-foreground" aria-label="Not reported">—</span> : `${sensor?.Value}${unitSymbol(sensor?.Unit ?? "")}`;
        },
      })),
    ];
  }, [rows]);
  const count = (state: string) => data.filter((row) => stateOf(row) === state).length;
  const align = Object.fromEntries(readingColumns.map(([id]) => [id, "right" as const]));
  const labels = Object.fromEntries(readingColumns.map(([id, header]) => [id, header]));
  return <DataTable label="Enrolled devices" className="device-list" data={shown} columns={columns} getRowId={(row) => row.ID}
    search={{ column: "id", placeholder: "Filter enrolled devices" }}
    views={[["all", "All"], ["current", "Current"], ["stale", "Stale"], ["offline", "Offline"], ["no-sample", "No sample"], ["revoked", "Revoked"]]
      .map(([value, label]) => ({ value, label, count: value === "all" ? undefined : count(value) }))}
    view={view} onViewChange={setView} align={align} columnLabels={labels} empty="No devices in this view." />;
}

function InventoryList({ inventory }: { inventory: DeviceInventory }) {
  const rows = inventory.Rows ?? [];
  const count = (state: string) => rows.filter((row) => stateOf(row) === state).length;
  const current = count("current");
  const stale = count("stale");
  const offline = count("offline");
  const revoked = count("revoked");
  const noSample = count("no-sample");
  const fixtures = rows.filter((row) => row.FixtureSource).length;
  return <Page>
    <SectionCards items={[
      {
        label: "Devices on this page", value: formatCount(rows.length),
        summary: fixtures > 0 ? `${formatCount(fixtures)} declare a fixture source` : "All report endpoint telemetry",
        detail: <>Ages as of <time>{utc(inventory.EvaluatedAt)}</time> UTC</>,
      },
      {
        label: "Reporting current", value: formatCount(current),
        summary: `${formatCount(current)} of ${formatCount(rows.length)} devices`,
        detail: `Sampled within the last ${inventory.StaleAfter}`,
      },
      {
        label: "Stale or offline", value: formatCount(stale + offline),
        summary: `${formatCount(stale)} stale, ${formatCount(offline)} offline`,
        detail: `Offline after ${inventory.OfflineAfter} without a sample`,
      },
      {
        label: "Revoked or no sample", value: formatCount(revoked + noSample),
        summary: `${formatCount(revoked)} revoked, ${formatCount(noSample)} no sample`,
        detail: "Revoked devices can no longer submit evidence",
      },
    ]} />
    <EnrolledTable rows={rows} evaluatedAt={inventory.EvaluatedAt} />
    <NextPage href={inventory.NextURL} />
  </Page>;
}

export function DeviceInventoryView({ inventory }: { inventory: DeviceInventory }) {
  switch (inventory.State) {
    case "error": return <Page><DeviceEmpty title="Device data could not be loaded" role="alert" href={inventory.IsDetail ? "?" : "/console/devices"} link="Try again" /></Page>;
    case "not-configured": return <Page><DeviceEmpty title="Enrolled device inventory is not configured" href="/console/devices?fixture=live" link="Open fixture examples">Configure a deployment to see its enrolled devices.</DeviceEmpty></Page>;
    case "empty": return <Page><DeviceEmpty title={`No enrolled devices${inventory.Paged ? " after this point" : ""}`} href={inventory.Paged ? "/console/devices" : undefined} link="Return to the first page" /></Page>;
    case "not-found": return <Page><DeviceNotFound /></Page>;
    case "invalid": return <Page><DeviceEmpty title="Device selection is not valid" href="/console/devices" link="Open enrolled devices">This device ID, page cursor or query parameter is not accepted.</DeviceEmpty></Page>;
    case "ready": return inventory.IsDetail ? inventory.Detail && <EnrolledDetail device={inventory.Detail} evaluatedAt={inventory.EvaluatedAt} /> : <InventoryList inventory={inventory} />;
  }
}

// ---- fixtures -----------------------------------------------------------

function FixtureDetail({ device }: { device: FixtureDevice }) {
  const inventory = device.Inventory;
  const components = inventory?.components ?? [];
  const missing = components.filter((component) => !component.model || component.missing_model).length;
  return <>
    <div className="flex flex-wrap items-baseline gap-x-3">
      <h2 className="text-xl font-semibold">{device.Name}</h2>
      <span className="font-mono text-[13px] text-muted-foreground">{device.ID}</span>
    </div>
    <SectionCards items={[
      { label: "Status", value: <DeviceStatus state={device.State}>{device.Status}</DeviceStatus>, summary: "Fixture sample", detail: "Synthetic, not endpoint collection" },
      { label: "Collected at", value: <time className="text-xl">{utc(device.CollectedAt)}</time>, summary: "UTC", detail: "Time recorded in the fixture" },
      {
        label: "Components", value: inventory ? formatCount(components.length) : "—",
        summary: inventory ? `${formatCount(missing)} without model` : "Inventory unknown",
        detail: inventory ? "Reported in the fixture" : "No inventory sample received",
      },
      {
        label: "Group", value: <span className="text-xl">{inventory?.group_id || "Unknown"}</span>,
        summary: inventory?.network_segment_id ? `Segment ${inventory.network_segment_id}` : "Segment unknown",
        detail: inventory ? undefined : "Not reported",
      },
    ]} />
    {device.State === "offline" && <Warning>Offline fixture. These are historical measurements; current device condition is unknown.</Warning>}
    {device.State === "unknown" && <Warning>No telemetry has been received in this fixture. Connection state, device condition and inventory are unknown.</Warning>}
    <div className="grid grid-cols-1 gap-4 @3xl/main:grid-cols-2 *:data-[slot=card]:min-w-0">
      <ReadingsChart sensors={device.Sensors} description="Latest fixture sample" />
      {components.length > 0 && <ComponentsChart components={components} missingLabel="components have no model reported" />}
    </div>
    <Measurements sensors={device.Sensors}
      description={`${inventory ? `${device.Measured} ` : ""}Disk space used is not disk health. Battery charge is not battery health or remaining life. Network latency is not throughput.`} />
    <div className="flex flex-col gap-3">
      <h2 className="text-base font-medium">Component inventory</h2>
      {inventory ? components.length ? <ComponentsTable components={components} missingModel="Model unknown: not reported" />
        : <p className="inventory-empty text-sm text-muted-foreground">No components reported. An empty inventory does not establish that this device has no hardware.</p>
        : <p className="inventory-empty text-sm text-muted-foreground">Inventory unknown. No inventory sample has been received.</p>}
    </div>
  </>;
}

function FixtureList({ rows }: { rows: FixtureDevice[] }) {
  return <Card className="py-0">
    <ul className="device-list divide-y" aria-label="Fixture devices">{rows.map((row) => <li key={row.ID} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-3 text-sm">
      <Link className="font-medium hover:underline" href={row.URL}>{row.Name}</Link>
      <span className="font-mono text-[13px] text-muted-foreground">{row.ID}</span>
      <DeviceStatus state={row.State}>{row.Status}</DeviceStatus>
      <span className="fixture-badge text-xs text-muted-foreground">Fixture</span>
      <span className="ml-auto flex gap-4 text-xs text-muted-foreground tabular-nums">
        <span>{row.Inventory ? `${row.Inventory.components?.length ?? 0} components reported` : "Inventory unknown: not received"}</span>
        <time>{utc(row.CollectedAt)}</time>
      </span>
    </li>)}</ul>
  </Card>;
}

function FixtureContent({ devices }: { devices: DeviceFixtures }) {
  switch (devices.State) {
    case "loading": return <DeviceEmpty title="Waiting for device data" role="status" href="?fixture=live" link="Load ready fixture">This fixture previews a pending read. No request is running and no measurements are shown.</DeviceEmpty>;
    case "error": return <DeviceEmpty title="Device data could not be loaded" role="alert" href="?fixture=live" link="Load ready fixture">This is a simulated read failure. Device condition and sensor values are unknown.</DeviceEmpty>;
    case "empty": return <DeviceEmpty title="No devices in this fixture" href="/console/devices?fixture=live" link="Open populated fixture">An empty device list is not evidence that enrolled devices are healthy or absent from your organization.</DeviceEmpty>;
    case "not-found": return <DeviceEmpty title="Fixture selection not found" href="/console/devices?fixture=live" link="Open device fixtures">This device or scenario is not available in the selected fixture.</DeviceEmpty>;
    case "ready": return devices.IsDetail ? devices.Detail && <FixtureDetail device={devices.Detail} /> : <FixtureList rows={devices.Rows ?? []} />;
  }
}

export function DeviceFixturesView({ devices }: { devices: DeviceFixtures }) {
  return <Page>
    <Alert role="note" className="fixture-context sticky top-(--header-height) z-10 bg-background">
      <AlertDescription className="flex flex-wrap items-baseline gap-x-3">
        <strong className="fixture-badge text-foreground">Fixture data</strong>
        <span>Synthetic samples as of <time>{devices.FixedTime}</time></span>
      </AlertDescription>
    </Alert>
    <LinkTabs label="Fixture scenarios" tabs={(devices.Scenarios ?? []).map((scenario) => ({ href: scenario.URL, label: scenario.Label, current: scenario.Selected }))} />
    {devices.IsDetail && <Link href={devices.ListURL} className="text-sm font-medium hover:underline">← Back to device list</Link>}
    <FixtureContent devices={devices} />
  </Page>;
}
