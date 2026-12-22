"use client";

import { DevicePartsEstimate } from "@/components/parts-estimate";
import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { X } from "lucide-react";
import { cn } from "cn";
import { columnsFor, DataTable } from "@/components/data-table";
import { DeviceLink } from "@/components/device-name";
import { DeviceLifecycle } from "@/components/device-lifecycle";
import { HardwareIdentity } from "./hardware-identity";
import { LinkTabs } from "@/components/link-tabs";
import { SectionCards } from "@/components/section-cards";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { StatusText, type Tone } from "@/components/status-text";
import { formatAge, formatCount, formatHardwareName } from "@/lib/format";
import {
  DeviceDisclosure, DeviceEmpty, DeviceNotFound, DeviceStatus, Fact, FactGrid, NextPage, Page, SensorList, Warning, isIrrelevantSensor,
  measuredValue, secondsBetween, sensorDisplayValue, sensorUnit, utc, type Sensor,
} from "./device-ui";

export { HistoryView, PredictionsView, type DeviceHistory, type DevicePredictions } from "./device-history";
export { DiagnosticsView, type DeviceDiagnostics } from "./device-diagnostics";

type InventoryState = "ready" | "empty" | "not-configured" | "not-found" | "invalid" | "error";
type ComponentRecord = { part_number?: string; id: string; type: string; model?: string; manufacturer?: string; missing_model?: boolean; price_reason?: string };

// The server's condition-rules.v1 summary of the latest sample (Go ConditionSummary).
type ConditionSummary = {
  Reported: boolean;
  Status: string;
  StatusLabel: string;
  BatteryHealth: string;
  Wear: string;
  ActiveSignals: { Signal: string; Label: string; Tier: string; Status: string }[] | null;
  // Nil when the endpoint sent no memory error block; a nil count was not readable.
  MemoryErrors: { WindowHours: number; Corrected: number | null; Uncorrected: number | null } | null;
  Subsystems: { Key: string; Reported: boolean; Checked: boolean; Status: string; TopSignal?: string }[] | null;
};

type EnrolledDevice = {
  Name?: string;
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
  AgentVersion: string;
  ControllerVersion: string;
  AgentOutdated: boolean;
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
  Manufacturer: string;
  HardwareModel: string;
  ManufactureYear: number;
  HardwareClass: string;
  InsightsURL: string;
  FleetDeviceURL: string;
  FleetGroupURL: string;
  FleetSegmentURL: string;
  Condition?: ConditionSummary | null;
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
  FilterManufacturer?: string;
  FilterModel?: string;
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

// ---- components table ---------------------------------------------------

const componentColumn = columnsFor<ComponentRecord>();

function componentSearchPart(part: ComponentRecord): string {
  return (part.part_number?.trim() || part.model?.trim() || "");
}

function componentPriceHref(part: ComponentRecord, deviceId: string | undefined): string | undefined {
  if (!deviceId || part.price_reason || !part.manufacturer?.trim()) return undefined;
  const partNumber = componentSearchPart(part);
  if (!partNumber) return undefined;
  return "/console/part-prices?" + new URLSearchParams({
    maker: part.manufacturer.trim(),
    model: partNumber,
    device_id: deviceId,
  }).toString();
}

function ComponentsTable({ components, missingModel, deviceId }: { components: ComponentRecord[]; missingModel: string; deviceId?: string }) {
  const hasPartNumber = useMemo(() => components.some((part) => Boolean(part.part_number?.trim())), [components]);
  const hasPriceLink = useMemo(() => Boolean(deviceId) && components.some((part) => Boolean(componentPriceHref(part, deviceId))), [components, deviceId]);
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
      cell: ({ row: { original: part } }) => part.model && !part.missing_model
        ? <span className="whitespace-nowrap">{part.model}</span>
        : <span className="whitespace-nowrap text-muted-foreground">{missingModel}</span>,
    }),
    ...(hasPartNumber ? [componentColumn.accessor((row) => row.part_number ?? "", {
      id: "partNumber", header: "Part number", sortFn: "alphanumeric", sortDescFirst: false,
      cell: ({ row: { original: part } }) => part.part_number?.trim()
        ? <span className="font-mono text-[13px] whitespace-nowrap">{part.part_number}</span>
        : <span className="text-muted-foreground">—</span>,
    })] : []),
    ...(hasPriceLink ? [componentColumn.display({
      id: "partPrice", header: "Part price",
      cell: ({ row: { original: part } }) => {
        const href = componentPriceHref(part, deviceId);
        return href
          ? <Link className="text-xs font-medium whitespace-nowrap underline underline-offset-4" href={href}>Find price</Link>
          : <span className="text-muted-foreground">—</span>;
      },
    })] : []),
  ], [missingModel, hasPartNumber, hasPriceLink, deviceId]);
  return <DataTable label="Components" className="component-list" data={components} columns={columns} getRowId={(row) => row.id}
    search={components.length > 10 ? { column: "id", placeholder: "Search components" } : undefined} empty="No components." />;
}

// ---- measurements -------------------------------------------------------

function subsystemDisplayedSensors(sensors: Sensor[] | null, condition: ConditionSummary | null | undefined): Set<string> {
  const displayed = new Set<string>();
  const listSensors = sensors ?? [];
  const find = (name: string) => listSensors.find((s) => s.Name === name);
  const has = (name: string) => measuredValue(find(name)) !== undefined;

  if (has("CPU utilization")) displayed.add("CPU utilization");
  const throttleVal = measuredValue(find("CPU thermal throttle"));
  const cpuStatus = condition?.Subsystems?.find((s) => s.Key === "cpu")?.Status;
  if (throttleVal !== undefined && (cpuStatus === "critical" || cpuStatus === "degraded" || (cpuStatus === "healthy" && throttleVal === 0))) {
    displayed.add("CPU thermal throttle");
  }
  if (has("Memory utilization")) displayed.add("Memory utilization");
  if (has("Disk space used")) displayed.add("Disk space used");
  if (!condition?.BatteryHealth && has("Battery charge")) displayed.add("Battery charge");
  if (has("Temperature")) displayed.add("Temperature");
  if (has("GPU utilization")) displayed.add("GPU utilization");
  if (has("GPU temperature")) displayed.add("GPU temperature");
  if (has("Network received")) displayed.add("Network received");
  if (has("Network sent")) displayed.add("Network sent");
  return displayed;
}

function Measurements({ sensors, exclude }: { sensors: Sensor[] | null; exclude?: ReadonlySet<string> }) {
  const relevant = (sensors ?? []).filter((sensor) => !isIrrelevantSensor(sensor) && !exclude?.has(sensor.Name));
  if (relevant.length === 0) return null;
  return <Card className="gap-2 py-3.5">
    <CardHeader className="pb-0">
      <CardTitle className="text-sm font-semibold"><h2>Measurements</h2></CardTitle>
    </CardHeader>
    <CardContent><SensorList sensors={relevant} /></CardContent>
  </Card>;
}

function DeviceSubsystems({ sensors, components, condition }: {
  sensors: Sensor[] | null;
  components: ComponentRecord[];
  condition: ConditionSummary | null | undefined;
}) {
  const listSensors = sensors ?? [];
  const find = (name: string) => listSensors.find((s) => s.Name === name);
  const text = (sensor: Sensor | undefined) =>
    sensor && measuredValue(sensor) !== undefined ? `${sensorDisplayValue(sensor)}${sensorUnit(sensor)}` : undefined;
  // Model hints come from the endpoint-reported inventory only.
  const modelOf = (type: string) => {
    const models = components.filter((c) => c.type === type && c.model && !c.missing_model).map((c) => c.model as string);
    if (models.length === 0) return undefined;
    return models.length === 1 ? models[0] : `${models[0]} +${models.length - 1}`;
  };
  const graded = (key: string) => condition?.Subsystems?.find((s) => s.Key === key);
  // Tone and wording follow the server's grade; nothing is re-derived here.
  const verdict = (key: string, words: { flagged?: string; healthy: string; unchecked: string }): [string, Tone] => {
    const state = graded(key);
    const flagged = words.flagged ?? state?.TopSignal ?? "Flagged";
    switch (state?.Status) {
      case "critical": return [flagged, "bad"];
      case "degraded": return [flagged, "warn"];
      case "healthy": return [words.healthy, "good"];
      default: return [words.unchecked, "idle"];
    }
  };

  const memory = condition?.MemoryErrors;
  const memoryWords = () => {
    const hours = memory?.WindowHours ?? 0;
    const window = hours > 0 ? ` in ${hours % 24 === 0 ? `${hours / 24} d` : `${hours} h`}` : "";
    if (memory?.Uncorrected) return `${formatCount(memory.Uncorrected)} uncorrected${window}`;
    if (memory?.Corrected) return `${formatCount(memory.Corrected)} corrected${window}`;
    return `No memory errors${window}`;
  };
  const throttle = find("CPU thermal throttle");
  const charge = find("Battery charge");
  const gpuUtil = text(find("GPU utilization"));
  const gpuTemp = text(find("GPU temperature"));
  const received = text(find("Network received"));
  const sent = text(find("Network sent"));

  const items: { key: string; label: string; value?: string; status: [string, Tone]; model?: string }[] = [
    {
      key: "cpu", label: "CPU", value: text(find("CPU utilization")), model: modelOf("cpu"),
      status: verdict("cpu", { flagged: `Throttling ${text(throttle) ?? ""}`.trim(), healthy: "No throttling", unchecked: "Throttle not reported" }),
    },
    {
      key: "memory", label: "Memory (RAM)", value: text(find("Memory utilization")), model: modelOf("memory"),
      status: verdict("ram", { flagged: memoryWords(), healthy: memoryWords(), unchecked: "Errors not reported" }),
    },
    {
      key: "disk", label: "Disk space", value: text(find("Disk space used")),
      status: verdict("disk", { healthy: "Healthy", unchecked: "Not reported" }),
    },
    {
      key: "storage", label: "Storage", value: condition?.Wear ? `${condition.Wear} wear` : undefined, model: modelOf("storage"),
      status: verdict("storage", { healthy: "Healthy", unchecked: "Not reported" }),
    },
    {
      key: "battery", label: "Battery",
      value: condition?.BatteryHealth ? `${condition.BatteryHealth} health` : text(charge) ? `${text(charge)} charge` : undefined,
      model: modelOf("battery"),
      status: verdict("battery", { healthy: "Healthy", unchecked: "Health not reported" }),
    },
    {
      key: "thermal", label: "Thermal", value: text(find("Temperature")),
      status: verdict("thermal", { healthy: "Normal", unchecked: "Not reported" }),
    },
    {
      key: "gpu", label: "GPU", value: [gpuUtil, gpuTemp].filter(Boolean).join(" · ") || undefined, model: modelOf("gpu"),
      status: verdict("gpu", { healthy: "Normal", unchecked: "Not reported" }),
    },
    {
      key: "network", label: "Network",
      value: received || sent ? `↓ ${received ?? "—"} · ↑ ${sent ?? "—"}` : undefined, model: modelOf("network"),
      status: received || sent ? ["Throughput only", "idle"] : ["Not reported", "idle"],
    },
  ];

  const readings: Record<string, string[]> = {
    cpu: ["CPU utilization", "CPU thermal throttle"], memory: ["Memory utilization"],
    disk: ["Disk space used"], thermal: ["Temperature"],
    gpu: ["GPU utilization", "GPU temperature"], network: ["Network received", "Network sent"],
  };
  const shown = items.filter((item) => {
    // Never render a battery tile for a device with no battery reading.
    if (item.key === "battery") return Boolean(item.value) || item.status[1] !== "idle";
    return Boolean(item.value) || item.status[1] !== "idle" ||
      components.some((c) => c.type === item.key) || Boolean(readings[item.key]?.some((name) => !isIrrelevantSensor(find(name))));
  });
  if (shown.length === 0) return null;
  const cols =
    shown.length >= 8 ? "grid-cols-2 @xl/main:grid-cols-4 @5xl/main:grid-cols-8"
      : shown.length === 7 ? "grid-cols-2 @xl/main:grid-cols-4 @5xl/main:grid-cols-7"
        : shown.length === 6 ? "grid-cols-2 @xl/main:grid-cols-3 @4xl/main:grid-cols-6"
          : shown.length === 5 ? "grid-cols-2 @xl/main:grid-cols-3 @4xl/main:grid-cols-5"
            : shown.length === 4 ? "grid-cols-2 @4xl/main:grid-cols-4"
              : shown.length === 3 ? "grid-cols-1 @xl/main:grid-cols-3"
                : shown.length === 2 ? "grid-cols-2"
                  : "grid-cols-1";
  return (
    <div className={cn("grid gap-px overflow-hidden rounded-xl border bg-border shadow-2xs", cols)} data-device-subsystems="true">
      {shown.map((item) => {
        const [status, tone] = item.status;
        return (
          <div key={item.key} data-subsystem={item.key} className="flex min-w-0 flex-col justify-between gap-1 bg-card/95 px-3 py-2.5 backdrop-blur-[2px]">
            <span className="truncate text-[11px] font-medium text-muted-foreground">{item.label}</span>
            <span className="min-w-0 font-mono text-sm font-semibold [overflow-wrap:anywhere] tabular-nums">{item.value ?? "—"}</span>
            {tone === "idle"
              ? <span className="truncate text-[11px] text-muted-foreground">{status}</span>
              : <StatusText tone={tone} className="text-[11px]">{status}</StatusText>}
            {item.model && <span className="truncate text-[11px] text-muted-foreground" title={item.model}>{item.model}</span>}
          </div>
        );
      })}
    </div>
  );
}

// ---- enrolled device detail --------------------------------------------

function EnrolledDetail({ device, evaluatedAt }: { device: EnrolledDevice; evaluatedAt: string }) {
  const components = device.Components ?? [];
  const lastSequence = device.LastSequence && device.LastSequence !== "0" ? device.LastSequence : null;
  const age = device.HasSample ? secondsBetween(evaluatedAt, device.ObservedAt) : undefined;
  const hasInventory = device.InventoryAware && device.HasInventory;
  const displayedSensors = useMemo(() => subsystemDisplayedSensors(device.Sensors, device.Condition), [device.Sensors, device.Condition]);
  return <Page>
    <SectionCards items={[
      {
        label: "Status",
        value: <DeviceStatus state={stateOf(device)}>{labelOf(device)}</DeviceStatus>,
        summary: device.AgentVersion ? <>Agent <span className="font-mono">{device.AgentVersion}</span></>
          : device.HasSample ? device.Source : "No sample",
      },
      {
        label: "Last sample",
        value: device.HasSample ? (age === undefined ? <time>{utc(device.ObservedAt)}</time> : formatAge(age)) : "None",
        summary: device.HasSample ? <time className="font-mono">{utc(device.ObservedAt)}</time> : undefined,
      },
      {
        label: "Components",
        value: hasInventory ? formatCount(components.length) : "—",
        summary: hasInventory
          ? device.MissingModelCount > 0 ? `${formatCount(device.MissingModelCount)} missing model` : undefined
          : !device.InventoryAware
            ? "Not loaded"
            : device.InventoryError ? "Read failed" : "None recorded",
      },
    ]} />
    {device.RevokedAt && <Warning>Revoked at <time>{device.RevokedAt}</time>. This device can no longer submit evidence; values below are historical.</Warning>}
    {device.Freshness === "stale" && <Warning>Stale: no newer observation has been accepted. These values are historical; current device condition is unknown. Check the agent connection.</Warning>}
    {device.Freshness === "offline" && <Warning>Offline: the endpoint has not reported recently. These values are historical; current device condition is unknown. Check the agent connection.</Warning>}
    {device.Freshness === "no-sample" && <Warning>
      {lastSequence ? `The sample for sequence ${lastSequence} is no longer retained.` : "No sample has been accepted since enrollment."} Check that the endpoint agent is running.
    </Warning>}
    {device.AgentOutdated && !device.RevokedAt && <Warning>
      This device runs agent {device.AgentVersion}; the controller is {device.ControllerVersion}. Rerun the installer on the device to update it. It keeps its name and identity.
    </Warning>}
    <DeviceSubsystems sensors={device.Sensors} components={components} condition={device.Condition} />
    {!device.RevokedAt && device.Source !== "fixture" && <DevicePartsEstimate device={device.ID} />}
    <Measurements sensors={device.Sensors} exclude={displayedSensors} />
    {device.InventoryAware ? <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
        <h2 className="text-base font-medium">Component inventory</h2>
        {hasInventory && <p className="flex flex-wrap gap-x-4 text-sm text-muted-foreground">
          <span>Revision {device.InventoryRevision}, <time>{utc(device.InventoryObservedAt)}</time></span>
          <span>Hardware {device.Manufacturer
            ? <Link className="font-medium text-foreground hover:underline" href={device.InsightsURL} title="Compare issue rates for this hardware">
              {formatHardwareName(device.Manufacturer, device.HardwareModel, device.ManufactureYear)}
            </Link>
            : "not recorded"}{device.HardwareClass && `, ${device.HardwareClass}`}</span>
          <span>Group {device.GroupID ? <Link className="font-medium text-foreground hover:underline" href={device.FleetGroupURL}>{device.GroupID}</Link> : "unassigned"}</span>
          <span>Segment {device.NetworkSegmentID ? <Link className="font-medium text-foreground hover:underline" href={device.FleetSegmentURL}>{device.NetworkSegmentID}</Link> : "unassigned"}</span>
        </p>}
      </div>
      {hasInventory ? components.length > 0
        ? <ComponentsTable components={components} missingModel="Missing model metadata" deviceId={!device.RevokedAt && device.Source !== "fixture" ? device.ID : undefined} />
        : <p className="text-sm text-muted-foreground">Durable inventory contains zero component entries.</p>
        : <p className="text-sm text-muted-foreground">{device.InventoryError ? "Inventory could not be loaded; try again" : "No durable inventory revision recorded"}</p>}
    </div> : <p className="text-sm text-muted-foreground">Component inventory metadata is read through the inventory API and is not shown here.</p>}
    {device.Source !== "fixture" && <HardwareIdentity key={device.ID} deviceId={device.ID} />}
    <DeviceDisclosure label="Signature and digest">
      <FactGrid className="@xl/main:grid-cols-2">
        <Fact label="Enrolled"><time>{utc(device.EnrolledAt)}</time></Fact>
        <Fact label="Agent version">{device.AgentVersion || "Not reported by this agent"}</Fact>
        {device.HasSample && <Fact label="Received"><time>{utc(device.ReceivedAt)}</time></Fact>}
        <Fact label="Sequence">
          {device.HasSample ? device.Sequence : lastSequence ?? "—"}
          {device.HasSample && lastSequence && String(lastSequence) !== String(device.Sequence) && ` (last accepted ${lastSequence})`}
        </Fact>
        <Fact label="Signing key" valueClass="font-mono text-[13px] break-all">{device.SigningKeyID}</Fact>
        {device.RequestSHA256 && <Fact label="Request SHA-256" valueClass="font-mono text-[13px] break-all">{device.RequestSHA256}</Fact>}
      </FactGrid>
    </DeviceDisclosure>
    <DeviceLifecycle deviceId={device.ID} deviceName={device.Name} />
  </Page>;
}

// ---- enrolled inventory list -------------------------------------------

type EnrolledRow = EnrolledDevice & { ageSeconds?: number };
const rowColumn = columnsFor<EnrolledRow>();

const readingColumns = [
  ["cpu", "CPU", "CPU utilization"], ["memory", "Memory", "Memory utilization"], ["disk", "Disk used", "Disk space used"],
  ["battery", "Battery", "Battery charge"], ["temp", "Temp", "Temperature"], ["received", "Received", "Network received"],
] as const;

function EnrolledTable({ rows, evaluatedAt }: { rows: EnrolledDevice[]; evaluatedAt: string }) {
  const [view, setView] = useState("all");
  const data = useMemo<EnrolledRow[]>(() => rows.map((row) => ({ ...row, ageSeconds: row.HasSample ? secondsBetween(evaluatedAt, row.ObservedAt) : undefined })), [rows, evaluatedAt]);
  const shown = useMemo(() => view === "all" ? data : data.filter((row) => stateOf(row) === view), [data, view]);
  const hasModel = useMemo(() => rows.some((row) => Boolean(row.Manufacturer || row.HardwareModel)), [rows]);
  const hasGroup = useMemo(() => rows.some((row) => Boolean(row.GroupID)), [rows]);
  const hasAgent = useMemo(() => rows.some((row) => Boolean(row.AgentVersion)), [rows]);
  const columns = useMemo(() => {
    const present = readingColumns.filter(([, , name]) => rows.some((row) => measuredValue(row.Sensors?.find((sensor) => sensor.Name === name)) !== undefined));
    return [
      rowColumn.accessor((row) => [row.Name, row.ID].filter(Boolean).join(" "), {
        id: "id", header: "Device", filterFn: "includesString", sortFn: "alphanumeric", sortDescFirst: false, enableHiding: false,
        cell: ({ row }) => <span className="flex items-baseline gap-2">
          <DeviceLink id={row.original.ID} name={row.original.Name} href={row.original.URL} />
          {row.original.FixtureSource && <span className="fixture-badge text-xs text-muted-foreground">Fixture source</span>}
        </span>,
      }),
      rowColumn.display({
        id: "status", header: "Status", enableHiding: false,
        cell: ({ row }) => <DeviceStatus state={stateOf(row.original)}>{labelOf(row.original)}</DeviceStatus>,
      }),
      rowColumn.display({
        id: "condition", header: "Condition",
        cell: ({ row }) => {
          const d = row.original;
          if (d.RevokedAt) return <span className="text-muted-foreground">—</span>;
          if (d.Freshness !== "current") {
            return <span className="text-muted-foreground">{d.Freshness === "no-sample" ? "Check agent" : "No current reading"}</span>;
          }
          const cond = d.Condition;
          if (!cond || !cond.Reported) return <span className="text-muted-foreground">Not reported</span>;
          const tone: Tone = cond.Status === "critical" ? "bad" : cond.Status === "degraded" ? "warn" : cond.Status === "healthy" ? "good" : "idle";
          const label = cond.StatusLabel || (cond.Status === "healthy" ? "Within limits" : cond.Status);
          return tone === "idle" ? <span className="text-muted-foreground">{label}</span> : <StatusText tone={tone}>{label}</StatusText>;
        },
      }),
      ...(hasModel ? [rowColumn.accessor((row) => formatHardwareName(row.Manufacturer, row.HardwareModel), {
        id: "model", header: "Model", sortFn: "alphanumeric", sortDescFirst: false,
        cell: ({ row }) => {
          const model = formatHardwareName(row.original.Manufacturer, row.original.HardwareModel);
          return model ? <span className="block max-w-52 truncate" title={model}>{model}</span> : <span className="text-muted-foreground">—</span>;
        },
      })] : []),
      ...(hasGroup ? [rowColumn.accessor((row) => row.GroupID ?? "", {
        id: "group", header: "Group", sortFn: "alphanumeric", sortDescFirst: false,
        cell: ({ row }) => row.original.GroupID
          ? row.original.FleetGroupURL
            ? <Link className="hover:underline" href={row.original.FleetGroupURL}>{row.original.GroupID}</Link>
            : <span>{row.original.GroupID}</span>
          : <span className="text-muted-foreground">—</span>,
      })] : []),
      ...(hasAgent ? [rowColumn.accessor((row) => row.AgentVersion, {
        id: "agent", header: "Agent", sortFn: "alphanumeric", sortDescFirst: false,
        cell: ({ row }) => !row.original.AgentVersion ? <span className="text-muted-foreground">Not reported</span>
          : <span className="flex flex-col">
            <span className="font-mono text-[13px] whitespace-nowrap">{row.original.AgentVersion}</span>
            {row.original.AgentOutdated && !row.original.RevokedAt && <span className="text-xs text-muted-foreground">Update available</span>}
          </span>,
      })] : []),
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
          return !sensor || measuredValue(sensor) === undefined ? <span className="text-muted-foreground" aria-label="Not reported">—</span> : `${sensorDisplayValue(sensor)}${sensorUnit(sensor)}`;
        },
      })),
    ];
  }, [rows, hasModel, hasGroup, hasAgent]);
  const count = (state: string) => data.filter((row) => stateOf(row) === state).length;
  const align = Object.fromEntries(readingColumns.map(([id]) => [id, "right" as const]));
  const labels = {
    condition: "Condition",
    model: "Model",
    group: "Group",
    agent: "Agent",
    ...Object.fromEntries(readingColumns.map(([id, header]) => [id, header])),
  };
  return <DataTable label="Enrolled devices" className="device-list" data={shown} columns={columns} getRowId={(row) => row.ID}
    search={{ column: "id", placeholder: "Filter enrolled devices" }}
    views={[["all", "All"], ["current", "Current"], ["stale", "Stale"], ["offline", "Offline"], ["no-sample", "No sample"], ["revoked", "Revoked"]]
      .map(([value, label]) => ({ value, label, count: value === "all" ? undefined : count(value) }))}
    view={view} onViewChange={setView} align={align} columnLabels={labels} empty="No devices in this view." />;
}

function hardwareFilter(inventory: DeviceInventory): { prefix: string; name: string; firstPageHref: string } | null {
  const name = formatHardwareName(inventory.FilterManufacturer, inventory.FilterModel);
  if (!name) return null;
  const params = new URLSearchParams();
  if (inventory.FilterManufacturer) params.set("manufacturer", inventory.FilterManufacturer);
  if (inventory.FilterModel) params.set("model", inventory.FilterModel);
  return {
    prefix: inventory.FilterModel ? "Model" : "Maker",
    name,
    firstPageHref: `/console/devices?${params.toString()}`,
  };
}

function HardwareFilterChip({ inventory }: { inventory: DeviceInventory }) {
  const active = hardwareFilter(inventory);
  if (!active) return null;
  return (
    <div className="flex flex-wrap items-center gap-2" data-hardware-filter="true">
      <Badge variant="secondary" className="h-7 gap-1.5 rounded-full pr-1.5 pl-2.5 text-xs font-normal">
        <span>
          <span className="text-muted-foreground">{active.prefix}:</span>{" "}
          <span className="font-medium text-foreground">{active.name}</span>
        </span>
        <Link
          href="/console/devices"
          aria-label={`Remove ${active.prefix.toLowerCase()} filter ${active.name}`}
          className="inline-flex size-4 items-center justify-center rounded-full text-muted-foreground transition-colors hover:bg-muted-foreground/20 hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring"
        >
          <X aria-hidden="true" className="size-3" />
        </Link>
      </Badge>
    </div>
  );
}

export function InventorySummary({ inventory }: { inventory: DeviceInventory }) {
  const rows = inventory.Rows ?? [];
  const fixtures = rows.filter((row) => row.FixtureSource).length;
  const filtered = Boolean(inventory.FilterManufacturer || inventory.FilterModel);
  const [clock, setClock] = useState(() => ({ key: inventory.EvaluatedAt, fetchedAt: Date.now(), now: Date.now() }));
  useEffect(() => {
    const fetchedAt = Date.now();
    setClock({ key: inventory.EvaluatedAt, fetchedAt, now: fetchedAt });
    const timer = window.setInterval(() => {
      setClock((current) => ({ ...current, now: Date.now() }));
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [inventory.EvaluatedAt]);
  const elapsed = clock.key === inventory.EvaluatedAt ? Math.max(0, Math.floor((clock.now - clock.fetchedAt) / 1000)) : 0;
  return <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 text-xs text-muted-foreground tabular-nums">
    <span>
      <strong className="font-medium text-foreground">{formatCount(rows.length)}</strong> {filtered ? "matching" : "enrolled"} {rows.length === 1 ? "device" : "devices"} on this page
      {fixtures > 0 && <> · {formatCount(fixtures)} fixture source</>}
    </span>
    {inventory.EvaluatedAt && (
      <span data-inventory-updated="true">
        Last updated{" "}
        <time dateTime={inventory.EvaluatedAt} title={`${utc(inventory.EvaluatedAt)} UTC`}>
          {elapsed < 5 ? "just now" : formatAge(elapsed)}
        </time>
      </span>
    )}
  </div>;
}

function InventoryList({ inventory }: { inventory: DeviceInventory }) {
  return <Page>
    <HardwareFilterChip inventory={inventory} />
    <EnrolledTable rows={inventory.Rows ?? []} evaluatedAt={inventory.EvaluatedAt} />
    <NextPage href={inventory.NextURL} />
  </Page>;
}

export function DeviceInventoryView({ inventory }: { inventory: DeviceInventory }) {
  const activeFilter = hardwareFilter(inventory);
  switch (inventory.State) {
    case "error": return <Page><DeviceEmpty title="Device data could not be loaded" role="alert" href={inventory.IsDetail ? "?" : "/console/devices"} link="Try again" /></Page>;
    case "not-configured": return <Page><DeviceEmpty title="Enrolled device inventory is not configured">Configure a deployment to see its enrolled devices.</DeviceEmpty></Page>;
    case "empty":
      if (activeFilter) {
        return <Page>
          <HardwareFilterChip inventory={inventory} />
          <DeviceEmpty
            title={`No matching devices${inventory.Paged ? " after this point" : ""}`}
            href={inventory.Paged ? activeFilter.firstPageHref : "/console/devices"}
            link={inventory.Paged ? "Return to the first page" : "Show all devices"}
          >
            {!inventory.Paged && `No enrolled devices match ${activeFilter.name}.`}
          </DeviceEmpty>
        </Page>;
      }
      return <Page><DeviceEmpty title={`No enrolled devices${inventory.Paged ? " after this point" : ""}`} href={inventory.Paged ? "/console/devices" : undefined} link="Return to the first page" /></Page>;
    case "not-found": return <Page><DeviceNotFound /></Page>;
    case "invalid": return <Page><DeviceEmpty title="Device selection is not valid" href="/console/devices" link="Open enrolled devices">This device ID, page cursor or query parameter is not accepted.</DeviceEmpty></Page>;
    case "ready": return inventory.IsDetail ? inventory.Detail && <EnrolledDetail device={inventory.Detail} evaluatedAt={inventory.EvaluatedAt} /> : <InventoryList inventory={inventory} />;
  }
}

// ---- fixtures -----------------------------------------------------------

function FixtureDetail({ device, listURL }: { device: FixtureDevice; listURL: string }) {
  const inventory = device.Inventory;
  const components = inventory?.components ?? [];
  const missing = components.filter((component) => !component.model || component.missing_model).length;
  return <>
    <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
      <div className="flex flex-wrap items-baseline gap-x-2.5">
        <h2 className="text-base font-semibold">{device.Name}</h2>
        <span className="font-mono text-xs text-muted-foreground">{device.ID}</span>
      </div>
      <Link href={listURL} className="text-xs font-medium text-muted-foreground hover:text-foreground hover:underline">← Back to device list</Link>
    </div>
    <SectionCards items={[
      { label: "Status", value: <DeviceStatus state={device.State}>{device.Status}</DeviceStatus> },
      { label: "Collected at", value: <time className="font-mono text-sm font-semibold whitespace-nowrap">{utc(device.CollectedAt)} UTC</time> },
      {
        label: "Components",
        value: inventory ? formatCount(components.length) : "—",
        summary: inventory ? (missing > 0 ? `${formatCount(missing)} without model` : undefined) : "Unknown",
      },
      {
        label: "Group",
        value: <span className="truncate text-sm font-semibold">{inventory?.group_id || "Unknown"}</span>,
        summary: inventory?.network_segment_id || undefined,
      },
    ]} />
    {device.State === "offline" && <Warning>Offline fixture. These are historical measurements; current device condition is unknown. Open the live fixture to see sample readings.</Warning>}
    {device.State === "unknown" && <Warning>No telemetry has been received in this fixture. Open the live fixture to see sample readings.</Warning>}
    <Measurements sensors={device.Sensors} />
    <div className="flex flex-col gap-2.5">
      <h2 className="text-sm font-semibold">Component inventory</h2>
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
    case "ready": return devices.IsDetail ? devices.Detail && <FixtureDetail device={devices.Detail} listURL={devices.ListURL} /> : <FixtureList rows={devices.Rows ?? []} />;
  }
}

export function DeviceFixturesView({ devices }: { devices: DeviceFixtures }) {
  return <Page>
    <div className="fixture-context sticky top-(--header-height) z-10 flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 rounded-lg border bg-card/95 px-3 py-1.5 text-xs backdrop-blur-sm" role="note">
      <div className="flex flex-wrap items-baseline gap-x-2 text-muted-foreground">
        <strong className="fixture-badge font-semibold text-foreground">Fixture data</strong>
        <span>Synthetic samples <time className="font-mono">{devices.FixedTime}</time></span>
      </div>
      <LinkTabs label="Fixture scenarios" variant="pills" className="gap-1 [&_a]:min-h-6 [&_a]:px-2 [&_a]:py-0.5 [&_a]:text-[11px]" tabs={(devices.Scenarios ?? []).map((scenario) => ({ href: scenario.URL, label: scenario.Label, current: scenario.Selected }))} />
    </div>
    <FixtureContent devices={devices} />
  </Page>;
}
