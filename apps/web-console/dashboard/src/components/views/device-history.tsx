"use client";

import Link from "next/link";
import { useMemo, type ReactNode } from "react";
import { ChevronDown } from "lucide-react";
import { Bar, BarChart, CartesianGrid, LabelList, XAxis, YAxis } from "recharts";
import { columnsFor, DataTable } from "@/components/data-table";
import { SectionCards } from "@/components/section-cards";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, CardAction } from "@/components/ui/card";
import { ChartContainer, ChartLegend, ChartLegendContent, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { StatusText } from "@/components/status-text";
import { formatCount } from "@/lib/format";
import { parsePercent } from "@/components/views/view-kit";
import {
  DeviceEmpty, DeviceNotFound, DeviceStatus, Fact, FactGrid, NextPage, Page, SensorList, WindowPicker, Warning,
  measuredValue, sensorDisplayValue, sensorUnit, utc, type Sensor, type TimeWindow,
} from "./device-ui";
import { DeviceTimeChart, type TimeSeries } from "./device-time-chart";

type HistorySample = {
  Startup?: { started_at: string; duration_ms: number | null; restart: "unknown" | "unclean" } | null;
  Sequence: number | string;
  Source: string;
  FixtureSource: boolean;
  ObservedAt: string;
  ReceivedAt: string;
  RequestSHA256: string;
  Sensors: Sensor[] | null;
  Measured: string;
  Denied: string[] | null;
  LogRefs: { ID: string; SHA256: string; WindowStart: string; WindowEnd: string; ByteSize: number | string }[] | null;
};

type HistoryState = "ready" | "empty" | "not-configured" | "not-found" | "invalid" | "error";

export type DeviceHistory = TimeWindow & {
  State: HistoryState;
  DeviceID: string;
  DeviceURL: string;
  Samples: HistorySample[] | null;
  NextURL: string;
  Paged: boolean;
  MaxWindow: string;
};

type MeasurementSeries = { id: string; label: string; unit: string; fixture: boolean; values: Map<number, number> };

function telemetrySeries(samples: HistorySample[]): TimeSeries[] {
  const series = new Map<string, MeasurementSeries>();
  const times = new Map<boolean, Set<number>>();
  for (const sample of samples) {
    const at = Date.parse(sample.ObservedAt);
    if (!Number.isFinite(at)) continue;
    const fixture = sample.FixtureSource;
    const observedTimes = times.get(fixture) ?? new Set<number>();
    observedTimes.add(at);
    times.set(fixture, observedTimes);
    for (const reading of sample.Sensors ?? []) {
      const value = Number(reading.Value);
      if (!reading.Measured || !reading.Value.trim() || !Number.isFinite(value)) continue;
      const id = JSON.stringify([reading.Name, reading.Unit, fixture]);
      const item = series.get(id) ?? {
        id, label: `${reading.Name}${fixture ? " · Fixture" : ""}`, unit: reading.Unit, fixture, values: new Map<number, number>(),
      };
      if (!item.values.has(at)) item.values.set(at, value);
      series.set(id, item);
    }
  }

  const charts: TimeSeries[] = [];
  for (const item of series.values()) {
    if (item.values.size < 2) continue;
    const points = Array.from(times.get(item.fixture) ?? [], (at) => ({ at, value: item.values.get(at) ?? null }));
    charts.push({ id: item.id, label: item.label, unit: item.unit, points: points.sort((a, b) => a.at - b.at) });
  }
  return charts;
}

function Heading({ children, aside }: { children: ReactNode; aside?: ReactNode }) {
  return <div className="flex flex-wrap items-baseline justify-between gap-2">
    <h2 className="text-base font-medium">{children}</h2>
    {aside}
  </div>;
}

// ---- telemetry history ---------------------------------------------------

function SampleSheet({ sample }: { sample: HistorySample }) {
  const denied = sample.Denied ?? [];
  const evidence = sample.LogRefs ?? [];
  return <Sheet>
    <SheetTrigger asChild><Button type="button" variant="ghost" size="sm" aria-label={`Measurements and evidence for ${sample.ObservedAt}`}>Details</Button></SheetTrigger>
    <SheetContent side="right" className="overflow-y-auto sm:max-w-xl">
      <SheetHeader>
        <SheetTitle>Sample <time>{sample.ObservedAt}</time></SheetTitle>
        <SheetDescription>{sample.Measured || "Measurements and evidence from one signed sample."}</SheetDescription>
      </SheetHeader>
      <div className="grid gap-5 px-4 pb-6">
        <FactGrid className="@xl/main:grid-cols-2">
          <Fact label="Received"><time>{sample.ReceivedAt}</time></Fact>
          <Fact label="Source">{sample.Source}{sample.FixtureSource && <> <span className="fixture-badge text-xs font-normal text-muted-foreground">Fixture source</span></>}</Fact>
          <Fact label="Sequence">{sample.Sequence}</Fact>
          <Fact label="Request SHA-256" className="col-span-2" valueClass="font-mono text-xs break-all">{sample.RequestSHA256}</Fact>
        </FactGrid>
        {denied.length > 0 && <Warning>Collection permission was denied for {denied.join(", ")}. Those values are unknown, not zero.</Warning>}
        <SensorList sensors={sample.Sensors} className="@xl/main:grid-cols-2" />
        <div className="grid gap-2">
          <h3 className="text-sm font-medium">Error evidence</h3>
          {evidence.length ? <ul className="log-refs grid gap-2 text-xs">
            {evidence.map((item) => <li key={item.ID} className="break-all">{item.ID}: {item.ByteSize} bytes from <time>{item.WindowStart}</time> to <time>{item.WindowEnd}</time>; SHA-256 <span className="font-mono">{item.SHA256}</span></li>)}
          </ul> : <p className="text-sm text-muted-foreground">No error evidence was attached to this sample.</p>}
        </div>
      </div>
    </SheetContent>
  </Sheet>;
}

type SampleRow = HistorySample & { at: number };
const sampleColumn = columnsFor<SampleRow>();

function ObservedStarts({ samples }: { samples: HistorySample[] }) {
  const starts = new Map<string, NonNullable<HistorySample["Startup"]>>();
  for (const { Startup: boot, FixtureSource } of samples) {
    if (!boot || FixtureSource) continue;
    const prior = starts.get(boot.started_at);
    starts.set(boot.started_at, {
      ...boot, duration_ms: prior?.duration_ms ?? boot.duration_ms,
      restart: prior?.restart === "unclean" ? "unclean" : boot.restart,
    });
  }
  if (!starts.size) return null;
  return <Card>
    <CardHeader><CardTitle>Windows starts</CardTitle><CardDescription>Distinct starts observed in the samples on this page.</CardDescription></CardHeader>
    <CardContent><ul className="divide-y">
      {Array.from(starts.values()).map(boot => <li key={boot.started_at} className="flex flex-wrap justify-between gap-2 py-2 text-sm">
        <time dateTime={boot.started_at}>{new Date(boot.started_at).toUTCString()}</time>
        <span>{boot.duration_ms == null ? "Duration unknown" : `${(boot.duration_ms / 1000).toFixed(1)} s`}</span>
        <span>{boot.restart === "unclean" ? "After unclean shutdown" : "Previous shutdown unknown"}</span>
      </li>)}
    </ul></CardContent>
  </Card>;
}

function SamplesTable({ samples }: { samples: HistorySample[] }) {
  const data = useMemo<SampleRow[]>(() => samples.map((sample) => ({ ...sample, at: Date.parse(sample.ObservedAt) })), [samples]);
  const sensorNames = useMemo(() => {
    const names: string[] = [];
    for (const sample of samples) for (const sensor of sample.Sensors ?? []) {
      if (measuredValue(sensor) !== undefined && !names.includes(sensor.Name)) names.push(sensor.Name);
    }
    return names;
  }, [samples]);
  const columns = useMemo(() => [
    sampleColumn.accessor((row) => row.at, {
      id: "observed", header: "Observed (UTC)", sortFn: "basic", sortDescFirst: true, enableHiding: false,
      cell: ({ row }) => <time className="font-mono text-[13px] whitespace-nowrap" dateTime={row.original.ObservedAt}>{utc(row.original.ObservedAt)}</time>,
    }),
    sampleColumn.accessor((row) => row.Source, {
      id: "source", header: "Source", sortFn: "alphanumeric", sortDescFirst: false,
      cell: ({ row }) => <span className="whitespace-nowrap">{row.original.Source}{row.original.FixtureSource && <span className="fixture-badge ml-2 text-xs text-muted-foreground">Fixture source</span>}</span>,
    }),
    sampleColumn.display({ id: "sequence", header: "Sequence", cell: ({ row }) => row.original.Sequence }),
    ...sensorNames.map((name, index) => sampleColumn.display({
      id: `sensor${index}`, header: name.replace(/ (utilization|space used|charge)$/i, "").replace(/^Network /, ""),
      cell: ({ row }) => {
        const sensor = row.original.Sensors?.find((item) => item.Name === name);
        return !sensor || measuredValue(sensor) === undefined ? <span className="text-muted-foreground" aria-label="Not reported">—</span> : `${sensorDisplayValue(sensor)}${sensorUnit(sensor)}`;
      },
    })),
    sampleColumn.display({
      id: "collection", header: "Collection", enableHiding: false,
      cell: ({ row }) => (row.original.Denied ?? []).length > 0 ? <StatusText tone="warn" className="whitespace-nowrap">Collection denied</StatusText> : <span className="text-muted-foreground">—</span>,
    }),
    sampleColumn.display({ id: "details", header: () => <span className="sr-only">Details</span>, enableHiding: false, cell: ({ row }) => <SampleSheet sample={row.original} /> }),
  ], [sensorNames]);
  const align = { sequence: "right" as const, ...Object.fromEntries(sensorNames.map((_, index) => [`sensor${index}`, "right" as const])) };
  const labels = { source: "Source", sequence: "Sequence", ...Object.fromEntries(sensorNames.map((name, index) => [`sensor${index}`, name])) };
  return <DataTable label="Samples" className="history-list" data={data} columns={columns} getRowId={(row) => row.RequestSHA256 || String(row.Sequence)}
    align={align} columnLabels={labels} empty="No samples." />;
}

export function HistoryView({ history }: { history: DeviceHistory }) {
  const action = `${history.DeviceURL}/history`;
  switch (history.State) {
    case "error": return <Page><DeviceEmpty title="History could not be loaded" role="alert" href={action} link="Try again">The durable history could not be read. Samples may exist but are unavailable.</DeviceEmpty></Page>;
    case "not-configured": return <Page><DeviceEmpty title="Device history is not configured">This controller has no deployment configured, so no history can be read.</DeviceEmpty></Page>;
    case "not-found": return <Page><DeviceNotFound /></Page>;
    case "invalid": return <Page><DeviceEmpty title="History selection is not valid" href={action} link="Open the last 24 hours">Use RFC 3339 timestamps with a start before the end and at most {history.MaxWindow} apart. Use the page links for pagination.</DeviceEmpty></Page>;
  }
  const samples = history.Samples ?? [];
  return <Page>
    <WindowPicker window={history} label="History window" action={action} />
    {history.State === "empty" ? <DeviceEmpty title={`No samples ${history.Paged ? "after this point" : "in this window"}`}>
      No signed sample was observed in this window. Try a wider window.
    </DeviceEmpty> : <>
      <DeviceTimeChart title="Measurements over time" selector="Measurement unit" series={telemetrySeries(samples)} />
      <ObservedStarts samples={samples} />
      <SamplesTable samples={samples} />
      <NextPage href={history.NextURL} />
    </>}
  </Page>;
}

// ---- predictions ---------------------------------------------------------

type PredictionModel = { version: string; sha256: string; policy_version: string; evaluation_sha256: string };
type PredictionEvidence = {
  Sequence: number | string;
  CollectedAt: string;
  ReceivedAt: string;
  PayloadSHA256: string;
  RequestSHA256: string;
  Source: string;
  TelemetrySchema: string;
  FixtureSource: boolean;
  HistoryURL: string;
};
type SignalCoverageGroup = {
  Group: string;
  Label: string;
  Evaluated: boolean;
  Reason: string;
  ReasonLabel: string;
  Detail: string;
};
type SignalCoverage = {
  EvaluatedCount: number;
  ExpectedCount: number;
  Summary: string;
  MissingSummary: string;
  Groups: SignalCoverageGroup[] | null;
};
type DeterministicAssessment = {
  Status: string;
  StatusLabel: string;
  Reason: string;
  Coverage: SignalCoverage;
};
type PredictionRecord = {
  ID: number | string;
  AsOf: string;
  RecordedAt: string;
  ExpiresAt: string;
  Status: string;
  StatusLabel: string;
  RiskKnown: boolean;
  Risk: string;
  Horizon: string;
  UnknownReason: string;
  UnknownExplanation: string;
  UnknownWaiting: boolean;
  Expired: boolean;
  StaleEvidence: boolean;
  RuleReason: string;
  RulesVersion: string;
  ModelStatus: string;
  ModelError: string;
  Model: PredictionModel | null;
  Evidence: PredictionEvidence | null;
  Features?: { feature_version: string; window_start: string; window_end: string; status: string; feature_count: number };
  FeatureExplanation: string;
  FaultExplanation: string;
  Coverage?: SignalCoverage | null;
  Forecasts: { Category: string; Risk: string; Horizon: string }[] | null;
};
type PredictionCurrent = Pick<PredictionRecord, "Status" | "StatusLabel" | "RiskKnown" | "Risk" | "Horizon" | "UnknownReason" | "UnknownExplanation" | "UnknownWaiting" | "Expired"> & {
  EvaluatedAt: string;
  Record: PredictionRecord;
};
type ConditionCounter = { Label: string; Value: string; Unit: string; Known: boolean; Status: string; StatusLabel: string; Rule: string; Missing: string };
type ConditionGroup = { Kind: string; Domain?: string; Title: string; Subtitle: string; Status: string; StatusLabel: string; Rows: ConditionCounter[] | null };
type CPUWindow = { Label: string; Average: string; Peak: string; Known: boolean; Partial: boolean; Samples: number };
type Condition = {
  State: "ready" | "not-reported" | "no-sample" | "error";
  RulesVersion: string;
  Status: string;
  StatusLabel: string;
  Stale: boolean;
  OperationalStatus?: string;
  OperationalStatusLabel?: string;
  SampleAt: string;
  FixtureSource: boolean;
  Groups: ConditionGroup[] | null;
  CPUShort: CPUWindow;
  CPULong: CPUWindow;
};
type FaultRecurrenceRow = {
  Type: string;
  Recurrence: string;
  RecurrenceLabel: string;
  CountChange: string;
  CurrentReports: number;
  BaselineReports: number;
  CurrentDays: number;
  BaselineDays: number;
  DuplicateReports: number;
};
type FaultRecurrence = {
  State: "ready" | "error";
  CurrentSampled: number;
  CurrentDays: number;
  CurrentSufficient: boolean;
  BaselineSampled: number;
  BaselineDays: number;
  BaselineSufficient: boolean;
  RecurrentCount: number;
  Rows: FaultRecurrenceRow[] | null;
};

export type DevicePredictions = TimeWindow & {
  State: HistoryState | "denied";
  DeviceID: string;
  DeviceURL: string;
  MaxWindow: string;
  Current: PredictionCurrent | null;
  Assessment?: DeterministicAssessment | null;
  Condition: Condition | null;
  FaultRecurrence?: FaultRecurrence | null;
  Records: PredictionRecord[] | null;
  NextURL: string;
  Paged: boolean;
};

const riskPattern = /^(\d+(?:\.\d+)?)% failure probability$/;

function predictionSeries(records: PredictionRecord[]): TimeSeries[] {
  const series = new Map<string, { label: string; version: string; values: Map<number, number> }>();
  for (const record of records) {
    if (!record.RiskKnown || record.StaleEvidence || !record.Model?.sha256 || !record.Evidence) continue;
    const risk = riskPattern.exec(record.Risk);
    const at = Date.parse(record.AsOf);
    if (!risk || !Number.isFinite(at)) continue;
    const value = Number(risk[1]);
    if (value > 100 || !Number.isFinite(value)) continue;
    const fixture = record.Evidence.FixtureSource;
    const id = JSON.stringify([record.Horizon, record.Model.sha256, fixture]);
    const item = series.get(id) ?? {
      label: `${record.Horizon}${fixture ? " · Fixture" : ""}`, version: record.Model.version, values: new Map<number, number>(),
    };
    if (!item.values.has(at)) item.values.set(at, value);
    series.set(id, item);
  }
  const kept = Array.from(series).filter(([, item]) => item.values.size > 1);
  // Name the model only when two models share a horizon; otherwise it is noise.
  const shared = (label: string) => kept.filter(([, other]) => other.label === label).length > 1;
  return kept.map(([id, item]) => ({
    id, label: shared(item.label) ? `${item.label} · ${item.version}` : item.label, unit: "%", points: Array.from(item.values, ([at, value]) => ({ at, value })).sort((a, b) => a.at - b.at),
  }));
}

function Risk({ known, children, className }: { known: boolean; children: ReactNode; className?: string }) {
  return <span className={`prediction-risk ${className ?? ""}`} data-known={known}>{children}</span>;
}

function PredictionFacts({ record }: { record: PredictionRecord }) {
  const evidence = record.Evidence;
  const model = record.Model;
  return <div className="grid gap-5">
    <FactGrid className="@xl/main:grid-cols-2">
      <Fact label="Failure risk"><Risk known={record.RiskKnown}>{record.Risk}</Risk></Fact>
      <Fact label="Horizon">{record.Horizon}</Fact>
      <Fact label="Assessed at"><time>{record.AsOf}</time></Fact>
      <Fact label="Recorded at"><time>{record.RecordedAt}</time></Fact>
      <Fact label="Expires at">{record.ExpiresAt ? <time>{record.ExpiresAt}</time> : "No expiry: no evidence"}</Fact>
      <Fact label="Rule">{record.RuleReason} ({record.RulesVersion})</Fact>
      {record.Features?.feature_version && <Fact label="Feature set">{record.Features.feature_version}</Fact>}
      {record.Coverage && <Fact label="Signal coverage" className="col-span-2">{record.Coverage.Summary}</Fact>}
    </FactGrid>
    <UnknownNote text={record.UnknownExplanation} waiting={record.UnknownWaiting} />
    {record.Expired && <Warning>Expired reference: this assessment passed its expiry and does not describe current health.</Warning>}
    <div className="grid gap-2">
      <h3 className="text-sm font-medium">Model</h3>
      {model ? <FactGrid className="@xl/main:grid-cols-2">
        <Fact label="Model">{model.version}</Fact>
        <Fact label="Model status">{record.ModelStatus}</Fact>
        <Fact label="Promotion policy">{model.policy_version}</Fact>
        <Fact label="Model SHA-256" className="col-span-2" valueClass="font-mono text-xs break-all">{model.sha256}</Fact>
        <Fact label="Evaluation report SHA-256" className="col-span-2" valueClass="font-mono text-xs break-all">{model.evaluation_sha256}</Fact>
      </FactGrid> : <p className="text-sm text-muted-foreground">No model reference. Status {record.ModelStatus}{record.ModelError && ` (${record.ModelError})`}.</p>}
    </div>
    <div className="grid gap-2">
      <h3 className="text-sm font-medium">Explanation</h3>
      <p className="prediction-features text-sm text-muted-foreground">{record.FeatureExplanation}</p>
      <p className="prediction-faults text-sm text-muted-foreground">{record.FaultExplanation}</p>
      {!!record.Forecasts?.length && <ul className="prediction-forecasts grid gap-1 text-sm">
        {record.Forecasts.map((forecast) => <li key={`${forecast.Category}/${forecast.Horizon}`}>{forecast.Category}: {forecast.Risk} within {forecast.Horizon}</li>)}
      </ul>}
    </div>
    <div className="grid gap-2">
      <h3 className="text-sm font-medium">Evidence</h3>
      {evidence ? <>
        <FactGrid className="prediction-evidence @xl/main:grid-cols-2">
          <Fact label="Sample" className="col-span-2">Sequence {evidence.Sequence}, observed <time>{evidence.CollectedAt}</time>, received <time>{evidence.ReceivedAt}</time></Fact>
          <Fact label="Source">{evidence.Source}{evidence.FixtureSource && <> <span className="fixture-badge text-xs font-normal text-muted-foreground">Fixture source</span></>}</Fact>
          <Fact label="Schema">{evidence.TelemetrySchema}</Fact>
          <Fact label="Payload SHA-256" className="col-span-2" valueClass="font-mono text-xs break-all">{evidence.PayloadSHA256}</Fact>
          <Fact label="Request SHA-256" className="col-span-2" valueClass="font-mono text-xs break-all">{evidence.RequestSHA256}</Fact>
        </FactGrid>
        <Link className="text-sm font-medium hover:underline" href={evidence.HistoryURL}>Open the evidence sample in telemetry history →</Link>
      </> : <p className="text-sm text-muted-foreground">No telemetry evidence existed at or before this assessment.</p>}
    </div>
  </div>;
}

function PredictionSheet({ record, label = "Details" }: { record: PredictionRecord; label?: string }) {
  return <Sheet>
    <SheetTrigger asChild><Button type="button" variant={label === "Details" ? "ghost" : "link"} size="sm" className={label === "Details" ? undefined : "h-auto p-0"}>{label}</Button></SheetTrigger>
    <SheetContent side="right" className="overflow-y-auto sm:max-w-xl">
      <SheetHeader>
        <SheetTitle>Assessment <time>{record.AsOf}</time></SheetTitle>
        <SheetDescription><DeviceStatus state={record.Status}>{record.StatusLabel}</DeviceStatus></SheetDescription>
      </SheetHeader>
      <div className="px-4 pb-6"><PredictionFacts record={record} /></div>
    </SheetContent>
  </Sheet>;
}

const recordColumn = columnsFor<PredictionRecord>();
const recordColumns = [
  recordColumn.accessor((row) => Date.parse(row.AsOf), {
    id: "asOf", header: "Assessed (UTC)", sortFn: "basic", sortDescFirst: true, enableHiding: false,
    cell: ({ row }) => <time className="font-mono text-[13px] whitespace-nowrap" dateTime={row.original.AsOf}>{utc(row.original.AsOf)}</time>,
  }),
  recordColumn.display({
    id: "status", header: "Health", enableHiding: false,
    cell: ({ row }) => <span className="flex items-baseline gap-2 whitespace-nowrap">
      <DeviceStatus state={row.original.Status}>{row.original.StatusLabel}</DeviceStatus>
      {row.original.Evidence?.FixtureSource && <StatusText tone="idle">Fixture</StatusText>}
      {row.original.Expired && <StatusText tone="warn" className="text-xs">Expired</StatusText>}
    </span>,
  }),
  recordColumn.display({
    id: "risk", header: "Failure risk",
    cell: ({ row }) => <Risk known={row.original.RiskKnown} className={row.original.RiskKnown ? "whitespace-nowrap" : "text-muted-foreground"}>{row.original.Risk}</Risk>,
  }),
  recordColumn.accessor((row) => row.Horizon, { id: "horizon", header: "Horizon", sortFn: "alphanumeric", sortDescFirst: false, cell: ({ row }) => <span className="whitespace-nowrap">{row.original.Horizon}</span> }),
  recordColumn.display({ id: "details", header: () => <span className="sr-only">Details</span>, enableHiding: false, cell: ({ row }) => <PredictionSheet record={row.original} /> }),
];

const forecastConfig = { value: { label: "Failure probability", color: "var(--chart-1)" } } satisfies ChartConfig;

function ForecastChart({ record }: { record: PredictionRecord }) {
  const data = (record.Forecasts ?? []).flatMap((forecast) => {
    const risk = riskPattern.exec(forecast.Risk);
    return risk ? [{ label: `${forecast.Category} · ${forecast.Horizon}`, value: Number(risk[1]) }] : [];
  });
  if (!data.length) return null;
  return <Card className="@container/card flex min-w-0 flex-col gap-2 py-3.5">
    <CardHeader className="items-center">
      <CardTitle className="text-sm font-semibold"><h2>Failure probability by category</h2></CardTitle>
      <CardAction className="font-mono text-xs text-muted-foreground"><time>{utc(record.AsOf)}</time> UTC</CardAction>
    </CardHeader>
    <CardContent className="flex-1">
      <ChartContainer config={forecastConfig} className="aspect-auto w-full" style={{ height: 56 + data.length * 40 }} aria-label="Failure probability by category">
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

const cpuConfig = {
  average: { label: "Average", color: "var(--chart-1)" },
  peak: { label: "Peak", color: "var(--chart-3)" },
} satisfies ChartConfig;

function CpuChart({ group, condition }: { group: ConditionGroup; condition: Condition }) {
  const windows = [condition.CPUShort, condition.CPULong];
  const data = windows.flatMap((window) => {
    const average = window.Known ? parsePercent(window.Average) : undefined;
    const peak = window.Known ? parsePercent(window.Peak) : undefined;
    return average === undefined && peak === undefined ? [] : [{ window: window.Label, average, peak }];
  });
  const rules = (group.Rows ?? []).map((row) => row.Rule).filter(Boolean);
  if (!data.length) return <p className="text-sm text-muted-foreground">No CPU load samples were available in either window.</p>;
  if (data.every(({ average, peak }) => average === 0 && peak === 0)) {
    return <p className="text-sm text-muted-foreground">CPU load averaged and peaked at 0% in {data.length === 2 ? "both windows" : data[0].window.toLowerCase()}.</p>;
  }
  return <Card className="condition-card @container/card min-w-0 gap-2 py-3.5" data-kind={group.Kind} data-state={group.Status}>
    <CardHeader className="items-center">
      <CardTitle className="text-sm font-semibold"><h3>{group.Title}</h3></CardTitle>
      <CardAction className="flex items-center gap-3 text-xs">
        <span className="text-muted-foreground tabular-nums">{windows.map((window) => `${window.Label.toLowerCase()}: ${window.Known ? `${formatCount(window.Samples)}${window.Partial ? " (partial)" : ""}` : "0"}`).join(" · ")}</span>
        {!condition.Stale && <DeviceStatus state={group.Status}>{group.Status === "unknown" ? "Collect more samples" : group.StatusLabel}</DeviceStatus>}
      </CardAction>
    </CardHeader>
    <CardContent>
      <ChartContainer config={cpuConfig} className="aspect-auto h-[200px] w-full" aria-label="Processor load, average and peak">
        <BarChart accessibilityLayer data={data} margin={{ left: 0, right: 8 }}>
          <CartesianGrid vertical={false} />
          <XAxis dataKey="window" tickLine={false} axisLine={false} tickMargin={8} />
          <YAxis domain={[0, 100]} width={44} tickLine={false} axisLine={false} tickFormatter={(value: number) => `${value}%`} />
          <ChartTooltip cursor={false} content={<ChartTooltipContent indicator="dashed" formatter={(value, name) => <span className="flex w-full items-center justify-between gap-4">
            <span className="text-muted-foreground">{cpuConfig[name as keyof typeof cpuConfig]?.label ?? name}</span><span className="font-mono tabular-nums">{value}%</span></span>} />} />
          <ChartLegend content={<ChartLegendContent />} />
          <Bar dataKey="average" fill="var(--color-average)" radius={4} isAnimationActive={false} />
          <Bar dataKey="peak" fill="var(--color-peak)" radius={4} isAnimationActive={false} />
        </BarChart>
      </ChartContainer>
    </CardContent>
    {rules.length > 0 && <CardFooter className="text-sm text-muted-foreground">{rules[0]}</CardFooter>}
  </Card>;
}

type CounterRow = ConditionCounter & { group: string; key: string };
const counterColumn = columnsFor<CounterRow>();
const counterColumns = [
  counterColumn.accessor((row) => row.group, {
    id: "group", header: "Component", filterFn: "includesString", sortFn: "alphanumeric", sortDescFirst: false, enableHiding: false,
    cell: ({ row }) => <span className="whitespace-nowrap font-medium">{row.original.group}</span>,
  }),
  counterColumn.accessor((row) => row.Label, { id: "counter", header: "Counter", sortFn: "alphanumeric", sortDescFirst: false, cell: ({ row }) => <span className="whitespace-nowrap">{row.original.Label}</span> }),
  counterColumn.display({
    id: "value", header: "Value",
    cell: ({ row }) => row.original.Known ? <span className="whitespace-nowrap">{row.original.Value}{row.original.Unit}</span> : <span className="text-muted-foreground">{row.original.Missing || "No reading"}</span>,
  }),
  counterColumn.display({
    id: "status", header: "Status", enableHiding: false,
    cell: ({ row }) => <DeviceStatus state={row.original.Status}>{row.original.Status === "unknown" ? "Ungraded" : row.original.StatusLabel}</DeviceStatus>,
  }),
  counterColumn.display({
    id: "rule", header: "Rule",
    cell: ({ row }) => <span className="block max-w-md truncate text-muted-foreground" title={`${row.original.Missing ? `${row.original.Missing}. ` : ""}${row.original.Rule}`}>
      {row.original.Rule}</span>,
  }),
];

function formatLifeMonths(months: number) {
  if (months <= 0) return "Replace now";
  if (months < 1) return "Under 1 month";
  if (months < 23.5) {
    const m = Math.round(months);
    return `~${m} ${m === 1 ? "month" : "months"}`;
  }
  if (months > 60) return "5+ years";
  return `~${(months / 12).toFixed(1)} years`;
}

type LifeItem = {
  key: string;
  label: string;
  value: string;
  months: number;
  tone: "bad" | "warn" | "good";
  detail: string;
};

function estimateRemainingLife(hardwareGroups: ConditionGroup[]): LifeItem[] {
  const items: LifeItem[] = [];
  const parseNum = (row?: ConditionCounter) => {
    if (!row || !row.Known) return undefined;
    const n = parseFloat(row.Value);
    return Number.isFinite(n) ? n : undefined;
  };
  const findRow = (group: ConditionGroup, pattern: RegExp) => (group.Rows ?? []).find((r) => pattern.test(r.Label));

  for (const group of hardwareGroups) {
    const label = group.Subtitle ? `${group.Title} (${group.Subtitle})` : group.Title;
    if (group.Kind === "battery") {
      const health = parseNum(findRow(group, /battery health/i));
      const cycles = parseNum(findRow(group, /charge cycles/i));
      if (health === undefined) continue;
      if (health <= 60) {
        items.push({ key: label, label, value: "Replace now", months: 0, tone: "bad", detail: `${health}% capacity (below 60% threshold)` });
      } else if (health < 100 && cycles && cycles > 0) {
        const lossPerCycle = (100 - health) / cycles;
        const remainingCycles = (health - 60) / lossPerCycle;
        const months = remainingCycles / 30.4375;
        items.push({
          key: label,
          label,
          value: formatLifeMonths(months),
          months,
          tone: months < 12 ? "warn" : "good",
          detail: `${health}% capacity · ~${formatCount(Math.round(remainingCycles))} cycles at 1/day`,
        });
      }
    } else if (group.Kind === "storage") {
      const wear = parseNum(findRow(group, /endurance used/i));
      const poh = parseNum(findRow(group, /power-on hours/i));
      const critRow = (group.Rows ?? []).find((r) => r.Status === "critical");
      if (critRow || (wear !== undefined && wear >= 100)) {
        items.push({
          key: label,
          label,
          value: "Replace now",
          months: 0,
          tone: "bad",
          detail: critRow ? `${critRow.Label}: ${critRow.Value}${critRow.Unit}` : `${wear}% endurance used`,
        });
      } else if (wear !== undefined && wear > 0 && poh && poh > 0) {
        const remainingHours = ((100 - wear) / wear) * poh;
        const months = remainingHours / (8 * 30.4375);
        items.push({
          key: label,
          label,
          value: formatLifeMonths(months),
          months,
          tone: months < 12 ? "warn" : "good",
          detail: `${wear}% endurance used · ~${formatCount(Math.round(remainingHours))}h at 8 h/day`,
        });
      }
    }
  }
  return items;
}

function RemainingLifeStrip({ hardwareGroups }: { hardwareGroups: ConditionGroup[] }) {
  const items = estimateRemainingLife(hardwareGroups);
  if (!items.length) return null;
  const limiting = items.reduce((min, item) => (item.months < min.months ? item : min), items[0]!);
  const overallTone = limiting.tone === "bad" ? "critical" : limiting.tone === "warn" ? "degraded" : "healthy";
  return (
    <div className="-mx-4 lg:-mx-6" data-remaining-life="true">
      <SectionCards
        items={[
          {
            label: "Estimated life of measured parts",
            value: <DeviceStatus state={overallTone}>{limiting.value}</DeviceStatus>,
            summary: items.length > 1 ? `Limited by ${limiting.label}` : limiting.detail,
          },
          ...items.map((item) => ({
            label: item.label,
            value: <DeviceStatus state={item.tone === "bad" ? "critical" : item.tone === "warn" ? "degraded" : "healthy"}>{item.value}</DeviceStatus>,
            summary: item.detail,
          })),
        ]}
      />
    </div>
  );
}

function ConditionDetails({ condition }: { condition: Condition }) {
  const groups = condition.Groups ?? [];
  const isOperational = (group: ConditionGroup) =>
    group.Domain === "operational_pressure" ||
    (!group.Domain && ["cpu", "memory", "disk", "thermal", "gpu"].includes(group.Kind));
  const hardwareGroups = groups.filter((group) => !isOperational(group));
  const operationalGroups = groups.filter(isOperational);
  const cpu = operationalGroups.find((group) => group.Kind === "cpu");
  const toCounterRows = (list: ConditionGroup[]) => list.flatMap((group) => (group.Rows ?? []).map((row): CounterRow => ({
    ...row, group: `${group.Title}${group.Subtitle ? ` · ${group.Subtitle}` : ""}`, key: `${group.Domain ?? ""}/${group.Kind}/${group.Title}/${group.Subtitle}/${row.Label}`,
  })));
  const hardwareCounters = toCounterRows(hardwareGroups);
  const operationalCounters = toCounterRows(operationalGroups.filter((group) => group.Kind !== "cpu"));
  return <section className="condition flex flex-col gap-4" aria-labelledby="condition-heading">
    <Heading aside={!condition.Stale && condition.State === "ready" && <DeviceStatus state={condition.Status}>{condition.Status === "healthy" ? "Reported wear within limits" : condition.Status === "unknown" ? "No graded readings" : condition.StatusLabel}</DeviceStatus>}>
      <span id="condition-heading" title={`Checked against ${condition.RulesVersion} hardware wear thresholds.`}>Component condition (hardware wear)</span>
    </Heading>
    {condition.State === "error" ? <Warning>Component condition could not be read. Refresh to retry.</Warning>
      : condition.State === "no-sample" ? <Warning>No sample is retained. Check the endpoint agent and its connection.</Warning>
        : <>
          {condition.State === "not-reported" ? <Warning>
            The latest sample, observed <time>{condition.SampleAt}</time>, carries no battery or storage condition.
          </Warning> : <p className="text-sm text-muted-foreground">Hardware counters observed <time>{condition.SampleAt}</time>.</p>}
          {!condition.Stale && !condition.FixtureSource && <RemainingLifeStrip hardwareGroups={hardwareGroups} />}
          {hardwareCounters.length > 0 && <DataTable label="Hardware wear counters" data={hardwareCounters} columns={counterColumns} getRowId={(row) => row.key}
            columnLabels={{ counter: "Counter", value: "Value", rule: "Rule" }} empty="No hardware counters." />}
          {(cpu || operationalCounters.length > 0) && <div className="flex flex-col gap-3 pt-2">
            <Heading aside={!condition.Stale && condition.OperationalStatus && <DeviceStatus state={condition.OperationalStatus}>{condition.OperationalStatus === "unknown" ? "Insufficient readings" : condition.OperationalStatusLabel}</DeviceStatus>}>
              <span title="Workload, capacity, and thermal load kept separate from hardware wear.">Operational &amp; thermal load</span>
            </Heading>
            {cpu && <div className="grid grid-cols-1 gap-4 @3xl/main:grid-cols-2"><CpuChart group={cpu} condition={condition} /></div>}
            {operationalCounters.length > 0 && <DataTable label="Operational and thermal signals" data={operationalCounters} columns={counterColumns} getRowId={(row) => row.key}
              columnLabels={{ counter: "Signal", value: "Value", rule: "Rule" }} empty="No operational signals." />}
          </div>}
        </>}
  </section>;
}

const faultColumn = columnsFor<FaultRecurrenceRow>();
const faultColumns = [
  faultColumn.accessor("Type", {
    header: "Fault type", filterFn: "includesString", sortFn: "alphanumeric", sortDescFirst: false, enableHiding: false,
    cell: ({ row }) => <span className="font-mono text-[13px] font-medium whitespace-nowrap">{row.original.Type}</span>,
  }),
  faultColumn.display({
    id: "recurrence", header: "Recurrence", enableHiding: false,
    cell: ({ row }) => <DeviceStatus state={row.original.Recurrence === "recurrent" ? "degraded" : row.original.Recurrence === "insufficient_history" ? "unknown" : "healthy"}>{row.original.RecurrenceLabel}</DeviceStatus>,
  }),
  faultColumn.accessor("CurrentReports", {
    id: "current", header: "7d reports (days)",
    cell: ({ row }) => <span className="tabular-nums whitespace-nowrap">{row.original.CurrentReports} ({row.original.CurrentDays}d)</span>,
  }),
  faultColumn.accessor("BaselineReports", {
    id: "baseline", header: "21d baseline (days)",
    cell: ({ row }) => <span className="tabular-nums whitespace-nowrap">{row.original.BaselineReports} ({row.original.BaselineDays}d)</span>,
  }),
  faultColumn.accessor("CountChange", {
    id: "trend", header: "Rate trend",
    cell: ({ row }) => <span className="whitespace-nowrap text-muted-foreground">{row.original.CountChange}</span>,
  }),
];

function FaultRecurrenceDetails({ faults }: { faults: FaultRecurrence }) {
  const rows = faults.Rows ?? [];
  return <section className="fault-recurrence flex flex-col gap-3" aria-labelledby="fault-recurrence-heading">
    <Heading aside={faults.State === "ready" && <DeviceStatus state={faults.RecurrentCount > 0 ? "degraded" : faultsComplete(faults) ? "healthy" : "unknown"}>
      {faults.RecurrentCount > 0 ? `${faults.RecurrentCount} recurrent` : faultsComplete(faults) ? "No recurrent faults" : "Insufficient history"}
    </DeviceStatus>}>
      <span id="fault-recurrence-heading">Classified fault recurrence</span>
    </Heading>
    {faults.State === "error" ? <Warning>Classified fault history could not be read.</Warning>
      : <>
        <p className="text-sm text-muted-foreground">
          Current window: {faults.CurrentSampled}/{faults.CurrentDays} UTC days sampled ({faults.CurrentSufficient ? "sufficient" : "insufficient"}).
          {" "}Baseline window: {faults.BaselineSampled}/{faults.BaselineDays} UTC days sampled ({faults.BaselineSufficient ? "sufficient" : "insufficient"}).
        </p>
        {rows.length > 0 ? <DataTable label="Classified fault buckets" data={rows} columns={faultColumns} getRowId={(row) => row.Type}
          empty="No classified fault reports." /> : <p className="text-sm text-muted-foreground">No structured fault reports observed in the 28-day window; absent reports do not prove error collection ran.</p>}
      </>}
  </section>;
}

function SignalCoverageBar({ assessment }: { assessment: DeterministicAssessment }) {
  const groups = assessment.Coverage.Groups ?? [];
  const baselineBuilding = assessment.Reason === "no_hardware_problems_baseline_building";
  return (
    <Collapsible className="signal-coverage rounded-lg border bg-card/95 px-3 py-2 text-xs" data-signal-coverage="true">
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
        <div className="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5">
          {baselineBuilding ? (
            <StatusText tone="idle" state={assessment.Status} className="font-medium text-foreground">
              {assessment.StatusLabel}
            </StatusText>
          ) : (
            <DeviceStatus state={assessment.Status} className="font-medium">
              {assessment.StatusLabel}
            </DeviceStatus>
          )}
          <span className="text-muted-foreground" aria-hidden="true">·</span>
          <span className="text-muted-foreground">{assessment.Coverage.Summary}</span>
        </div>
        {groups.length > 0 && (
          <CollapsibleTrigger asChild>
            <Button type="button" variant="ghost" size="sm" className="group h-6 px-2 text-xs text-muted-foreground">
              Coverage details
              <ChevronDown aria-hidden="true" className="ml-1 size-3.5 transition-transform group-data-[state=open]:rotate-180" />
            </Button>
          </CollapsibleTrigger>
        )}
      </div>
      {groups.length > 0 && (
        <CollapsibleContent className="pt-2">
          <FactGrid className="@xl/main:grid-cols-2" aria-label="Signal group coverage">
            {groups.map((group) => (
              <Fact key={group.Group} label={group.Label}>
                {group.Evaluated ? (
                  <StatusText tone="good">Evaluated</StatusText>
                ) : (
                  <span className="text-muted-foreground">
                    {group.ReasonLabel || group.Reason}
                    {group.Detail ? ` (${group.Detail})` : ""}
                  </span>
                )}
              </Fact>
            ))}
          </FactGrid>
        </CollapsibleContent>
      )}
    </Collapsible>
  );
}

function faultsComplete(faults: FaultRecurrence) {
  return faults.CurrentSufficient && faults.BaselineSufficient &&
    !faults.Rows?.some((row) => row.Recurrence === "insufficient_history");
}

// faultCard says what the fault-recurrence verdict is and, when there is
// none, why and what to do next.
function faultCard(faults?: FaultRecurrence | null) {
  const label = "Fault recurrence";
  if (faults?.State === "error") {
    return { label, value: <DeviceStatus state="unknown">Unavailable</DeviceStatus>,
      summary: "Fault history read failed. Refresh to retry." };
  }
  if (faults?.State !== "ready") {
    return { label, value: <DeviceStatus state="unknown">Not tracked</DeviceStatus>, summary: "Fault history reader unavailable. Check controller storage settings." };
  }
  if (faults.RecurrentCount > 0) {
    return { label, value: <DeviceStatus state="degraded">{formatCount(faults.RecurrentCount)} recurrent</DeviceStatus>,
      summary: `${formatCount((faults.Rows ?? []).length)} classified types in 28d` };
  }
  if (faults.CurrentSampled + faults.BaselineSampled === 0) {
    return { label, value: <DeviceStatus state="unknown">Not reported</DeviceStatus>,
      summary: `No sampled days in ${faults.CurrentDays + faults.BaselineDays} days. Check error collection.` };
  }
  if (!faultsComplete(faults)) {
    return { label, value: <StatusText tone="idle">Building baseline</StatusText>,
      summary: `${faults.CurrentSampled}/${faults.CurrentDays} recent and ${faults.BaselineSampled}/${faults.BaselineDays} baseline days sampled. Keep collecting.` };
  }
  return { label, value: <DeviceStatus state="healthy">None recurrent</DeviceStatus>,
    summary: `${formatCount((faults.Rows ?? []).length)} classified types in 28d` };
}

// A verdict that is only waiting for more days is plain text, not a warning,
// so the admin is not asked to act when nothing is wrong.
function UnknownNote({ text, waiting }: { text: string; waiting: boolean }) {
  if (!text) return null;
  return waiting ? <p role="status" className="prediction-waiting text-sm text-muted-foreground">{text}</p> : <Warning>{text}</Warning>;
}

function CurrentHealth({ current, assessment, condition, faults }: { current: PredictionCurrent | null; assessment?: DeterministicAssessment | null; condition?: Condition | null; faults?: FaultRecurrence | null }) {
  const status = current?.Status ?? "unknown";
  const opStatus = condition?.OperationalStatus ?? "unknown";
  const unavailable = condition?.State === "error" ? "Read failed" : condition?.Stale ? "Out of date"
    : !condition || condition.State === "no-sample" ? "No sample" : "";
  const graded = (kind: string) => condition?.Groups?.some((group) =>
    group.Domain === "hardware_wear" && group.Kind === kind && group.Status !== "unknown");
  const storage = graded("storage");
  const battery = graded("battery");
  const wearHint = !storage ? "No graded storage readings. Check SMART access, and battery reporting if fitted."
    : !battery ? "Storage only. Check battery reporting if fitted." : "Battery and storage readings";
  const fixture = condition?.FixtureSource || current?.Record.Evidence?.FixtureSource;
  return <div className="prediction-current flex flex-col gap-4 px-0! lg:px-0!">
    {fixture && <Warning>Fixture data included. Verify with endpoint telemetry before acting.</Warning>}
    {condition?.Stale && <Warning>Hardware and load readings are historical. Check the agent clock and connection.</Warning>}
    <SectionCards items={[
      {
        label: "Model forecast", value: <DeviceStatus state={status}>{current?.StatusLabel ?? "No assessment"}</DeviceStatus>,
        summary: current?.RiskKnown ? <Risk known>{current.Risk} within {current.Horizon}</Risk> : undefined,
      },
      {
        label: "Hardware wear",
        value: unavailable || <DeviceStatus state={condition?.Status || "unknown"}>{condition?.Status === "healthy" ? "Within limits" : condition?.Status === "unknown" ? "No graded wear" : condition?.StatusLabel}</DeviceStatus>,
        summary: unavailable ? undefined : wearHint,
      },
      {
        label: "Operational & thermal",
        value: unavailable || <DeviceStatus state={opStatus}>{opStatus === "unknown" ? "Insufficient readings" : opStatus === "healthy" ? "Within limits" : condition?.OperationalStatusLabel}</DeviceStatus>,
        summary: unavailable ? undefined : opStatus === "unknown" ? "Check sensor collection and allow more samples." : "Reported load readings",
      },
      faultCard(faults),
    ]} />
    <div className="flex flex-col gap-4 px-4 empty:hidden lg:px-6">
      {assessment && <SignalCoverageBar assessment={assessment} />}
      {current ? <>
        <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
          <PredictionSheet record={current.Record} label="View newest assessment" />
        </div>
        {current.Expired && current.UnknownReason !== "model_unavailable" ? <Warning>Stale: the newest assessment from <time>{current.Record.AsOf}</time> has expired or relied on stale evidence. Check the agent for fresh telemetry.</Warning>
          : <UnknownNote text={current.UnknownExplanation} waiting={current.UnknownWaiting} />}
      </> : <Warning>No assessment has been recorded for this device. Check telemetry collection and the prediction schedule.</Warning>}
    </div>
  </div>;
}

export function PredictionsView({ predictions }: { predictions: DevicePredictions }) {
  const action = `${predictions.DeviceURL}/predictions`;
  switch (predictions.State) {
    case "error": return <Page><DeviceEmpty title="Predictions could not be loaded" role="alert" href={action} link="Try again">The durable prediction history could not be read. No risk values are available.</DeviceEmpty></Page>;
    case "denied": return <Page><Card role="alert" className="max-w-2xl">
      <CardHeader>
        <CardTitle><h2>Prediction evidence failed verification</h2></CardTitle>
        <CardDescription>At least one assessment in this window refers to evidence or a model approval that is missing, outside this deployment, or does not match its recorded digest. No risk values from this window are shown, because they cannot be traced to verified evidence.</CardDescription>
        <CardAction><DeviceStatus state="denied">Evidence denied</DeviceStatus></CardAction>
      </CardHeader>
      <CardFooter className="pb-(--card-spacing)!"><Button asChild size="sm" variant="outline"><Link href={`${predictions.DeviceURL}/history`}>Browse telemetry history instead</Link></Button></CardFooter>
    </Card></Page>;
    case "not-configured": return <Page><DeviceEmpty title="Predictions are not configured">No prediction reader is configured. Check controller storage settings.</DeviceEmpty></Page>;
    case "not-found": return <Page><DeviceNotFound /></Page>;
    case "invalid": return <Page><DeviceEmpty title="Prediction selection is not valid" href={action} link="Open the last 7 days">Use RFC 3339 timestamps with a start before the end and at most {predictions.MaxWindow} apart. Use the page links for pagination.</DeviceEmpty></Page>;
  }
  const records = predictions.Records ?? [];
  const series = predictionSeries(records);
  const forecast = predictions.Current?.RiskKnown && !predictions.Current.Record.Evidence?.FixtureSource ? predictions.Current.Record : undefined;
  return <Page>
    <CurrentHealth current={predictions.Current} assessment={predictions.Assessment} condition={predictions.Condition} faults={predictions.FaultRecurrence} />
    {predictions.Condition && <ConditionDetails condition={predictions.Condition} />}
    {predictions.FaultRecurrence && <FaultRecurrenceDetails faults={predictions.FaultRecurrence} />}
    <Heading>Prediction history</Heading>
    <WindowPicker window={predictions} label="Prediction window" action={action} />
    {predictions.State === "empty" ? <DeviceEmpty title={`No assessments ${predictions.Paged ? "after this point" : "in this window"}`}>
      An empty window is not evidence that the device was healthy. Try a wider window.
    </DeviceEmpty> : <>
      <div className="grid grid-cols-1 gap-4 @3xl/main:grid-cols-2 *:min-w-0 empty:hidden">
        <DeviceTimeChart title="Failure risk over time" selector="Prediction unit" series={series} probability />
        {forecast && <ForecastChart record={forecast} />}
      </div>
      <DataTable label="Assessments" className="prediction-list" data={records} columns={recordColumns} getRowId={(row) => String(row.ID)}
        columnLabels={{ risk: "Failure risk", horizon: "Horizon" }} empty="No assessments." />
      <NextPage href={predictions.NextURL} />
    </>}
  </Page>;
}
