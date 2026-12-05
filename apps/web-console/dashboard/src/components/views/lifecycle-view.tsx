"use client";

import { useMemo, useState, type FormEvent, type ReactNode } from "react";
import Link from "next/link";
import { Bar, BarChart, CartesianGrid, LabelList, Label as ChartLabel, PolarGrid, PolarRadiusAxis, RadialBar, RadialBarChart, XAxis, YAxis } from "recharts";
import { columnsFor, DataTable } from "@/components/data-table";
import { SectionCards } from "@/components/section-cards";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { StatusText, toneOf } from "@/components/status-text";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { DeviceDisclosure, FactGrid, Fact, Page } from "@/components/views/device-ui";
import { StateCard, humanize, list, parseDecimal, type List, type ScenarioLink } from "@/components/views/view-kit";

export type LifecycleMetricRow = { Label: string; Value: string; Tone: string };
export type LifecycleCitationRow = { ID: string; Kind: string; SchemaVersion: string; SHA256: string };
export type LifecycleRationaleRow = { Code: string; EvidenceIDs: string };
export type LifecycleEvidenceOption = { ID: string; Label: string; Checked: boolean };

export type AuditManifestReferenceRow = {
  ReferenceID: string; Kind: string; DeviceID: string; DeviceLifecycleURL: string; SchemaVersion: string;
  SHA256: string; SizeBytes: number; ModelVersion: string; ModelSHA256: string; MethodologyVersion: string;
  CheckStatus: string; CheckReason: string; CheckClass: string;
};

export type LifecycleManifestRow = {
  ManifestID: string; URL: string; CommitmentID: string; PolicyVersion: string; CreatedAt: string; ExpiresAt: string;
  DeviceCount: number; DeviceLinks: List<ScenarioLink>; EvidenceCount: number; EvidenceStatus: string;
  StatusClass: string; AnchorState: string; AnchorSummary: string; Scope: string; EndpointTruthfulness: string;
  VerifyError: string; References: List<AuditManifestReferenceRow>;
};

export type LifecycleFormState = {
  Currency: string; AgeMonths: string; RepairCost: string; UpgradeCost: string; ReplacementCost: string;
  Action: string; DeviceClass: string; PartCategory: string; GridRegion: string; HorizonMonths: string;
  CurrentEnergyKWhPerYear: string; ReplacementEnergyKWhPerYear: string; TelemetryEvidenceID: string;
  PredictionEvidenceID: string; DiagnosticEvidenceIDs: string; LongevityWindowDays: string;
};

export type LifecycleData = {
  DeviceID: string; DeviceURL: string; URL: string; CSRFToken: string; Admin: boolean;
  AccessDenied: boolean; DeniedTitle: string; DeniedMessage: string;
  Notice: string; ErrorBanner: string; FatalError: boolean; ValidationErrors: List<string>;
  HasSavedInputs: boolean; SavedAt: string; SavedBy: string; WindowDays: number;
  Form: LifecycleFormState;
  TelemetryOptions: List<LifecycleEvidenceOption>; PredictionOptions: List<LifecycleEvidenceOption>;
  DiagnosticOptions: List<LifecycleEvidenceOption>;
  RecommendationStatus: string; RecommendationClass: string; RecommendationAction: string;
  PolicyVersion: string; BatchID: string; RecommendationInputs: List<LifecycleMetricRow>;
  Rationales: List<LifecycleRationaleRow>; Citations: List<LifecycleCitationRow>; RecommendationErr: string;
  SustainabilityStatus: string; SustainabilityClass: string; MethodologyVersion: string;
  FactorSetVersion: string; FactorSetSHA256: string; SustainabilityItems: List<LifecycleMetricRow>;
  SustainabilityReasons: List<string>; SustainabilityErr: string;
  LongevityStatus: string; LongevityClass: string; LongevityMethod: string; LongevityCoverage: string;
  LongevityItems: List<LifecycleMetricRow>; LongevityReasons: List<string>; LongevityErr: string;
  LongevityHeadline: List<LifecycleMetricRow>; LongevityProvenance: List<LifecycleMetricRow>;
  Manifests: List<LifecycleManifestRow>;
};

export type LifecycleSubmit = (event: FormEvent<HTMLFormElement>) => void;


const lifecycleTone = (state: string) => (state === "evaluated" ? "good" : undefined);

function Status({ state, cls }: { state: string; cls: string }) {
  return <StatusText state={cls} tone={lifecycleTone(state) ?? toneOf(cls)}>{humanize(state)}</StatusText>;
}

// Leading number of a server-formatted figure such as ">= 14 hours (lower bound only)".
function leadingNumber(value: string | undefined) {
  const match = value?.match(/^\D{0,3}?(-?\d+(?:\.\d+)?)/);
  return match ? Number(match[1]) : undefined;
}

const itemValue = (rows: LifecycleMetricRow[], label: RegExp) => rows.find((row) => label.test(row.Label))?.Value;

// ---- charts -------------------------------------------------------------

const comparisonConfig = { value: { label: "Value", color: "var(--chart-1)" } } satisfies ChartConfig;

type ComparisonRow = { label: string; value: number };

// One bar per figure that shares a unit. Blank or unparseable inputs are omitted, never drawn as zero.
function ComparisonChart({ title, description, unit, rows, label, footer }: {
  title: string; description: string; unit: string; rows: ComparisonRow[]; label: string; footer?: string;
}) {
  const format = (value: unknown) => typeof value === "number" ? `${value.toLocaleString("en-US")} ${unit}` : String(value);
  return <Card className="flex min-w-0 flex-col">
    <CardHeader>
      <CardTitle><h2>{title}</h2></CardTitle>
      <CardDescription>{description}</CardDescription>
    </CardHeader>
    <CardContent className="flex-1">
      <ChartContainer config={comparisonConfig} className="aspect-auto w-full" style={{ height: 56 + rows.length * 44 }} aria-label={label}>
        <BarChart accessibilityLayer data={rows} layout="vertical" margin={{ left: 0, right: 96 }}>
          <CartesianGrid horizontal={false} />
          <YAxis dataKey="label" type="category" tickLine={false} axisLine={false} width={132} tickMargin={8} />
          <XAxis type="number" domain={[0, "auto"]} hide />
          <ChartTooltip cursor={false} content={<ChartTooltipContent hideLabel formatter={(value, _name, item) => <span>{item.payload.label}: {format(value)}</span>} />} />
          <Bar dataKey="value" fill="var(--color-value)" radius={5} isAnimationActive={false}>
            <LabelList dataKey="value" position="right" offset={8} formatter={format} className="fill-foreground" fontSize={12} />
          </Bar>
        </BarChart>
      </ChartContainer>
      <ul className="sr-only">{rows.map((row) => <li key={row.label}>{row.label}: {format(row.value)}</li>)}</ul>
    </CardContent>
    {footer && <CardFooter className="text-sm text-muted-foreground">{footer}</CardFooter>}
  </Card>;
}

function savedRows(entries: [string, string][]) {
  return entries.flatMap(([label, raw]) => {
    const value = parseDecimal(raw);
    return value === undefined ? [] : [{ label, value }];
  });
}

function inputCharts(data: LifecycleData): ReactNode[] {
  // Only saved, validated inputs are plotted; a rejected submission echoes raw text.
  if (!data.HasSavedInputs || data.ErrorBanner || list(data.ValidationErrors).length) return [];
  const form = data.Form;
  const currency = /^[A-Z]{3}$/.test(form.Currency) ? form.Currency : "";
  const costs = currency ? savedRows([["Repair", form.RepairCost], ["Upgrade", form.UpgradeCost], ["Replacement", form.ReplacementCost]]) : [];
  const energy = savedRows([["Current device", form.CurrentEnergyKWhPerYear], ["Replacement", form.ReplacementEnergyKWhPerYear]]);
  return [
    costs.length >= 2 && <ComparisonChart key="cost" title="Cost options" unit={currency} rows={costs}
      label={`Saved cost options in ${currency}`}
      description={`Operator-entered costs in ${currency}, saved ${data.SavedAt}`} footer="Operator-entered figures, not a quote or forecast." />,
    energy.length === 2 && <ComparisonChart key="energy" title="Annual energy" unit="kWh/yr" rows={energy}
      label="Saved annual energy, current device and replacement"
      description="Used by the sustainability scenario" footer="Operator-entered kWh per year, not measured telemetry." />,
  ];
}

function longevityChart(data: LifecycleData): ReactNode {
  const items = list(data.LongevityItems);
  const remaining = leadingNumber(itemValue(items, /remaining life \(hours\)/i));
  const horizon = leadingNumber(itemValue(items, /supported horizon/i));
  const span = itemValue(items, /hazard predictions used/i)?.match(/\((\d+(?:\.\d+)?) h span\)/)?.[1];
  const lowerBound = /^\s*>=/.test(itemValue(items, /remaining life \(hours\)/i) ?? "");
  const rows: ComparisonRow[] = [
    ...(remaining === undefined ? [] : [{ label: lowerBound ? "Remaining life (at least)" : "Remaining life", value: remaining }]),
    ...(span === undefined ? [] : [{ label: "Prediction evidence span", value: Number(span) }]),
    ...(horizon === undefined ? [] : [{ label: "Supported horizon", value: horizon }]),
  ];
  if (rows.length < 2) return null;
  return <ComparisonChart key="longevity" title="Longevity" unit="h" rows={rows} label="Longevity estimate against supported horizon in hours"
    description={`Method ${data.LongevityMethod}`} footer={data.LongevityCoverage ? `Uncertainty: ${data.LongevityCoverage}` : undefined} />;
}

const scoreConfig = { score: { label: "Sustainability score", color: "var(--chart-1)" } } satisfies ChartConfig;

function sustainabilityChart(data: LifecycleData): ReactNode {
  const items = list(data.SustainabilityItems);
  const score = leadingNumber(itemValue(items, /^sustainability score/i));
  if (score === undefined || score < 0 || score > 100 || !/^\s*-?\d/.test(itemValue(items, /^sustainability score/i) ?? "")) return null;
  const others = items.filter((row) => !/^sustainability score/i.test(row.Label));
  return <Card className="flex min-w-0 flex-col">
    <CardHeader>
      <CardTitle><h2>Sustainability score</h2></CardTitle>
      <CardDescription>Method {data.MethodologyVersion}</CardDescription>
    </CardHeader>
    <CardContent className="flex-1 pb-0">
      <ChartContainer config={scoreConfig} className="mx-auto aspect-square max-h-[220px]" aria-label={`Sustainability score ${score} out of 100`}>
        <RadialBarChart data={[{ name: "score", score, fill: "var(--color-score)" }]} startAngle={90} endAngle={90 - score * 3.6} innerRadius={80} outerRadius={110}>
          <PolarGrid gridType="circle" radialLines={false} stroke="none" className="first:fill-muted last:fill-background" polarRadius={[86, 74]} />
          <RadialBar dataKey="score" background cornerRadius={10} isAnimationActive={false} />
          <PolarRadiusAxis tick={false} tickLine={false} axisLine={false}>
            <ChartLabel content={({ viewBox }) => viewBox && "cx" in viewBox && "cy" in viewBox ? <text x={viewBox.cx} y={viewBox.cy} textAnchor="middle" dominantBaseline="middle">
              <tspan x={viewBox.cx} y={viewBox.cy} className="fill-foreground text-3xl font-semibold tabular-nums">{score}</tspan>
              <tspan x={viewBox.cx} y={(viewBox.cy ?? 0) + 24} className="fill-muted-foreground text-sm">out of 100</tspan>
            </text> : null} />
          </PolarRadiusAxis>
        </RadialBarChart>
      </ChartContainer>
    </CardContent>
    {others.length > 0 && <CardFooter className="flex-wrap gap-x-6 gap-y-1 text-sm text-muted-foreground">
      {others.map((row) => <span key={row.Label}>{row.Label}: <span className="font-medium text-foreground">{row.Value}</span></span>)}
    </CardFooter>}
  </Card>;
}

// ---- evaluation details -------------------------------------------------

type DetailRow = { key: string; area: string; item: string; value: ReactNode; text: string };
const detailColumn = columnsFor<DetailRow>();
const detailColumns = [
  detailColumn.accessor((row) => row.area, { id: "area", header: "Area", sortFn: "alphanumeric", sortDescFirst: false, cell: ({ row }) => <span className="whitespace-nowrap text-muted-foreground">{row.original.area}</span> }),
  detailColumn.accessor((row) => row.item, { id: "item", header: "Item", filterFn: "includesString", sortFn: "alphanumeric", sortDescFirst: false, enableHiding: false, cell: ({ row }) => <span className="whitespace-nowrap">{row.original.item}</span> }),
  detailColumn.display({ id: "value", header: "Value", enableHiding: false, cell: ({ row }) => <span className="whitespace-normal">{row.original.value}</span> }),
];

function detailRows(data: LifecycleData): DetailRow[] {
  const rows: DetailRow[] = [];
  const add = (area: string, item: string, value: ReactNode, text: string) => rows.push({ key: `${area}/${item}/${rows.length}`, area, item, value, text });
  const metrics = (area: string, items: LifecycleMetricRow[]) => items.forEach((row) => add(area, row.Label, row.Value, row.Value));
  add("Recommendation", "Status", <Status state={data.RecommendationStatus} cls={data.RecommendationClass} />, data.RecommendationStatus);
  if (!data.RecommendationErr) {
    metrics("Recommendation", list(data.RecommendationInputs));
    list(data.Rationales).forEach((row) => add("Recommendation", "Rationale", `${humanize(row.Code)}${row.EvidenceIDs && row.EvidenceIDs !== "none" ? ` (evidence ${row.EvidenceIDs})` : ""}`, row.Code));
  }
  add("Sustainability", "Status", <Status state={data.SustainabilityStatus} cls={data.SustainabilityClass} />, data.SustainabilityStatus);
  if (!data.SustainabilityErr) {
    metrics("Sustainability", list(data.SustainabilityItems));
    list(data.SustainabilityReasons).forEach((reason) => add("Sustainability", "Reason", humanize(reason), reason));
  }
  add("Longevity", "Status", <Status state={data.LongevityStatus} cls={data.LongevityClass} />, data.LongevityStatus);
  if (!data.LongevityErr) {
    metrics("Longevity", list(data.LongevityItems));
    list(data.LongevityReasons).forEach((reason) => add("Longevity", "Reason", humanize(reason), reason));
  }
  return rows;
}

function EvaluationTable({ data }: { data: LifecycleData }) {
  const rows = useMemo(() => detailRows(data), [data]);
  const [view, setView] = useState("all");
  const shown = view === "all" ? rows : rows.filter((row) => row.area === view);
  const views = ["Recommendation", "Sustainability", "Longevity"];
  return <DataTable label="Evaluation details" data={shown} columns={detailColumns} getRowId={(row) => row.key} pageSize={20}
    search={{ column: "item", placeholder: "Search evaluation" }}
    views={[{ value: "all", label: "All" }, ...views.map((value) => ({ value, label: value, count: rows.filter((row) => row.area === value).length }))]}
    view={view} onViewChange={setView} empty="No evaluation details." />;
}

// ---- form ---------------------------------------------------------------

function Field({ id, label, hint, children }: { id: string; label: string; hint?: string; children: ReactNode }) {
  return <div className="grid content-start gap-1.5">
    <Label htmlFor={id}>{label}{hint && <> <small className="font-normal text-muted-foreground">({hint})</small></>}</Label>
    {children}
  </div>;
}

function EvidenceSelect({ id, name, label, options }: { id: string; name: string; label: string; options: LifecycleEvidenceOption[] }) {
  return <Field id={id} label={label}>
    <NativeSelect id={id} name={name} className="w-full" defaultValue={options.find((option) => option.Checked)?.ID ?? ""}>
      <NativeSelectOption value="">None (unlinked)</NativeSelectOption>
      {options.map((option) => <NativeSelectOption key={option.ID} value={option.ID}>{option.Label}</NativeSelectOption>)}
    </NativeSelect>
  </Field>;
}

function Fieldset({ legend, hint, children }: { legend: string; hint?: string; children: ReactNode }) {
  return <fieldset className="grid content-start gap-3">
    <legend className="mb-2 text-sm font-medium">{legend}{hint && <> <small className="font-normal text-muted-foreground">({hint})</small></>}</legend>
    {children}
  </fieldset>;
}

function LifecycleForm({ data, onSubmit, pending }: { data: LifecycleData; onSubmit: LifecycleSubmit; pending?: boolean }) {
  const form = data.Form;
  const diagnostics = list(data.DiagnosticOptions);
  const text = (id: string, name: keyof LifecycleFormState, field: string, label: string, hint?: string, placeholder?: string, numeric?: boolean) =>
    <Field id={id} label={label} hint={hint}>
      <Input id={id} name={field} defaultValue={form[name]} placeholder={placeholder} autoComplete="off"
        inputMode={numeric ? "decimal" : undefined} spellCheck={false} />
    </Field>;

  return <form method="post" action={data.URL} onSubmit={onSubmit} aria-busy={pending || undefined}>
    <Card>
      <input type="hidden" name="_csrf" value={data.CSRFToken} />
      <CardHeader>
        <CardTitle><h2 id="lifecycle-form-heading">Inputs</h2></CardTitle>
        <CardDescription>{data.HasSavedInputs ? <>Last saved <time>{data.SavedAt}</time> by {data.SavedBy}</> : "Not saved yet. Blank fields stay unassessed."}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-6 @3xl/main:grid-cols-3">
        <Fieldset legend="Cost and age" hint="currency required with any cost">
          {text("lifecycle-currency", "Currency", "currency", "Currency", "3 uppercase letters, e.g. USD", "USD")}
          {text("lifecycle-age", "AgeMonths", "age_months", "Device age", "months", "24", true)}
          {text("lifecycle-repair", "RepairCost", "repair_cost", "Repair cost", "major currency units", "120.00", true)}
          {text("lifecycle-upgrade", "UpgradeCost", "upgrade_cost", "Upgrade cost", "major currency units", "150.00", true)}
          {text("lifecycle-replacement", "ReplacementCost", "replacement_cost", "Replacement cost", "major currency units", "900.00", true)}
        </Fieldset>
        <Fieldset legend="Evidence">
          <EvidenceSelect id="lifecycle-telemetry" name="telemetry_evidence_id" label="Stored telemetry audit evidence" options={list(data.TelemetryOptions)} />
          <EvidenceSelect id="lifecycle-prediction" name="prediction_evidence_id" label="Stored prediction audit evidence" options={list(data.PredictionOptions)} />
          <Field id="lifecycle-diagnostics" label="Diagnostic audit evidence IDs" hint="comma-separated, optional">
            <Input id="lifecycle-diagnostics" name="diagnostic_evidence_ids" defaultValue={form.DiagnosticEvidenceIDs}
              placeholder="evidence:diagnostic:1" autoComplete="off" spellCheck={false}
              aria-describedby={diagnostics.length ? "lifecycle-diagnostics-available" : undefined} />
          </Field>
          {diagnostics.length > 0 && <p id="lifecycle-diagnostics-available" className="text-xs text-muted-foreground">
            Available: {diagnostics.map((option, index) => <span key={option.ID}>{index > 0 && ", "}<code className="font-mono text-[13px] break-all">{option.ID}</code></span>)}
          </p>}
          {text("lifecycle-window-days", "LongevityWindowDays", "longevity_window_days", "Longevity lookback window", "days, 1–180", "30", true)}
        </Fieldset>
        <Fieldset legend="Sustainability scenario" hint="compared with immediate replacement">
          <Field id="lifecycle-action" label="Scenario action">
            <NativeSelect id="lifecycle-action" name="action" className="w-full" defaultValue={form.Action}>
              <NativeSelectOption value="">Not specified</NativeSelectOption>
              {["retain", "repair", "upgrade", "replace"].map((action) => <NativeSelectOption key={action} value={action}>{humanize(action)}</NativeSelectOption>)}
            </NativeSelect>
          </Field>
          {text("lifecycle-device-class", "DeviceClass", "device_class", "Device class", undefined, "workstation")}
          {text("lifecycle-part-category", "PartCategory", "part_category", "Part category", "for repair or upgrade", "storage")}
          {text("lifecycle-grid-region", "GridRegion", "grid_region", "Grid region", undefined, "us-average")}
          {text("lifecycle-horizon", "HorizonMonths", "horizon_months", "Assessment horizon", "months", "24", true)}
          {text("lifecycle-current-energy", "CurrentEnergyKWhPerYear", "current_energy_kwh_per_year", "Current annual energy", "kWh/year", "180", true)}
          {text("lifecycle-replacement-energy", "ReplacementEnergyKWhPerYear", "replacement_energy_kwh_per_year", "Replacement annual energy", "kWh/year", "110", true)}
        </Fieldset>
      </CardContent>
      <CardFooter className="pb-(--card-spacing)!">
        <Button type="submit" disabled={pending}>{pending ? "Saving…" : "Save and evaluate lifecycle"}</Button>
      </CardFooter>
    </Card>
  </form>;
}

// ---- audit manifests ----------------------------------------------------

export function ManifestTable({ rows, label }: { rows: LifecycleManifestRow[]; label: string }) {
  return <Table aria-label={label}>
    <TableHeader><TableRow>
      <TableHead scope="col">Manifest</TableHead><TableHead scope="col">Verification</TableHead>
      <TableHead scope="col">Scope</TableHead><TableHead scope="col">Endpoint truthfulness</TableHead>
      <TableHead scope="col">Anchor</TableHead><TableHead scope="col">Valid (UTC)</TableHead>
    </TableRow></TableHeader>
    <TableBody>{rows.map((row) => <TableRow key={row.ManifestID}>
      <TableCell>
        <Link className="font-mono text-[13px] font-medium hover:underline" href={row.URL} title={`Commitment ${row.CommitmentID}`}>{row.ManifestID}</Link>
      </TableCell>
      <TableCell className="whitespace-normal">
        <StatusText state={row.StatusClass}>{row.EvidenceStatus}</StatusText>
        {row.VerifyError && <span className="ml-2 text-xs text-status-bad" role="alert">Verification denied or failed: {row.VerifyError}</span>}
      </TableCell>
      <TableCell className="font-mono text-[13px]">{row.Scope}</TableCell>
      <TableCell className="font-mono text-[13px]">{row.EndpointTruthfulness}</TableCell>
      <TableCell><span className="font-mono text-[13px]" title={row.AnchorSummary || undefined}>{row.AnchorState}</span></TableCell>
      <TableCell className="whitespace-nowrap tabular-nums" title={`Policy ${row.PolicyVersion}`}>{row.CreatedAt} → {row.ExpiresAt}</TableCell>
    </TableRow>)}</TableBody>
  </Table>;
}

// ---- page ---------------------------------------------------------------

export function LifecycleView({ lifecycle: data, onSubmit, pending }: { lifecycle: LifecycleData; onSubmit: LifecycleSubmit; pending?: boolean }) {
  if (data.AccessDenied) {
    return <Page><StateCard title={data.DeniedTitle} badge="Access denied" action={{ href: data.DeviceURL || "/console/devices", label: "Return to device inventory" }}>
      {data.DeniedMessage}
    </StateCard></Page>;
  }
  if (data.FatalError) {
    return <Page><StateCard title={data.ErrorBanner} badge="Read error" alert action={{ href: "/console/devices", label: "Return to enrolled devices" }} /></Page>;
  }

  const rationales = list(data.Rationales);
  const citations = list(data.Citations);
  const manifests = list(data.Manifests);
  const validation = list(data.ValidationErrors);
  const sustainability = list(data.SustainabilityItems);
  const longevity = list(data.LongevityItems);
  const score = leadingNumber(itemValue(sustainability, /^sustainability score/i));
  const scoreKnown = score !== undefined && /^\s*-?\d/.test(itemValue(sustainability, /^sustainability score/i) ?? "");
  const remaining = itemValue(longevity, /remaining life \(hours\)/i);
  const remainingHours = leadingNumber(remaining);
  const verified = manifests.filter((row) => row.StatusClass === "current").length;
  const charts = [...inputCharts(data), longevityChart(data), sustainabilityChart(data)].filter(Boolean);
  const errors = [data.RecommendationErr, data.SustainabilityErr, data.LongevityErr].filter(Boolean);

  return <Page>
    {data.Notice && <Alert role="status"><AlertDescription>{data.Notice}</AlertDescription></Alert>}
    {data.ErrorBanner && <Alert role="alert" variant="destructive"><AlertDescription>
      <strong>{data.ErrorBanner}</strong>
      {validation.length > 0 && <ul className="mt-1 list-disc pl-5">{validation.map((error) => <li key={error}>{error}</li>)}</ul>}
    </AlertDescription></Alert>}
    {errors.map((error) => <Alert key={error} role="alert" variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>)}

    <SectionCards items={[
      {
        label: "Recommendation",
        value: <span id="rec-heading">{humanize(data.RecommendationStatus === "evaluated" ? data.RecommendationAction : data.RecommendationStatus)}</span>,
        summary: <Status state={data.RecommendationStatus} cls={data.RecommendationClass} />,
        detail: data.PolicyVersion ? `Policy ${data.PolicyVersion}` : undefined,
      },
      {
        label: "Sustainability",
        value: <span id="sus-heading">{scoreKnown ? `${score} / 100` : humanize(data.SustainabilityStatus)}</span>,
        summary: <Status state={data.SustainabilityStatus} cls={data.SustainabilityClass} />,
        detail: data.MethodologyVersion ? `Method ${data.MethodologyVersion}` : undefined,
      },
      {
        label: "Longevity",
        value: <span id="lon-heading">{remainingHours === undefined ? humanize(data.LongevityStatus) : `${/^\s*>=/.test(remaining ?? "") ? "≥ " : ""}${remainingHours} h`}</span>,
        summary: <Status state={data.LongevityStatus} cls={data.LongevityClass} />,
        detail: data.LongevityMethod ? `Method ${data.LongevityMethod}` : undefined,
      },
      {
        label: "Audit manifests", value: manifests.length,
        summary: manifests.length ? `${verified} verified` : "None reference this device",
        detail: `${citations.length} cited evidence ${citations.length === 1 ? "record" : "records"}`,
      },
    ]} />

    {charts.length > 0 && <div className="grid grid-cols-1 gap-4 @3xl/main:grid-cols-2 *:only:col-span-full">{charts}</div>}

    <div className="flex flex-col gap-3" data-lifecycle-device={data.DeviceID}>
      <h2 className="text-base font-medium">Evaluation</h2>
      <EvaluationTable data={data} />
      <DeviceDisclosure label="Evaluated inputs and provenance">
        <FactGrid className="@xl/main:grid-cols-2">
          <Fact label="Action code" valueClass="font-mono text-[13px]">{data.RecommendationAction}</Fact>
          <Fact label="Batch ID" valueClass="font-mono text-[13px] break-all">{data.BatchID}</Fact>
          {data.FactorSetVersion && <Fact label="Factor set">{data.FactorSetVersion}</Fact>}
          {data.FactorSetSHA256 && <Fact label="Factor set SHA-256" valueClass="font-mono text-xs break-all">{data.FactorSetSHA256}</Fact>}
          {rationales.map((row) => <Fact key={row.Code} label={<code className="font-mono text-[13px] break-all">{row.Code}</code>}>{row.EvidenceIDs}</Fact>)}
        </FactGrid>
        {citations.length > 0 && <Table aria-label="Cited evidence">
          <TableHeader><TableRow><TableHead scope="col">Evidence ID</TableHead><TableHead scope="col">Kind</TableHead>
            <TableHead scope="col">Schema</TableHead><TableHead scope="col">SHA-256</TableHead></TableRow></TableHeader>
          <TableBody>{citations.map((citation) => <TableRow key={citation.ID}>
            <TableCell className="font-mono text-[13px]">{citation.ID}</TableCell><TableCell>{citation.Kind}</TableCell>
            <TableCell className="font-mono text-[13px]">{citation.SchemaVersion}</TableCell>
            <TableCell className="font-mono text-xs break-all whitespace-normal">{citation.SHA256}</TableCell>
          </TableRow>)}</TableBody>
        </Table>}
        {list(data.LongevityProvenance).length > 0 && <FactGrid className="@xl/main:grid-cols-2">
          {list(data.LongevityProvenance).map((row) => <Fact key={row.Label} label={row.Label}>{row.Value}</Fact>)}
        </FactGrid>}
      </DeviceDisclosure>
    </div>

    <LifecycleForm key={`${data.SavedAt}|${data.ErrorBanner}`} data={data} onSubmit={onSubmit} pending={pending} />

    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="man-heading" className="text-base font-medium">Audit reports</h2>
        <Link className="text-sm font-medium hover:underline" href="/console/audit-manifests">All audit reports</Link>
      </div>
      {manifests.length === 0
        ? <p className="text-sm text-muted-foreground">No signed audit manifests reference evidence from this device yet.</p>
        : <div className="overflow-hidden rounded-lg border"><ManifestTable rows={manifests} label="Device audit manifests" /></div>}
    </div>
  </Page>;
}
