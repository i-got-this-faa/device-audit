"use client";

import Link from "next/link";
import { useCallback, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { isRecord, useConsoleData } from "@/lib/use-console-data";

const api = "/console/api/condition-plan";

type Action = "replace" | "upgrade" | "repair" | "retain" | "insufficient_evidence";
type Part = {
  component_id: string; kind: string; action: "replace" | "repair" | "monitor"; status: string;
  signal: string; label: string; value: number | null; unit: string; rule: string;
};
type Projection = {
  gauge: string; component_id: string; unit: string; threshold: number; readings: number; span_days: number;
  latest: number; per_month: number; at_horizon: number; crosses_on: string | null;
};
type Recommendation = {
  device_id: string; group_id?: string; manufacturer?: string; model?: string;
  age_months: number | null; age_source?: string; observed_at: string | null;
  action: Action; priority: "urgent" | "planned" | "watch" | "none"; score: number; reasons: string[]; parts: Part[];
  projections: Projection[];
};
type Plan = {
  generated_at: string; horizon: string; wear_history: boolean; partial: boolean;
  groups: string[]; manufacturers: string[]; devices: Recommendation[];
};

const actionLabels: Record<Action, string> = {
  replace: "Replace device", upgrade: "Replace parts", repair: "Repair", retain: "Keep", insufficient_evidence: "Needs condition data",
};
const reasonLabels: Record<string, string> = {
  condition_not_reported: "no condition report yet",
  fixture_telemetry: "only fixture data",
  part_critical: "a part is past its critical threshold",
  cooling_critical: "heavy thermal throttling",
  part_degraded: "a part is wearing",
  age_limit_reached: "5 years or older",
  age_unknown: "age unknown: set the acquisition year",
  wear_projected: "its wear trend reaches the critical level before the plan date",
};
const gaugeLabels: Record<string, string> = { battery_health: "Battery health", storage_endurance_used: "Drive endurance used" };
const priorityLabels = { urgent: "Urgent · ", planned: "Planned · ", watch: "Watch · ", none: "" } as const;
const partLabels = { replace: "Replace", repair: "Repair", monitor: "Watch" } as const;

function readPlan(raw: unknown): Plan | undefined {
  if (isRecord(raw) && raw.schema_version === "device-audit.condition-plan.v1" && Array.isArray(raw.devices) &&
      Array.isArray(raw.groups) && Array.isArray(raw.manufacturers) && typeof raw.partial === "boolean" &&
      typeof raw.horizon === "string" && typeof raw.wear_history === "boolean") return raw as Plan;
}

const day = (date: string) => new Date(date + "T00:00:00Z").toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
const points = (v: number) => (Math.round(v * 10) / 10).toString();

// The current and next two Indian financial years (1 April to 31 March), by
// closing date. The controller defaults to the second.
function financialYears(now = new Date()) {
  const first = now.getUTCFullYear() + (now.getUTCMonth() >= 3 ? 1 : 0);
  return [first, first + 1, first + 2].map(end => ({ value: end + "-03-31", label: `FY ${end - 1}–${String(end).slice(2)}` }));
}

function trend(p: Projection, horizon: string) {
  const sign = p.per_month > 0 ? "+" : p.per_month < 0 ? "−" : "";
  return `${gaugeLabels[p.gauge] ?? p.gauge} (${p.component_id}): ${points(p.latest)}% now, ${sign}${points(Math.abs(p.per_month))} points a month over ${p.span_days} days → ${points(p.at_horizon)}% by ${day(horizon)}` +
    (p.crosses_on ? `; reaches the critical ${p.threshold}% on ${day(p.crosses_on)}` : "");
}

function reading(p: Part) {
  if (p.value === null) return "";
  return " " + p.value + (p.unit === "percent" ? "%" : " " + p.unit);
}

// Device actions from measured wear and age, ranked most urgent first.
// The page is read-only: every action still needs an administrator's review.
export function Recommendations() {
  const [group, setGroup] = useState("");
  const [vendor, setVendor] = useState("");
  const years = financialYears();
  const [horizon, setHorizon] = useState(years[1].value);
  const query = new URLSearchParams();
  if (group) query.set("group_id", group);
  if (vendor) query.set("manufacturer", vendor);
  if (horizon !== years[1].value) query.set("horizon", horizon);
  const url = api + (query.size ? "?" + query.toString() : "");
  const read = useCallback(readPlan, []);
  const { state, refresh } = useConsoleData(url, read, true);
  const plan = state.kind === "data" ? state.value : undefined;
  const counts = new Map<Action, number>();
  for (const d of plan?.devices ?? []) counts.set(d.action, (counts.get(d.action) ?? 0) + 1);

  return <div className="mx-auto w-full max-w-5xl space-y-4 p-4 md:p-6">
    <Card><CardHeader>
      <CardTitle>What to replace, repair or watch</CardTitle>
      <CardDescription>From each device’s latest battery, drive, memory and cooling readings, its daily wear trend and its age. Review each action before you order parts.</CardDescription>
    </CardHeader><CardContent className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-3">
        <div className="space-y-2"><Label htmlFor="plan-horizon">Plan through</Label>
          <NativeSelect id="plan-horizon" value={horizon} onChange={e => setHorizon(e.target.value)}>
            {years.map(y => <option key={y.value} value={y.value}>{y.label}</option>)}
          </NativeSelect></div>
        <div className="space-y-2"><Label htmlFor="plan-group">Lab or group</Label>
          <NativeSelect id="plan-group" value={group} onChange={e => setGroup(e.target.value)}>
            <option value="">All groups</option>{plan?.groups.map(g => <option key={g}>{g}</option>)}
          </NativeSelect></div>
        <div className="space-y-2"><Label htmlFor="plan-vendor">Vendor</Label>
          <NativeSelect id="plan-vendor" value={vendor} onChange={e => setVendor(e.target.value)}>
            <option value="">All vendors</option>{plan?.manufacturers.map(m => <option key={m}>{m}</option>)}
          </NativeSelect></div>
      </div>
      {state.kind === "loading" && <p role="status">Reading device condition…</p>}
      {state.kind === "error" && <p role="alert">Recommendations couldn’t load. <Button variant="link" className="h-auto p-0" onClick={refresh}>Retry</Button></p>}
      {plan && <p role="status" className="text-sm">
        {plan.devices.length} device{plan.devices.length === 1 ? "" : "s"}
        {(["replace", "upgrade", "repair", "retain", "insufficient_evidence"] as const).filter(a => counts.get(a)).map(a => " · " + counts.get(a) + " " + actionLabels[a].toLowerCase()).join("")}
        {plan.partial && " · the first 2,000 devices only"}
        {" · trends projected to " + day(plan.horizon)}
      </p>}
      {plan && !plan.wear_history && <p className="text-sm text-muted-foreground">This controller has no daily wear history, so wear trends aren’t projected.</p>}
    </CardContent></Card>
    {plan && plan.devices.length > 0 && <Card><CardContent className="pt-6">
      <ul className="divide-y" aria-label="Device recommendations">{plan.devices.map(d => <li key={d.device_id} className="grid gap-1 py-3 text-sm sm:grid-cols-[2fr_3fr] [overflow-wrap:anywhere]">
        <span>
          <Link href={"/console/devices/" + encodeURIComponent(d.device_id)} className="font-medium underline">{d.device_id}</Link>
          <span className="block text-muted-foreground">
            {[d.group_id, [d.manufacturer, d.model].filter(Boolean).join(" "), d.age_months !== null ? Math.floor(d.age_months / 12) + " y " + (d.age_months % 12) + " m old" : ""].filter(Boolean).join(" · ")}
          </span>
        </span>
        <span>
          <span className="font-medium">{priorityLabels[d.priority]}{actionLabels[d.action]}</span>
          {d.reasons.length > 0 && <span className="block text-muted-foreground">Why: {d.reasons.map(r => reasonLabels[r] ?? r).join("; ")}</span>}
          {d.parts.length > 0 && <ul className="mt-1 space-y-0.5">{d.parts.map(p => <li key={p.component_id + "/" + p.signal} title={p.rule}>
            {partLabels[p.action]}{p.status === "projected" ? " before " + day(plan.horizon) : ""} {p.component_id}: {p.label}{reading(p)}
          </li>)}</ul>}
          {d.projections.length > 0 && <ul className="mt-1 space-y-0.5 text-muted-foreground" aria-label={"Wear trends for " + d.device_id}>
            {d.projections.map(p => <li key={p.gauge}>{trend(p, plan.horizon)}</li>)}
          </ul>}
        </span>
      </li>)}</ul>
    </CardContent></Card>}
    {plan && plan.devices.length === 0 && <p className="text-sm">No enrolled devices match these filters.</p>}
  </div>;
}
