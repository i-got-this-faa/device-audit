"use client";

import { useCallback, useState } from "react";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { DeviceLink } from "@/components/device-name";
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
type CostLine = {
  component_id?: string; kind: string; source?: string; part_number?: string; manual_set_at?: string;
  low_minor: number | null; high_minor: number | null; unpriced?: string;
};
type Cost = { low_minor: number; high_minor: number; complete: boolean; lines: CostLine[] };
type Total = { key: string; devices: number; low_minor: number; high_minor: number; unpriced_lines: number };
type Budget = {
  currency: string; part_prices: boolean; total: Total; unassessed: number; oldest_price_check: string | null;
  by_priority: Total[]; by_group: Total[]; by_manufacturer: Total[]; by_kind: Total[];
};
type Recommendation = {
  device_id: string; device_name?: string; group_id?: string; manufacturer?: string; model?: string;
  age_months: number | null; age_source?: string; observed_at: string | null;
  action: Action; priority: "urgent" | "planned" | "watch" | "none"; score: number; reasons: string[]; parts: Part[];
  projections: Projection[]; cost?: Cost;
};
type Plan = {
  generated_at: string; horizon: string; wear_history: boolean; partial: boolean; inventory_unreadable: number;
  group_id?: string; manufacturer?: string;
  groups: string[]; manufacturers: string[]; devices: Recommendation[]; budget?: Budget;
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
const currencies = ["INR", "USD", "GBP", "EUR"];
const kindLabels: Record<string, string> = {
  device: "Whole devices", upgrade: "Upgrades (saved cost)", battery: "Batteries", storage: "Drives", memory: "Memory", cpu: "Cooling repairs",
};
const sourceLabels: Record<string, string> = {
  saved_replacement_cost: "saved replacement cost", saved_repair_cost: "saved repair cost",
  saved_upgrade_cost: "saved upgrade cost", stored_part_price: "stored market price, parts only", manual_part_price: "manual price",
};
const unpricedLabels: Record<string, string> = {
  no_saved_cost: "no saved cost: enter it under the device’s lifecycle costs",
  no_part_number: "the inventory has no part number for it",
  no_part_price: "no stored price: look it up in Part prices",
  outdated_part_price: "its stored price is over 30 days old: refresh it in Part prices",
  part_prices_off: "Part prices are off",
};

function readPlan(raw: unknown): Plan | undefined {
  if (isRecord(raw) && raw.schema_version === "device-audit.condition-plan.v1" && Array.isArray(raw.devices) &&
      Array.isArray(raw.groups) && Array.isArray(raw.manufacturers) && typeof raw.partial === "boolean" &&
      typeof raw.horizon === "string" && typeof raw.wear_history === "boolean" && typeof raw.inventory_unreadable === "number") return raw as Plan;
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

function amount(low: number, high: number, currency: string) {
  const money = (minor: number) => new Intl.NumberFormat(undefined, { style: "currency", currency, minimumFractionDigits: 0, maximumFractionDigits: 0 }).format(minor / 100);
  return low === high ? money(low) : money(low) + "–" + money(high);
}

function costLine(l: CostLine, currency: string) {
  const what = l.kind === "device" ? "Whole device" : l.kind === "upgrade" ? "Parts upgrade" : (kindLabels[l.kind] ?? l.kind) + " " + (l.component_id ?? "") + (l.part_number ? " (" + l.part_number + ")" : "");
  return l.low_minor !== null && l.high_minor !== null
    ? `${what}: ${amount(l.low_minor, l.high_minor, currency)}, ${sourceLabels[l.source ?? ""] ?? l.source}${l.manual_set_at ? " · " + new Date(l.manual_set_at).toLocaleDateString() : ""}`
    : `${what}: not priced, ${unpricedLabels[l.unpriced ?? ""] ?? l.unpriced}`;
}

// One slice of the plan budget, largest first, with unpriced work called out.
function BudgetTable({ title, rows, label, currency }: { title: string; rows: Total[]; label: (key: string) => string; currency: string }) {
  if (rows.length === 0) return null;
  return <div><h3 className="text-sm font-medium">{title}</h3>
    <table className="mt-1 w-full text-sm"><tbody>{rows.map(t => <tr key={t.key} className="border-t">
      <th scope="row" className="py-1 pr-2 text-left font-normal">{label(t.key)}</th>
      <td className="py-1 pr-2 text-right tabular-nums">{t.devices} device{t.devices === 1 ? "" : "s"}</td>
      <td className="py-1 text-right tabular-nums">{amount(t.low_minor, t.high_minor, currency)}{t.unpriced_lines > 0 && <span className="block text-xs text-muted-foreground">+ {t.unpriced_lines} unpriced</span>}</td>
    </tr>)}</tbody></table></div>;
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
  const [currency, setCurrency] = useState("INR");
  // Budgets show saved lifecycle costs, which only administrators may read.
  const admin = useConsoleWorkspace().session.role === "admin";
  const query = new URLSearchParams(admin ? { currency } : {});
  if (group) query.set("group_id", group);
  if (vendor) query.set("manufacturer", vendor);
  if (horizon !== years[1].value) query.set("horizon", horizon);
  const url = query.size ? api + "?" + query.toString() : api;
  const read = useCallback(readPlan, []);
  const { state, refresh, pending } = useConsoleData(url, read, true);
  const plan = state.kind === "data" ? state.value : undefined;
  // The previous filters' plan stays visible, marked, until the new one loads.
  const stale = plan !== undefined && pending;
  const budget = plan?.budget;
  const counts = new Map<Action, number>();
  for (const d of plan?.devices ?? []) counts.set(d.action, (counts.get(d.action) ?? 0) + 1);

  return <div className="mx-auto w-full max-w-5xl space-y-4 p-4 md:p-6" aria-busy={state.kind === "loading" || pending}>
    <Card><CardHeader>
      <CardTitle>What to replace, repair or watch</CardTitle>
      <CardDescription>From each device’s latest battery, drive, memory and cooling readings, its daily wear trend and its age. Review each action before you order parts.</CardDescription>
    </CardHeader><CardContent className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-4">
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
        {admin ? <div className="space-y-2"><Label htmlFor="plan-currency">Currency</Label>
          <NativeSelect id="plan-currency" value={currency} onChange={e => setCurrency(e.target.value)}>
            {currencies.map(c => <option key={c}>{c}</option>)}
          </NativeSelect></div> : <p className="self-end text-sm text-muted-foreground">An administrator can see this plan’s budget.</p>}
      </div>
      {state.kind === "loading" && <p role="status">Reading device condition…</p>}
      {state.kind === "error" && <p role="alert">Recommendations couldn’t load. <Button variant="link" className="h-auto p-0" onClick={refresh}>Retry</Button></p>}
      {stale && <p role="status" className="text-sm">Updating the plan… The figures below are from the last load.</p>}
      {plan && <p role="status" className={"text-sm" + (stale ? " opacity-60" : "")}>
        {plan.devices.length} device{plan.devices.length === 1 ? "" : "s"}
        {(["replace", "upgrade", "repair", "retain", "insufficient_evidence"] as const).filter(a => counts.get(a)).map(a => " · " + counts.get(a) + " " + actionLabels[a].toLowerCase()).join("")}
        {plan.partial && " · the first 2,000 devices only"}
        {" · trends projected to " + day(plan.horizon)}
      </p>}
      {plan && !plan.wear_history && <p className="text-sm text-muted-foreground">This controller has no daily wear history, so wear trends aren’t projected.</p>}
      {plan && plan.inventory_unreadable > 0 && <p role="alert" className="text-sm">
        {plan.inventory_unreadable} device{plan.inventory_unreadable === 1 ? "’s" : "s’"} stored inventory couldn’t be read, so {plan.inventory_unreadable === 1 ? "its" : "their"} lab and vendor are unknown.
        {(plan.group_id || plan.manufacturer) ? " This filtered plan and its budget may leave " + (plan.inventory_unreadable === 1 ? "it" : "them") + " out." : ""}
      </p>}
    </CardContent></Card>
    {budget && budget.total.devices > 0 && <Card className={stale ? "opacity-60" : undefined}><CardHeader>
      <CardTitle>Budget through {day(plan.horizon)}</CardTitle>
      <CardDescription>
        {budget.total.unpriced_lines > 0 ? "Known subtotal " : "Estimated "}{amount(budget.total.low_minor, budget.total.high_minor, budget.currency)} for {budget.total.devices} device{budget.total.devices === 1 ? "" : "s"}
        {budget.total.unpriced_lines > 0 && `, plus ${budget.total.unpriced_lines} unpriced item${budget.total.unpriced_lines === 1 ? "" : "s"}`}.
        {" "}Saved costs are your lifecycle inputs; market prices are retail parts only, without labour, tax or shipping
        {budget.oldest_price_check && ", checked from " + new Date(budget.oldest_price_check).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" })}.
        {budget.unassessed > 0 && ` ${budget.unassessed} device${budget.unassessed === 1 ? " has" : "s have"} no condition data and ${budget.unassessed === 1 ? "isn’t" : "aren’t"} budgeted.`}
        {!budget.part_prices && " Part prices are off, so parts are priced only from saved upgrade costs."}
      </CardDescription>
    </CardHeader><CardContent className="grid gap-4 sm:grid-cols-2" aria-label="Plan budget">
      <BudgetTable title="By priority" rows={budget.by_priority} currency={budget.currency} label={k => k === "urgent" ? "Urgent" : k === "planned" ? "Planned" : k} />
      <BudgetTable title="By component" rows={budget.by_kind} currency={budget.currency} label={k => kindLabels[k] ?? k} />
      <BudgetTable title="By lab or group" rows={budget.by_group} currency={budget.currency} label={k => k || "No group"} />
      <BudgetTable title="By vendor" rows={budget.by_manufacturer} currency={budget.currency} label={k => k || "Unknown vendor"} />
    </CardContent></Card>}
    {plan && plan.devices.length > 0 && <Card className={stale ? "opacity-60" : undefined}><CardContent className="pt-6">
      <ul className="divide-y" aria-label="Device recommendations">{plan.devices.map(d => <li key={d.device_id} className="grid gap-1 py-3 text-sm sm:grid-cols-[2fr_3fr] [overflow-wrap:anywhere]">
        <span>
          <DeviceLink id={d.device_id} name={d.device_name} href={"/console/devices/" + encodeURIComponent(d.device_id)} />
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
          {d.projections.length > 0 && <ul className="mt-1 space-y-0.5 text-muted-foreground" aria-label={"Wear trends for " + (d.device_name || d.device_id)}>
            {d.projections.map(p => <li key={p.gauge}>{trend(p, plan.horizon)}</li>)}
          </ul>}
          {d.cost && d.cost.lines.length > 0 && <ul className="mt-1 space-y-0.5" aria-label={"Cost for " + (d.device_name || d.device_id)}>
            {d.cost.lines.map(l => <li key={l.kind + (l.component_id ?? "")}>{costLine(l, plan.budget?.currency ?? currency)}</li>)}
          </ul>}
        </span>
      </li>)}</ul>
    </CardContent></Card>}
    {plan && plan.devices.length === 0 && <p className="text-sm">No enrolled devices match these filters.</p>}
  </div>;
}
