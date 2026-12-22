"use client";

import { PartsSummary, type PartsEstimate } from "@/components/parts-estimate";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { DeviceLink } from "@/components/device-name";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { DevicePicker, useDeviceChoices } from "@/components/device-picker";
import { download } from "@/lib/installer-files";

type Range = { Low: number; High: number };
type Scenario = { KnownSubtotal: Range; Total: Range | null; UnpricedDeviceIDs: string[] | null };
type Decision = { DeviceID: string; DeviceName?: string; Action: string; ComponentIDs: string[] | null; ComponentCategory: string; PlannedOutlay: Range | null; Reasons: string[] | null };
type ListingDraft = {
  version: 1; manufacturer: string; part_number: string; source_url: string;
  currency: string; listed_minor: number; checked_at: string;
};
type QuoteRow = { id: number; listing?: ListingDraft };
const listingDraftKey = "device-audit:part-listing:v1";
function readListingDraft(raw: string): ListingDraft {
  if (raw.length > 4096) throw new Error("The listing is too large to import.");
  const v = JSON.parse(raw) as Partial<ListingDraft> | null;
  if (!v || v.version !== 1 || typeof v.manufacturer !== "string" || !/^[A-Za-z0-9][A-Za-z0-9 .&()-]{1,63}$/.test(v.manufacturer) ||
      typeof v.part_number !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._/-]{2,63}$/.test(v.part_number) ||
      typeof v.source_url !== "string" || v.source_url.length > 1024 || !["INR", "USD", "GBP", "EUR"].includes(v.currency ?? "") ||
      typeof v.listed_minor !== "number" || !Number.isSafeInteger(v.listed_minor) || v.listed_minor < 1 || v.listed_minor > 100_000_000_000 ||
      typeof v.checked_at !== "string") throw new Error("The saved draft does not contain a usable listing.");
  const source = new URL(v.source_url);
  const checked = Date.parse(v.checked_at);
  if (source.protocol !== "https:" || source.username || source.password || source.port || !source.hostname.includes(".") ||
      !Number.isFinite(checked) || checked > Date.now() + 60_000 || Date.now() - checked > 24 * 60 * 60 * 1000) {
    throw new Error("The listing is stale or doesn’t have a usable source. Run a new price lookup.");
  }
  return v as ListingDraft;
}

type Quote = {
  device_id: string; component_id: string; part_number: string; source_url: string; currency: string;
  quoted_on: string; valid_through: string; installed_minor: number; compatible: boolean; complete_plan: boolean;
};
type Result = {
  parts_estimate: PartsEstimate;
  device_names?: Record<string, string>;
  reviewed_quotes: Quote[];
  quotes_expiring_before_cycle: { device_id: string; component_id: string; valid_through: string }[];
  generated_at: string;
  cycle_date: string;
  system_cost_override: Range | null;
  disposal_minor_per_replaced_system: number | null;
  resale_minor_per_replaced_system: number | null;
  replace_all_net: Range | null;
  evidence_led_net: Range | null;
  plan: {
    Currency: string; FleetSize: number; ReplacePercent: number | null;
    Replace: number; Repair: number; Upgrade: number; Keep: number; Unknown: number;
    RepairPercent: number | null; UpgradePercent: number | null; KeepPercent: number | null; UnknownPercent: number | null;
    ReplaceAll: Scenario; EvidenceLed: Scenario; CostAvoided: Range | null; Devices: Decision[];
  };
};
const actions: Record<string, string> = { replace: "Replace device", repair: "Repair", upgrade: "Upgrade", retain: "Keep", insufficient_evidence: "Needs more evidence" };
// Plain-language text for lifecycle rationale and refusal codes. Unlisted
// codes fall back to the code with spaces so a new code is never hidden.
const reasonText: Record<string, string> = {
  telemetry_evidence_missing: "No current telemetry", prediction_evidence_missing: "No current health forecast",
  telemetry_schema_incompatible: "Telemetry format not supported", prediction_stale: "Health forecast is out of date",
  prediction_not_bound_to_telemetry: "Forecast doesn’t match the telemetry", prediction_health_unknown: "Forecast health unknown",
  cost_age_inputs_missing: "Costs or age not entered in Lifecycle", diagnostic_corroboration_missing: "No diagnostic confirms the forecast",
  diagnostic_inconclusive: "Diagnostic was inconclusive", diagnostic_completed: "Diagnostic confirms the forecast",
  low_failure_risk: "Low failure risk", elevated_failure_risk: "Elevated failure risk", service_age_exceeded: "Past its planned service life",
  repair_uneconomic: "Repair costs too much compared with replacement", repair_economic: "Repair costs less than replacement",
  upgrade_addresses_forecast_component: "An upgrade fixes the forecast component",
  sustainability_not_assessed: "Sustainability not assessed", longevity_not_assessed: "Longevity not assessed",
  evidence_expired: "Saved evidence has expired", evidence_not_found: "Saved evidence was not found",
  evidence_source_not_found: "Evidence source was not found", evidence_wrong_scope: "Evidence belongs to another device",
  evidence_invalid: "Saved evidence is unreadable", evidence_kind_mismatch: "Saved evidence is the wrong type",
  invalid_cost_age_inputs: "Saved costs or age are invalid", invalid_request: "Lifecycle inputs are incomplete",
};
const reasonLabel = (code: string) => reasonText[code] ?? code.replaceAll("_", " ");
const percent = (value: number | null) => value === null ? "" : " (" + new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(value) + "%)";

function minor(value: FormDataEntryValue | null) {
  const text = typeof value === "string" ? value.trim() : "";
  if (!text) return "";
  if (!/^\d{1,10}(?:\.\d{1,2})?$/.test(text)) throw new Error("Enter a nonnegative amount with at most two decimal places.");
  const [major, fraction = ""] = text.split(".");
  return String(Number(major) * 100 + Number(fraction.padEnd(2, "0")));
}

function csvCell(value: unknown) {
  const text = String(value ?? "");
  return '"' + (/^[=+@\-\t\r]/.test(text) ? "'" : "") + text.replaceAll('"', '""') + '"';
}

function deviceNameFor(result: Result, id: string) {
  return result.device_names?.[id] || result.plan.Devices.find(d => d.DeviceID === id)?.DeviceName || "";
}

function deviceInlineLabel(id: string, name: string) {
  return name ? `${name} (${id})` : id;
}

function exportPlan(result: Result) {
  const p = result.plan;
  const lo = (r: Range | null | undefined) => r?.Low;
  const hi = (r: Range | null | undefined) => r?.High;
  const unpricedNames = (ids: string[] | null) => (ids ?? []).map(id => deviceNameFor(result, id)).filter(Boolean).join(" ");
  const rows: unknown[][] = [["Planning estimate, not an accounting figure. Amounts are in minor currency units; blank means unknown, not zero."],
    ["Currency", p.Currency], ["Calculated at", result.generated_at], ["Planned cycle date", result.cycle_date],
    ["Replacement cost override per system, low (minor units)", lo(result.system_cost_override)],
    ["Replacement cost override per system, high (minor units)", hi(result.system_cost_override)],
    ["Disposal per replaced system (minor units)", result.disposal_minor_per_replaced_system],
    ["Resale per replaced system (minor units)", result.resale_minor_per_replaced_system],
    ["Recommendation", "Devices", "Percent of selected devices"],
    ["All selected devices", p.FleetSize, p.FleetSize ? 100 : ""], ["Replace devices", p.Replace, p.ReplacePercent],
    ["Repair", p.Repair, p.RepairPercent], ["Upgrade", p.Upgrade, p.UpgradePercent], ["Keep", p.Keep, p.KeepPercent],
    ["Unknown recommendations", p.Unknown, p.UnknownPercent],
    ["Replacement percent", p.ReplacePercent],
    ["Scenario", "Known subtotal low", "Known subtotal high", "Complete outlay low", "Complete outlay high", "Net after disposal and resale low", "Net after disposal and resale high", "Unpriced devices", "Unpriced device names", "Unpriced device IDs"],
    ["Replace all", lo(p.ReplaceAll.KnownSubtotal), hi(p.ReplaceAll.KnownSubtotal), lo(p.ReplaceAll.Total), hi(p.ReplaceAll.Total), lo(result.replace_all_net), hi(result.replace_all_net), p.ReplaceAll.UnpricedDeviceIDs?.length ?? 0, unpricedNames(p.ReplaceAll.UnpricedDeviceIDs), (p.ReplaceAll.UnpricedDeviceIDs ?? []).join(" ")],
    ["Evidence led", lo(p.EvidenceLed.KnownSubtotal), hi(p.EvidenceLed.KnownSubtotal), lo(p.EvidenceLed.Total), hi(p.EvidenceLed.Total), lo(result.evidence_led_net), hi(result.evidence_led_net), p.EvidenceLed.UnpricedDeviceIDs?.length ?? 0, unpricedNames(p.EvidenceLed.UnpricedDeviceIDs), (p.EvidenceLed.UnpricedDeviceIDs ?? []).join(" ")],
    ["Gross outlay avoided low", lo(p.CostAvoided)], ["Gross outlay avoided high", hi(p.CostAvoided)],
    ["Device name", "Device ID", "Recommendation", "Why", "Component category", "Components", "Planned outlay low", "Planned outlay high"]];
  for (const d of p.Devices) rows.push([d.DeviceName || deviceNameFor(result, d.DeviceID), d.DeviceID, actions[d.Action] ?? "Needs review", (d.Reasons ?? []).map(reasonLabel).join("; "), d.ComponentCategory, (d.ComponentIDs ?? []).join(" "), lo(d.PlannedOutlay), hi(d.PlannedOutlay)]);
  if (result.reviewed_quotes.length) {
    const lapsing = new Set(result.quotes_expiring_before_cycle.map(q => q.device_id + "/" + q.component_id));
    rows.push(["Reviewed quote device name", "Reviewed quote device ID", "Component", "Manufacturer part number", "Source", "Quoted on", "Valid through", "Installed cost (minor units)", "Full job reviewed", "Expires before cycle"]);
    for (const q of result.reviewed_quotes) rows.push([deviceNameFor(result, q.device_id), q.device_id, q.component_id, q.part_number, q.source_url, q.quoted_on, q.valid_through, q.installed_minor, q.complete_plan ? "Yes" : "", lapsing.has(q.device_id + "/" + q.component_id) ? "Yes" : ""]);
  }
  // Numeric cells keep their numeric value, including a net credit.
  download("device-audit-replacement-budget.csv", rows.map(row => row.map(v => typeof v === "number" ? String(v) : csvCell(v)).join(",")).join("\r\n") + "\r\n", "text/csv");
}

export function ReplacementBudget() {
  const { session, sessionExpired, revision } = useConsoleWorkspace();
  const choices = useDeviceChoices();
  const [result, setResult] = useState<Result>();
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const [quoteRows, setQuoteRows] = useState<QuoteRow[]>([]);
  const [hasListingDraft, setHasListingDraft] = useState(false);
  const quoteCounter = useRef(0);
  const request = useRef<AbortController | null>(null);
  useEffect(() => {
    request.current?.abort();
    request.current = null;
    setResult(undefined);
    setError("");
    setPending(false);
    try {
      setHasListingDraft(session.role === "admin" && Boolean(sessionStorage.getItem(listingDraftKey)));
    } catch {
      setHasListingDraft(false);
    }
    return () => request.current?.abort();
  }, [revision, session.role]);

  async function calculate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (request.current || session.role !== "admin") return;
    setError("");
    setResult(undefined);
    const form = new FormData(event.currentTarget);
    let quotes: Quote[];
    const params = new URLSearchParams({ currency: String(form.get("currency")) });
    try {
      const disposal = minor(form.get("disposal_minor"));
      const resale = minor(form.get("resale_minor"));
      if (Boolean(disposal) !== Boolean(resale)) throw new Error("Enter both disposal and resale amounts, or leave both blank. Enter 0 if an amount is known to be zero.");
      if (disposal) { params.set("disposal_minor", disposal); params.set("resale_minor", resale); }
      const system = minor(form.get("system_cost_minor"));
      const systemHigh = minor(form.get("system_cost_high_minor"));
      if (systemHigh && !system) throw new Error("Enter the low replacement cost before a high estimate.");
      if (systemHigh && Number(systemHigh) < Number(system)) throw new Error("The high replacement estimate must be at least the low estimate.");
      if (system) params.set("system_cost_minor", system);
      if (systemHigh) params.set("system_cost_high_minor", systemHigh);
      const cycle = String(form.get("cycle_date") ?? "").trim();
      if (cycle) params.set("cycle_date", cycle);
      const devices = String(form.get("devices") ?? "").split(/[\s,]+/).filter(Boolean);
      if (new Set(devices).size !== devices.length) throw new Error("Each device ID should appear only once.");
      if (devices.length > 100) throw new Error("Select up to 100 devices.");
      for (const id of devices) params.append("device", id);
      quotes = quoteRows.map(({ id }) => {
        const get = (name: string) => String(form.get(`quote-${id}-${name}`) ?? "").trim();
        const installed = minor(get("installed"));
        if (!get("device") || !get("component")) throw new Error("Select a device and component for each quote.");
        if (!installed || get("compatible") !== "on") throw new Error("Confirm fit and enter the installed amount for each quote.");
        return {
          device_id: get("device"), component_id: get("component"), part_number: get("part"), source_url: get("source"),
          currency: get("currency"), quoted_on: get("date"), valid_through: get("expiry"),
          installed_minor: Number(installed), compatible: true, complete_plan: get("complete") === "on",
        };
      });
      if (quotes.some(q => q.currency !== params.get("currency"))) throw new Error("Every quote must use the plan currency.");
    } catch (err) { setError(err instanceof Error ? err.message : "Check the budget inputs."); return; }

    const controller = new AbortController();
    request.current = controller;
    setPending(true);
    try {
      const response = await fetch("/console/api/replacement-budget?" + params.toString(), {
        cache: "no-store", credentials: "same-origin", signal: controller.signal,
        ...(quotes.length ? {
          method: "POST", headers: { Accept: "application/json", "Content-Type": "application/json", "X-CSRF-Token": session.csrf_token },
          body: JSON.stringify({ quotes }),
        } : { headers: { Accept: "application/json" } }),
      });
      if (response.status === 401) { sessionExpired(); return; }
      if (!response.ok) {
        setError(response.status === 422 ? (quotes.length ? "Each quote must target a selected active device with a current repair or upgrade recommendation." : "Select an active cohort of at most 100 devices. Revoked and fixture devices cannot be included.") :
          response.status === 400 ? (quotes.length ? "Check for duplicate components, expired quotes, invalid links, amounts outside the allowed range, or a cycle date in the past or more than 3 years ahead." : "Check the currency, cost assumptions, cycle date, or device IDs.") : "The lifecycle planner couldn’t load the fleet. Try again.");
        return;
      }
      const report: Result = await response.json();
      if (controller.signal.aborted) return;
      if (!report.plan || !Array.isArray(report.plan.Devices)) throw new Error("invalid report");
      setResult(report);
    } catch {
      if (!controller.signal.aborted) setError("The budget could not be calculated.");
    } finally {
      if (request.current === controller) {
        request.current = null;
        if (!controller.signal.aborted) setPending(false);
      }
    }
  }

  function importListing() {
    setError("");
    try {
      const raw = sessionStorage.getItem(listingDraftKey);
      if (!raw) throw new Error("No listing to import. Use Send to budget review on a part price first.");
      sessionStorage.removeItem(listingDraftKey);
      setHasListingDraft(false);
      const listing = readListingDraft(raw);
      const id = ++quoteCounter.current;
      setQuoteRows(current => [...current, { id, listing }]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "The listing could not be imported.");
    }
  }

  const p = result?.plan;
  const money = (value: number) => new Intl.NumberFormat(undefined, { style: "currency", currency: p?.Currency ?? "INR" }).format(value / 100);
  function show(range: Range | null) {
    return !range ? "Unknown" : range.Low === range.High ? money(range.Low) : money(range.Low) + " to " + money(range.High);
  }

  return <div className="mx-auto w-full max-w-5xl space-y-4 p-4 md:p-6">
    <Card><CardHeader>
      <CardTitle>Plan the next replacement cycle</CardTitle>
      <CardDescription>Compare replacing every selected device with following current lifecycle recommendations. No devices are changed.</CardDescription>
    </CardHeader><CardContent>
      {session.role !== "admin" ? <p role="alert">Replacement planning is available to deployment administrators.</p> : <form className="space-y-4" onSubmit={calculate}>
        <div className="grid gap-3 sm:grid-cols-2">
          <div className="space-y-2"><Label htmlFor="budget-currency">Currency</Label><NativeSelect id="budget-currency" name="currency">{["INR","USD","GBP","EUR"].map(c => <option key={c}>{c}</option>)}</NativeSelect></div>
          <div className="space-y-2"><Label htmlFor="system-cost">Replacement cost per system (optional)</Label><Input id="system-cost" name="system_cost_minor" inputMode="decimal" placeholder="Use saved device costs if blank" /></div>
          <div className="space-y-2"><Label htmlFor="system-cost-high">High estimate per system (optional)</Label><Input id="system-cost-high" name="system_cost_high_minor" inputMode="decimal" placeholder="Same as the replacement cost if blank" /></div>
          <div className="space-y-2"><Label htmlFor="cycle-date">Planned cycle date (optional)</Label><Input type="date" id="cycle-date" name="cycle_date" /><p className="text-xs text-muted-foreground">Up to 3 years ahead. Quotes that expire first are flagged. Recommendations use today’s evidence.</p></div>
          <div className="space-y-2"><Label htmlFor="disposal">Disposal per replaced system (optional)</Label><Input id="disposal" name="disposal_minor" inputMode="decimal" placeholder="Not included if blank" /></div>
          <div className="space-y-2"><Label htmlFor="resale">Resale per replaced system (optional)</Label><Input id="resale" name="resale_minor" inputMode="decimal" placeholder="Not included if blank" /></div>
        </div>
        <DevicePicker choices={choices} id="budget-devices" label="Devices (optional)" />
        <p className="text-sm text-muted-foreground">Leave empty to compare the active fleet (up to 100 devices).</p>
        <section className="space-y-3" aria-labelledby="reviewed-quote-inputs">
          <h3 className="font-semibold" id="reviewed-quote-inputs">Reviewed part quotes</h3>
          <p className="text-sm text-muted-foreground">Use a written quote or verified retailer price, including tax, delivery and installation. Quotes are used for this calculation only. Check the manufacturer or service manual for fit. Don’t paste a private link or serial number.</p>
          {quoteRows.map(({ id, listing }, index) => {
            const field = (name: string) => `quote-${id}-${name}`;
            return <fieldset key={id} className="grid min-w-0 gap-3 rounded-md border p-3">
              <legend className="px-1 text-sm font-medium">Quote {index + 1}</legend>
              {listing && <p className="text-sm text-muted-foreground">Listing for {listing.manufacturer}: {new Intl.NumberFormat(undefined, { style: "currency", currency: listing.currency }).format(listing.listed_minor / 100)} before installation. Check the source and enter the verified installed price below.</p>}
              <div className="grid gap-3 sm:grid-cols-2">
                <DevicePicker choices={choices} id={field("device")} label="Quote device" componentId={field("component")} />
                <div className="space-y-1"><Label htmlFor={field("part")}>Manufacturer part number</Label><Input id={field("part")} name={field("part")} maxLength={80} defaultValue={listing?.part_number} required /></div>
                <div className="space-y-1"><Label htmlFor={field("source")}>Quote source link</Label><Input type="url" id={field("source")} name={field("source")} maxLength={1024} defaultValue={listing?.source_url} placeholder="https://…" required /></div>
                <div className="space-y-1"><Label htmlFor={field("currency")}>Quote currency</Label><NativeSelect id={field("currency")} name={field("currency")} defaultValue={listing?.currency}>{["INR","USD","GBP","EUR"].map(c => <option key={c}>{c}</option>)}</NativeSelect></div>
                <div className="space-y-1"><Label htmlFor={field("installed")}>Total installed price for this line</Label><Input inputMode="decimal" id={field("installed")} name={field("installed")} required /></div>
                <div className="space-y-1"><Label htmlFor={field("date")}>Quote date</Label><Input type="date" id={field("date")} name={field("date")} required /></div>
                <div className="space-y-1"><Label htmlFor={field("expiry")}>Valid through</Label><Input type="date" id={field("expiry")} name={field("expiry")} required /></div>
              </div>
              <label className="flex items-start gap-2 text-sm"><input type="checkbox" name={field("compatible")} required /> I checked that this part fits this device and verified the price.</label>
              <label className="flex items-start gap-2 text-sm"><input type="checkbox" name={field("complete")} /> The quotes entered for this device cover the entire recommended job.</label>
              <Button type="button" variant="outline" className="justify-self-start" disabled={pending} onClick={() => setQuoteRows(current => current.filter(row => row.id !== id))}>Remove quote {index + 1}</Button>
            </fieldset>;
          })}
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" disabled={pending || quoteRows.length >= 100} onClick={() => { const id = ++quoteCounter.current; setQuoteRows(current => [...current, { id }]); }}>Add reviewed quote</Button>
            {hasListingDraft && <Button type="button" variant="outline" disabled={pending || quoteRows.length >= 100} onClick={importListing}>Import pricing listing</Button>}
          </div>
        </section>
        <Button type="submit" disabled={pending}>{pending ? "Reading lifecycle records…" : "Compare scenarios"}</Button>
        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
      </form>}
    </CardContent></Card>
    {result && p && <Card aria-live="polite"><CardHeader>
      <CardTitle>{p.Replace} of {p.FleetSize} devices marked for replacement{percent(p.ReplacePercent)}</CardTitle>
      <CardDescription>Out of {p.FleetSize} selected active devices: {p.Repair} repair{percent(p.RepairPercent)} · {p.Upgrade} upgrade{percent(p.UpgradePercent)} · {p.Keep} keep{percent(p.KeepPercent)} · {p.Unknown} need more evidence{percent(p.UnknownPercent)}</CardDescription>
    </CardHeader><CardContent className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2">
        {([["Replace all",p.ReplaceAll,result.replace_all_net],["Follow recommendations",p.EvidenceLed,result.evidence_led_net]] as const).map(([label,scenario,net]) =>
          <section key={label} className="rounded-lg border p-3"><h3 className="font-semibold">{label}</h3>
            <p>Gross outlay: {show(scenario.Total)}</p>
            {!scenario.Total && <p className="text-sm text-muted-foreground">Known subtotal {show(scenario.KnownSubtotal)} · {scenario.UnpricedDeviceIDs?.length ?? 0} devices unresolved</p>}
            {!!scenario.UnpricedDeviceIDs?.length && <p className="text-xs text-muted-foreground [overflow-wrap:anywhere]">No price yet for: {scenario.UnpricedDeviceIDs.map(id => deviceInlineLabel(id, deviceNameFor(result, id))).join(", ")}</p>}
            {net && <p>Net after disposal and resale: {show(net)}</p>}
          </section>)}
      </div>
      <PartsSummary estimate={result.parts_estimate} />
      <p>Gross cost avoided by following recommendations: {show(p.CostAvoided)}</p>
      {result.quotes_expiring_before_cycle.length > 0 && <p role="status" className="text-sm text-destructive [overflow-wrap:anywhere]">
        {result.quotes_expiring_before_cycle.length} reviewed quote{result.quotes_expiring_before_cycle.length === 1 ? "" : "s"} expire before {result.cycle_date}: {result.quotes_expiring_before_cycle.map(q => deviceInlineLabel(q.device_id, deviceNameFor(result, q.device_id)) + " · " + q.component_id + " (valid through " + q.valid_through + ")").join(", ")}. Renew {result.quotes_expiring_before_cycle.length === 1 ? "it" : "them"} before purchasing.
      </p>}
      <section aria-labelledby="budget-assumptions" className="space-y-1 rounded-lg border p-3 text-sm">
        <h3 id="budget-assumptions" className="font-semibold">Assumptions</h3>
        <ul className="list-disc space-y-1 pl-5">
          <li>Planned cycle date {result.cycle_date}. Recommendations and quote validity were checked at {new Date(result.generated_at).toLocaleString()}.</li>
          <li>Replacement cost per system: {result.system_cost_override ? show(result.system_cost_override) + " for every selected device" : "each device’s saved Lifecycle cost in " + p.Currency}.</li>
          <li>Repairs and upgrades: {result.reviewed_quotes.length ? result.reviewed_quotes.length + " reviewed installed quote" + (result.reviewed_quotes.length === 1 ? "" : "s") + ", otherwise " : ""}saved Lifecycle repair or upgrade costs. Replaced devices don’t also pay for parts.</li>
          <li>{result.disposal_minor_per_replaced_system !== null && result.resale_minor_per_replaced_system !== null ? "Each replaced system costs " + money(result.disposal_minor_per_replaced_system) + " to dispose of and returns " + money(result.resale_minor_per_replaced_system) + " in resale." : "Disposal and resale are not included, so no net figure is shown."}</li>
          <li>Keep means no planned spending this cycle, not zero lifetime cost. Devices without a price are listed above and not counted as zero.</li>
        </ul>
      </section>
      <p className="text-xs text-muted-foreground">This is a planning estimate, not an accounting loss. Ranges show the low and high estimates you entered.</p>
      <ul className="divide-y" aria-label="Device recommendations">{p.Devices.map(d => <li key={d.DeviceID} className="grid gap-1 py-2 text-sm sm:grid-cols-[2fr_2fr_1fr] [overflow-wrap:anywhere]">
        <DeviceLink id={d.DeviceID} name={d.DeviceName || deviceNameFor(result, d.DeviceID)} href={"/console/devices/" + encodeURIComponent(d.DeviceID) + "/lifecycle"} />
        <span>
          <span className="font-medium">{actions[d.Action] ?? "Review"}{d.ComponentCategory ? " · " + d.ComponentCategory : ""}</span>
          {!!d.Reasons?.length && <span className="block text-muted-foreground">Why: {d.Reasons.map(reasonLabel).join("; ")}</span>}
          {!!d.ComponentIDs?.length && <span className="block text-muted-foreground">Components: {d.ComponentIDs.join(", ")}</span>}
        </span>
        <span>{show(d.PlannedOutlay)}</span>
      </li>)}</ul>
      {result.reviewed_quotes.length > 0 && <section aria-labelledby="reviewed-quote-results" className="space-y-2">
        <h3 id="reviewed-quote-results" className="font-semibold">Quotes used in this comparison</h3>
        <ul className="divide-y">{result.reviewed_quotes.map(q => {
          const name = deviceNameFor(result, q.device_id);
          return <li key={q.device_id + "/" + q.component_id} className="py-2 text-sm [overflow-wrap:anywhere]">
            <strong>{name || q.device_id} · {q.component_id}</strong>
            {name && <span className="block font-mono text-[11px] text-muted-foreground">{q.device_id}</span>}
            <p>{q.part_number} · {money(q.installed_minor)} installed</p>
            <p className="text-muted-foreground">Quoted {q.quoted_on} · Valid through {q.valid_through} · <a href={q.source_url} target="_blank" rel="noreferrer" className="underline">Quote source</a></p>
          </li>;
        })}</ul>
        <p className="text-xs text-muted-foreground">For devices with reviewed quotes, these lines replace the saved repair cost. A device remains unresolved unless you confirm the whole job is covered.</p>
      </section>}
      <Button type="button" variant="outline" onClick={() => exportPlan(result)}>Export CSV</Button>
    </CardContent></Card>}
  </div>;
}
