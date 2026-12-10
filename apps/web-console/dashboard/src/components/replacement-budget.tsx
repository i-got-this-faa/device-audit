"use client";

import Link from "next/link";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { download } from "@/lib/installer-files";

type Range = { Low: number; High: number };
type Scenario = { KnownSubtotal: Range; Total: Range | null; UnpricedDeviceIDs: string[] | null };
type Decision = { DeviceID: string; Action: string; ComponentCategory: string; PlannedOutlay: Range | null };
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
  reviewed_quotes: Quote[];
  generated_at: string;
  system_cost_override: Range | null;
  disposal_minor_per_replaced_system: number | null;
  resale_minor_per_replaced_system: number | null;
  replace_all_net: Range | null;
  evidence_led_net: Range | null;
  plan: {
    Currency: string; FleetSize: number; ReplacePercent: number | null;
    Replace: number; Repair: number; Upgrade: number; Keep: number; Unknown: number;
    ReplaceAll: Scenario; EvidenceLed: Scenario; CostAvoided: Range | null; Devices: Decision[];
  };
};
const actions: Record<string, string> = { replace: "Replace device", repair: "Repair", upgrade: "Upgrade", retain: "Keep", insufficient_evidence: "Needs more evidence" };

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

function exportPlan(result: Result) {
  const p = result.plan;
  const rows: unknown[][] = [["Currency", p.Currency], ["Calculated at", result.generated_at],
    ["Replacement cost override per system (minor units)", result.system_cost_override?.Low],
    ["Disposal per replaced system (minor units)", result.disposal_minor_per_replaced_system],
    ["Resale per replaced system (minor units)", result.resale_minor_per_replaced_system],
    ["All selected devices", p.FleetSize], ["Replace devices", p.Replace],
    ["Replacement percent", p.ReplacePercent], ["Unknown recommendations", p.Unknown],
    ["Scenario", "Known subtotal (minor units)", "Complete total (minor units)", "Unpriced devices"],
    ["Replace all", p.ReplaceAll.KnownSubtotal.Low, p.ReplaceAll.Total?.Low, p.ReplaceAll.UnpricedDeviceIDs?.length ?? 0],
    ["Evidence led", p.EvidenceLed.KnownSubtotal.Low, p.EvidenceLed.Total?.Low, p.EvidenceLed.UnpricedDeviceIDs?.length ?? 0],
    ["Gross outlay avoided", "", p.CostAvoided?.Low], ["Replace all net", "", result.replace_all_net?.Low],
    ["Evidence led net", "", result.evidence_led_net?.Low],
    ["Device", "Recommendation", "Component category", "Planned outlay (minor units)"]];
  for (const d of p.Devices) rows.push([d.DeviceID, actions[d.Action] ?? "Needs review", d.ComponentCategory, d.PlannedOutlay?.Low]);
  if (result.reviewed_quotes.length) {
    rows.push(["Reviewed quote device", "Component", "Manufacturer part number", "Source", "Quoted on", "Valid through", "Installed cost (minor units)", "Full job reviewed"]);
    for (const q of result.reviewed_quotes) rows.push([q.device_id, q.component_id, q.part_number, q.source_url, q.quoted_on, q.valid_through, q.installed_minor, q.complete_plan ? "Yes" : ""]);
  }
  // Numeric cells keep their numeric value, including a net credit.
  download("device-audit-replacement-budget.csv", rows.map(row => row.map(v => typeof v === "number" ? String(v) : csvCell(v)).join(",")).join("\r\n") + "\r\n", "text/csv");
}

export function ReplacementBudget() {
  const { session, sessionExpired, revision } = useConsoleWorkspace();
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
      if (system) params.set("system_cost_minor", system);
      const devices = String(form.get("devices") ?? "").split(/[\s,]+/).filter(Boolean);
      if (new Set(devices).size !== devices.length) throw new Error("Each device ID should appear only once.");
      if (devices.length > 100) throw new Error("Select up to 100 devices.");
      for (const id of devices) params.append("device", id);
      quotes = quoteRows.map(({ id }) => {
        const get = (name: string) => String(form.get(`quote-${id}-${name}`) ?? "").trim();
        const installed = minor(get("installed"));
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
          response.status === 400 ? (quotes.length ? "Check for duplicate components, expired quotes, invalid links, or amounts outside the allowed range." : "Check the currency, cost assumptions, or device IDs.") : "The lifecycle planner couldn’t load the fleet. Try again.");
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
          <div className="space-y-2"><Label htmlFor="disposal">Disposal per replaced system (optional)</Label><Input id="disposal" name="disposal_minor" inputMode="decimal" placeholder="Not included if blank" /></div>
          <div className="space-y-2"><Label htmlFor="resale">Resale per replaced system (optional)</Label><Input id="resale" name="resale_minor" inputMode="decimal" placeholder="Not included if blank" /></div>
        </div>
        <div className="space-y-2"><Label htmlFor="budget-devices">Device IDs (optional)</Label>
          <Textarea id="budget-devices" name="devices" rows={3} placeholder="Separate IDs with commas or new lines." />
          <p className="text-sm text-muted-foreground">Leave blank to use the active fleet if it fits in one page. For larger fleets, choose up to 100 devices from <Link href="/console/devices" className="underline">Devices</Link>.</p>
        </div>
        <section className="space-y-3" aria-labelledby="reviewed-quote-inputs">
          <h3 className="font-semibold" id="reviewed-quote-inputs">Reviewed part quotes</h3>
          <p className="text-sm text-muted-foreground">Use a written quote or verified retailer price, including tax, delivery and installation. Quotes are used for this calculation only. Check the manufacturer or service manual for fit. Don’t paste a private link or serial number.</p>
          {quoteRows.map(({ id, listing }, index) => {
            const field = (name: string) => `quote-${id}-${name}`;
            return <fieldset key={id} className="grid min-w-0 gap-3 rounded-md border p-3">
              <legend className="px-1 text-sm font-medium">Quote {index + 1}</legend>
              {listing && <p className="text-sm text-muted-foreground">Listing for {listing.manufacturer}: {new Intl.NumberFormat(undefined, { style: "currency", currency: listing.currency }).format(listing.listed_minor / 100)} before installation. Check the source and enter the verified installed price below.</p>}
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1"><Label htmlFor={field("device")}>Quote device ID</Label><Input id={field("device")} name={field("device")} maxLength={128} required /></div>
                <div className="space-y-1"><Label htmlFor={field("component")}>Component ID</Label><Input id={field("component")} name={field("component")} maxLength={128} placeholder="For example: storage:disk-0" required /></div>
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
      <CardTitle>{p.Replace} of {p.FleetSize} devices marked for replacement{p.ReplacePercent !== null ? " (" + new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 }).format(p.ReplacePercent) + "%)" : ""}</CardTitle>
      <CardDescription>{p.Repair} repair · {p.Upgrade} upgrade · {p.Keep} keep · {p.Unknown} need more evidence</CardDescription>
    </CardHeader><CardContent className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2">
        {([["Replace all",p.ReplaceAll,result.replace_all_net],["Follow recommendations",p.EvidenceLed,result.evidence_led_net]] as const).map(([label,scenario,net]) =>
          <section key={label} className="rounded-lg border p-3"><h3 className="font-semibold">{label}</h3>
            <p>Gross outlay: {show(scenario.Total)}</p>
            {!scenario.Total && <p className="text-sm text-muted-foreground">Known subtotal {show(scenario.KnownSubtotal)} · {scenario.UnpricedDeviceIDs?.length ?? 0} devices unresolved</p>}
            {net && <p>Net after disposal and resale: {show(net)}</p>}
          </section>)}
      </div>
      <p>Gross cost avoided by following recommendations: {show(p.CostAvoided)}</p>
      <p className="text-xs text-muted-foreground">Based on saved costs and lifecycle evidence at {new Date(result.generated_at).toLocaleString()}. Missing prices are not assumed to be zero. This is a planning estimate, not an accounting loss.</p>
      <ul className="divide-y">{p.Devices.map(d => <li key={d.DeviceID} className="grid gap-1 py-2 text-sm sm:grid-cols-[2fr_1fr_1fr] [overflow-wrap:anywhere]">
        <Link href={"/console/devices/" + encodeURIComponent(d.DeviceID) + "/lifecycle"} className="underline">{d.DeviceID}</Link>
        <span>{actions[d.Action] ?? "Review"}{d.ComponentCategory ? " · " + d.ComponentCategory : ""}</span>
        <span>{show(d.PlannedOutlay)}</span>
      </li>)}</ul>
      {result.reviewed_quotes.length > 0 && <section aria-labelledby="reviewed-quote-results" className="space-y-2">
        <h3 id="reviewed-quote-results" className="font-semibold">Quotes used in this comparison</h3>
        <ul className="divide-y">{result.reviewed_quotes.map(q => <li key={q.device_id + "/" + q.component_id} className="py-2 text-sm [overflow-wrap:anywhere]">
          <strong>{q.device_id} · {q.component_id}</strong>
          <p>{q.part_number} · {money(q.installed_minor)} installed</p>
          <p className="text-muted-foreground">Quoted {q.quoted_on} · Valid through {q.valid_through} · <a href={q.source_url} target="_blank" rel="noreferrer" className="underline">Quote source</a></p>
        </li>)}</ul>
        <p className="text-xs text-muted-foreground">For devices with reviewed quotes, these lines replace the saved repair cost. A device remains unresolved unless you confirm the whole job is covered.</p>
      </section>}
      <Button type="button" variant="outline" onClick={() => exportPlan(result)}>Export CSV</Button>
    </CardContent></Card>}
  </div>;
}
