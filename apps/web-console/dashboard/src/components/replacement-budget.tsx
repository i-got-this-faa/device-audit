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
type Result = {
  generated_at: string;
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
    ["All selected devices", p.FleetSize], ["Replace devices", p.Replace],
    ["Replacement percent", p.ReplacePercent], ["Unknown recommendations", p.Unknown],
    ["Scenario", "Known subtotal (minor units)", "Complete total (minor units)", "Unpriced devices"],
    ["Replace all", p.ReplaceAll.KnownSubtotal.Low, p.ReplaceAll.Total?.Low, p.ReplaceAll.UnpricedDeviceIDs?.length ?? 0],
    ["Evidence led", p.EvidenceLed.KnownSubtotal.Low, p.EvidenceLed.Total?.Low, p.EvidenceLed.UnpricedDeviceIDs?.length ?? 0],
    ["Gross outlay avoided", "", p.CostAvoided?.Low], ["Replace all net", "", result.replace_all_net?.Low],
    ["Evidence led net", "", result.evidence_led_net?.Low],
    ["Device", "Recommendation", "Component category", "Planned outlay (minor units)"]];
  for (const d of p.Devices) rows.push([d.DeviceID, actions[d.Action] ?? "Needs review", d.ComponentCategory, d.PlannedOutlay?.Low]);
  // Numeric cells keep their numeric value, including a net credit.
  download("device-audit-replacement-budget.csv", rows.map(row => row.map(v => typeof v === "number" ? String(v) : csvCell(v)).join(",")).join("\r\n") + "\r\n", "text/csv");
}

export function ReplacementBudget() {
  const { session, sessionExpired } = useConsoleWorkspace();
  const [result, setResult] = useState<Result>();
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  async function calculate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (request.current || session.role !== "admin") return;
    setError("");
    setResult(undefined);
    const form = new FormData(event.currentTarget);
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
    } catch (err) { setError(err instanceof Error ? err.message : "Check the budget inputs."); return; }

    const controller = new AbortController();
    request.current = controller;
    setPending(true);
    try {
      const response = await fetch("/console/api/replacement-budget?" + params.toString(), {
        cache: "no-store", credentials: "same-origin", signal: controller.signal, headers: { Accept: "application/json" },
      });
      if (response.status === 401) { sessionExpired(); return; }
      if (!response.ok) {
        setError(response.status === 422 ? "Select an active cohort of at most 100 devices. Revoked and fixture devices cannot be included." :
          response.status === 400 ? "Check the currency, cost assumptions, or device IDs." : "The lifecycle planner couldn’t load the fleet. Try again.");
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
      <Button type="button" variant="outline" onClick={() => exportPlan(result)}>Export CSV</Button>
    </CardContent></Card>}
  </div>;
}
