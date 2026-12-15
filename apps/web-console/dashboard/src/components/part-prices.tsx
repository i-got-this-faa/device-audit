"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { isRecord, useConsoleData } from "@/lib/use-console-data";
import { bracketSummary, isBracket, money, type Bracket } from "@/lib/part-prices";
import { FleetPartPrices } from "@/components/fleet-part-prices";

const api = "/console/api/part-prices";
const markets = [["IN", "India"], ["US", "United States"], ["GB", "United Kingdom"], ["DE", "Germany"]];
const providers: Record<string, string> = { serpapi: "Google Shopping via SerpApi", firecrawl: "Retailer pages via Firecrawl", ebay: "eBay" };
const stockLabels: Record<string, string> = { reported_in_stock: "Seller lists in stock", reported_out_of_stock: "Seller lists out of stock", reported_backorder: "Seller lists preorder or backorder", unknown: "Stock not checked" };
const conditionLabels: Record<string, string> = { new: "New", used: "Used", refurbished: "Refurbished", unknown: "Condition not stated" };
type Lead = { title: string; seller: string; url: string; price_minor: number; currency: string; match: string; availability: string; condition: string };
type Estimate = { status: "sourced" | "ambiguous" | "no_offers"; basis?: "single_offer" | "market_range"; compatibility?: "exact_part_number" | "listing_title_only"; currency: string; low_minor: number | null; high_minor: number | null; offers: number; excludes: string[]; reason?: string };
type Result = { provider: string; bracket?: Bracket; checked_at: string; expires_at: string; market: string; currency: string; leads: Lead[]; stale: boolean; estimate: Estimate };
type Values = { manufacturer: string; part_number: string; market: string };

function readStatus(value: unknown) {
  if (!isRecord(value) || typeof value.enabled !== "boolean") return undefined;
  const fixes: Record<string, string> = {
    bad_key: "Provider rejected the key. Replace the credential in auth.env and recreate the controller.",
    quota: "Provider quota exceeded. Retry after the quota resets.",
    network: "Provider unreachable. Check outbound HTTPS connectivity from the controller.",
    response_shape: "Unexpected provider response. Check the provider API for format changes.",
    no_results: "No matching prices. Verify the public part number and market.",
    market: "Provider does not cover this market. Choose a supported market.",
  };
  const message = typeof value.reason === "string" && Object.hasOwn(fixes, value.reason) ? fixes[value.reason] :
    typeof value.last_success === "string" && Number.isFinite(Date.parse(value.last_success)) ?
      "Last successful price lookup " + new Date(value.last_success).toLocaleString() : "Price provider configured. No lookup since controller startup.";
  return { enabled: value.enabled, message };
}

// A fallback lookup reports every provider it used, joined by "+".
function providerLabel(provider: string) {
  return provider.split("+").map(name => providers[name]).join(" and ");
}

function isLead(value: unknown): value is Lead {
  if (!isRecord(value) || typeof value.title !== "string" || typeof value.seller !== "string" ||
      typeof value.url !== "string" || typeof value.price_minor !== "number" || !Number.isSafeInteger(value.price_minor) ||
      value.price_minor < 1 || typeof value.match !== "string" || typeof value.availability !== "string" || !Object.hasOwn(stockLabels, value.availability) ||
      typeof value.condition !== "string" || !Object.hasOwn(conditionLabels, value.condition) || typeof value.currency !== "string" || !/^(INR|USD|GBP|EUR)$/.test(value.currency)) return false;
  try {
    const url = new URL(value.url);
    return url.protocol === "https:" && !url.username && !url.password;
  } catch {
    return false;
  }
}

const minorOrNull = (v: unknown) => v === null || (typeof v === "number" && Number.isSafeInteger(v) && v > 0);

function isEstimate(value: unknown): value is Estimate {
  if (!isRecord(value) || typeof value.currency !== "string" || typeof value.offers !== "number" ||
      !Array.isArray(value.excludes) || !value.excludes.every(e => typeof e === "string") ||
      !minorOrNull(value.low_minor) || !minorOrNull(value.high_minor)) return false;
  if (value.status === "sourced") return value.low_minor !== null && value.high_minor !== null &&
    (value.basis === "single_offer" || value.basis === "market_range") &&
    (value.compatibility === "exact_part_number" || value.compatibility === "listing_title_only");
  return (value.status === "ambiguous" || value.status === "no_offers") && typeof value.reason === "string";
}

function isResult(value: unknown): value is Result {
  return isRecord(value) && typeof value.provider === "string" && value.provider.split("+").every(name => Object.hasOwn(providers, name)) && typeof value.checked_at === "string" && Number.isFinite(Date.parse(value.checked_at)) &&
    typeof value.expires_at === "string" && Number.isFinite(Date.parse(value.expires_at)) && isEstimate(value.estimate) &&
    typeof value.market === "string" && typeof value.currency === "string" && /^(INR|USD|GBP|EUR)$/.test(value.currency) &&
    typeof value.stale === "boolean" && Array.isArray(value.leads) && value.leads.every(isLead) &&
    (value.bracket === undefined || isBracket(value.bracket));
}

function money(minor: number, currency: string) {
  return new Intl.NumberFormat(undefined, { style: "currency", currency }).format(minor / 100);
}

function EstimateSummary({ estimate, expiresAt }: { estimate: Estimate; expiresAt: string }) {
  const excluded = estimate.excludes.length ? `Excludes ${estimate.excludes.join(", ")}.` : "";
  if (estimate.status !== "sourced" || estimate.low_minor === null || estimate.high_minor === null) {
    return <div role="status" className="rounded-md border p-3 text-sm">
      <p className="font-medium">{estimate.status === "ambiguous" ? "No estimate: matches are ambiguous" : "No estimate available"}</p>
      <p className="text-muted-foreground">{estimate.reason} You can enter a written supplier quote in budget review instead.</p>
    </div>;
  }
  const amount = estimate.low_minor === estimate.high_minor ? money(estimate.low_minor, estimate.currency)
    : `${money(estimate.low_minor, estimate.currency)} – ${money(estimate.high_minor, estimate.currency)}`;
  return <div className="rounded-md border p-3 text-sm">
    <p className="text-lg font-medium">{amount}</p>
    <p>{estimate.basis === "single_offer" ? "From one offer, not a market estimate" : `Market range from ${estimate.offers} comparable offers`} · {estimate.compatibility === "exact_part_number"
      ? "Exact part: sellers' product data names this manufacturer and part number"
      : "Compatible alternatives: the part number appears only in listing titles, so fit is unconfirmed"}</p>
    <p className="text-muted-foreground">Listing prices only. {excluded} Cached until {new Date(expiresAt).toLocaleString()}; refresh for a new check.</p>
  </div>;
}

export function PartPrices({ maker = "", model = "", device = "" }: { maker?: string; model?: string; device?: string }) {
  const { session, sessionExpired } = useConsoleWorkspace();
  const { state, refresh: refreshStatus } = useConsoleData(api, readStatus);
  const [values, setValues] = useState<Values>({ manufacturer: maker, part_number: model, market: markets[0][0] });
  const [confirmed, setConfirmed] = useState(false);
  const [result, setResult] = useState<{ values: Values; reply: Result }>();
  const [error, setError] = useState("");
  const [working, setWorking] = useState(false);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  async function lookup(search: Values, refresh: boolean) {
    if (!confirmed || request.current || state.kind !== "data" || !state.value.enabled) return;
    const controller = new AbortController();
    request.current = controller;
    setWorking(true);
    setError("");
    if (!refresh) setResult(undefined);
    try {
      const response = await fetch(api, {
        method: "POST", credentials: "same-origin", cache: "no-store", signal: controller.signal,
        headers: { "Content-Type": "application/json", Accept: "application/json", "X-CSRF-Token": session.csrf_token },
        body: JSON.stringify({ ...search, refresh, public_part_confirmed: true }),
      });
      if (response.status === 401) { sessionExpired(); return; }
      if (!response.ok) {
        setError(response.status === 400 ? "Check the manufacturer and public part number." :
          response.status === 429 ? "Too many lookups just now. Try again shortly." : "The lookup failed.");
        return;
      }
      const raw: unknown = await response.json();
      if (!isResult(raw)) { setError("No usable price result came back."); return; }
      if (!controller.signal.aborted) setResult({ values: search, reply: raw });
    } catch {
      if (!controller.signal.aborted) setError("The price provider couldn’t be reached.");
    } finally {
      if (request.current === controller) {
        request.current = null;
        if (!controller.signal.aborted) refreshStatus();
        if (!controller.signal.aborted) setWorking(false);
      }
    }
  }
  function transfer(lead: Lead) {
    if (!result || result.reply.stale || session.role !== "admin") return;
    try {
      // Only explicitly selected public listing data crosses between screens.
      // Device IDs, approval, and installed cost are not part of this draft.
      sessionStorage.setItem("device-audit:part-listing:v1", JSON.stringify({
        version: 1, manufacturer: result.values.manufacturer.trim(), part_number: result.values.part_number.trim(),
        source_url: lead.url, currency: lead.currency, listed_minor: lead.price_minor, checked_at: result.reply.checked_at,
      }));
      window.location.assign("/console/replacement-budget");
    } catch {
      setError("The browser couldn’t transfer this listing. Open the source and enter a quote manually.");
    }
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void lookup(values, false);
  }

  return <div className="mx-auto w-full max-w-4xl min-w-0 space-y-4 p-4 md:p-6">
    <Card>
      <CardHeader>
        <CardTitle>Find a replacement part price</CardTitle>
        <CardDescription>Compare listings in the market where you buy. Use the manufacturer part number from the part label or a service manual, not the serial number.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {state.kind === "loading" ? <p role="status">Checking availability…</p> :
          state.kind === "error" ? <p role="alert">Part price settings couldn’t be loaded.</p> :
          !state.value.enabled ? <p role="status">Online price lookup is turned off. Ask your Device Audit administrator to enable it.</p> :
          <form onSubmit={submit} className="grid gap-3">
            {session.role === "admin" && <p role="status" className="text-sm">{state.value.message}</p>}
            {model && <p className="text-sm text-muted-foreground">Confirm the prefilled manufacturer part number before searching.</p>}
            <div className="grid gap-2 sm:grid-cols-3">
              <div className="space-y-2"><Label htmlFor="part-maker">Manufacturer</Label><Input id="part-maker" required maxLength={64} value={values.manufacturer} onChange={e => setValues(v => ({ ...v, manufacturer: e.target.value }))} /></div>
              <div className="space-y-2"><Label htmlFor="part-number">Public part number</Label><Input id="part-number" required maxLength={64} value={values.part_number} onChange={e => setValues(v => ({ ...v, part_number: e.target.value }))} /></div>
              <div className="space-y-2"><Label htmlFor="part-market">Market</Label><NativeSelect id="part-market" value={values.market} onChange={e => setValues(v => ({ ...v, market: e.target.value }))}>
                {markets.map(([code, label]) => <option key={code} value={code}>{label}</option>)}
              </NativeSelect></div>
            </div>
            <label className="flex items-start gap-2 text-sm"><input type="checkbox" required checked={confirmed} onChange={e => setConfirmed(e.target.checked)} />
              This is a public part number. Send it and the manufacturer to the configured price provider.</label>
            <Button type="submit" disabled={working || !confirmed} className="justify-self-start">{working ? "Checking prices…" : "Find prices"}</Button>
          </form>}
        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
      </CardContent>
    </Card>
    {result && <Card aria-live="polite">
      <CardHeader>
        <CardTitle>{result.values.manufacturer} {result.values.part_number}</CardTitle>
        <CardDescription>{providerLabel(result.reply.provider)} · {result.reply.market} · {result.reply.currency} · Checked {new Date(result.reply.checked_at).toLocaleString()}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {result.reply.stale && <p role="status">Refresh failed. Showing previously checked prices.</p>}
        <EstimateSummary estimate={result.reply.estimate} expiresAt={result.reply.expires_at} />
        {bracketSummary(result.reply.bracket) && <p className="font-medium">{bracketSummary(result.reply.bracket)}</p>}
        <p className="text-sm text-muted-foreground">These are listings, not checkout quotes. Confirm compatibility, condition, stock, tax, shipping, and installation cost before using a price.</p>
        {result.reply.leads.length === 0 ? <p>No matching listings were found. Use a supplier quote instead.</p> :
          <ul className="divide-y">{result.reply.leads.map(lead => <li key={lead.url} className="flex flex-wrap justify-between gap-2 py-2 text-sm">
            <span className="min-w-0 [overflow-wrap:anywhere]"><a className="underline" href={lead.url} target="_blank" rel="noreferrer">{lead.title}</a> · {lead.seller}
              <span className="block text-xs text-muted-foreground">{lead.match === "retailer_part_number" ? "Manufacturer and part number match the retailer’s product data" : "Part number appears in listing title"} · {stockLabels[lead.availability]} · {conditionLabels[lead.condition]}</span></span>
            <span className="flex flex-wrap items-center gap-2">
              {money(lead.price_minor, lead.currency)}
              {session.role === "admin" && !result.reply.stale && <Button type="button" size="sm" variant="outline" onClick={() => transfer(lead)}>Send to budget review</Button>}
            </span>
          </li>)}</ul>}
        <Button type="button" variant="outline" disabled={working || !confirmed} onClick={() => void lookup(result.values, true)}>Refresh these prices</Button>
      </CardContent>
    </Card>}
    {state.kind === "data" && state.value.enabled && <FleetPartPrices device={device} onLookup={refreshStatus} />}
  </div>;
}
