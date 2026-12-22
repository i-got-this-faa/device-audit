"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { Button } from "@/components/ui/button";
import {
  defaultMarketFor, formatPartPriceError, money, partPriceMarkets,
  readPartPriceError, readSupportedMarkets,
} from "@/lib/part-prices";
import { isRecord } from "@/lib/use-console-data";

const api = "/console/api/part-prices/fleet";
const batch = 6;

export type PartsEstimate = {
  Currency: string;
  Low: number | null;
  High: number | null;
  Providers: string[] | null;
  OldestCheck: string | null;
  ManualDates?: string[];
  Partial: boolean;
  Guidance: string;
};

type DeviceEstimatePayload = {
  estimate: PartsEstimate;
  unpriced: number;
  supportedMarkets?: string[];
};

type LoadState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "data"; value: DeviceEstimatePayload };

function readEstimate(raw: unknown): PartsEstimate | undefined {
  const e = isRecord(raw) && raw.parts_estimate;
  if (!isRecord(e) || typeof e.Currency !== "string" || !/^(INR|USD|GBP|EUR)$/.test(e.Currency) ||
      typeof e.Partial !== "boolean" || typeof e.Guidance !== "string") return;
  if (e.Low === null && e.High === null && e.Guidance) return e as PartsEstimate;
  if (typeof e.Low === "number" && Number.isSafeInteger(e.Low) && e.Low > 0 &&
      typeof e.High === "number" && Number.isSafeInteger(e.High) && e.High >= e.Low &&
      Array.isArray(e.Providers) && e.Providers.every(p => typeof p === "string") &&
      typeof e.OldestCheck === "string" && Number.isFinite(Date.parse(e.OldestCheck))) return e as PartsEstimate;
}

function readDeviceEstimatePayload(raw: unknown): DeviceEstimatePayload | undefined {
  const estimate = readEstimate(raw);
  if (!estimate || !isRecord(raw)) return undefined;
  const unpriced = typeof raw.unpriced === "number" && Number.isSafeInteger(raw.unpriced) && raw.unpriced >= 0 ? raw.unpriced : 0;
  return {
    estimate,
    unpriced,
    supportedMarkets: readSupportedMarkets(raw.supported_markets),
  };
}

export function PartsSummary({ estimate: e }: { estimate: PartsEstimate }) {
  if (e.Low === null || e.High === null || !e.OldestCheck) return <p>Replacement parts · {e.Guidance}</p>;
  return <details className="text-sm">
    <summary className="cursor-pointer">Replacement parts{e.Partial ? " subtotal" : ""} · {e.Currency} {money(e.Low, e.Currency)}
      {e.High !== e.Low && "–" + money(e.High, e.Currency)} · {e.Providers?.join(", ")} · oldest checked {new Date(e.OldestCheck).toLocaleString()}
      {e.ManualDates?.length && " · Manual prices dated " + e.ManualDates.join(", ")}
      {e.Guidance && " · " + e.Guidance}</summary>
    <p className="text-muted-foreground">Stored unit prices for replacing all priced inventory components. Excludes labour, shipping and tax. Separate from installed quotes and whole-system costs.</p>
  </details>;
}

export function DevicePartsEstimate({ device }: { device: string }) {
  const { revision, session, sessionExpired } = useConsoleWorkspace();
  const [market, setMarket] = useState(partPriceMarkets[0][0]);
  const [marketPicked, setMarketPicked] = useState(false);
  const [state, setState] = useState<LoadState>({ kind: "loading" });
  const [reload, setReload] = useState(0);
  const [pricing, setPricing] = useState(false);
  const [feedback, setFeedback] = useState<{ kind: "status" | "error"; text: string }>();

  useEffect(() => {
    const controller = new AbortController();
    setState({ kind: "loading" });
    void (async () => {
      try {
        const response = await fetch(`${api}?${new URLSearchParams({ market, device_id: device })}`, {
          cache: "no-store", credentials: "same-origin", signal: controller.signal,
          headers: { Accept: "application/json" },
        });
        if (controller.signal.aborted) return;
        if (response.status === 401) { sessionExpired(); return; }
        const raw: unknown = await response.json().catch(() => undefined);
        if (controller.signal.aborted) return;
        const payload = response.ok ? readDeviceEstimatePayload(raw) : undefined;
        if (payload) {
          setState({ kind: "data", value: payload });
        } else {
          setState({ kind: "error", message: formatPartPriceError(readPartPriceError(raw), response.status, session.role) });
        }
      } catch {
        if (!controller.signal.aborted) {
          setState({ kind: "error", message: formatPartPriceError({ reason: "network" }, 0, session.role) });
        }
      }
    })();
    return () => controller.abort();
  }, [market, device, revision, reload, session.role, session.subject, sessionExpired]);

  const supportedMarkets = state.kind === "data" ? state.value.supportedMarkets : undefined;
  useEffect(() => {
    if (marketPicked || !supportedMarkets || supportedMarkets.includes(market)) return;
    setMarket(defaultMarketFor(supportedMarkets));
  }, [marketPicked, supportedMarkets, market]);

  const marketUnsupported = Boolean(supportedMarkets && !supportedMarkets.includes(market));
  const unpriced = state.kind === "data" ? state.value.unpriced : 0;
  const next = Math.min(unpriced, batch);

  async function priceDevice() {
    if (pricing || session.role !== "admin" || next === 0 || marketUnsupported) return;
    setPricing(true);
    setFeedback(undefined);
    try {
      const response = await fetch(api, {
        method: "POST", credentials: "same-origin", cache: "no-store",
        headers: { "Content-Type": "application/json", Accept: "application/json", "X-CSRF-Token": session.csrf_token },
        body: JSON.stringify({ market, device_id: device, public_parts_confirmed: true }),
      });
      if (response.status === 401) { sessionExpired(); return; }
      const raw: unknown = await response.json().catch(() => undefined);
      if (response.ok && isRecord(raw) && Number.isSafeInteger(raw.priced) && Number.isSafeInteger(raw.remaining)) {
        const priced = raw.priced as number;
        const remaining = raw.remaining as number;
        setFeedback({
          kind: "status",
          text: remaining === 0 && priced === 0 ? "No prices found in this batch."
            : remaining === 0 ? `Priced ${priced} part${priced === 1 ? "" : "s"}.`
              : `Priced ${priced}. ${remaining} still need a lookup.`,
        });
        setReload(n => n + 1);
      } else {
        setFeedback({ kind: "error", text: formatPartPriceError(readPartPriceError(raw), response.status, session.role) });
      }
    } catch {
      setFeedback({ kind: "error", text: formatPartPriceError({ reason: "network" }, 0, session.role) });
    } finally {
      setPricing(false);
    }
  }

  const notice = marketUnsupported && session.role === "admin" && next > 0
    ? { kind: "error" as const, text: formatPartPriceError({ reason: "unsupported_market", supportedMarkets }, 400, session.role) }
    : feedback;

  return <div data-device-pricing="true" className="flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-lg border bg-card/90 px-3 py-2 text-sm backdrop-blur-[2px]">
    <select aria-label="Replacement parts market" value={market} onChange={event => { setMarketPicked(true); setFeedback(undefined); setMarket(event.target.value); }}
      className="rounded border border-input bg-background px-2 py-0.5 text-xs">
      {partPriceMarkets.map(([code, label]) => <option key={code} value={code}>{label}</option>)}
    </select>
    <div className="min-w-0 flex-1">
      {state.kind === "data" ? <PartsSummary estimate={state.value.estimate} /> :
        state.kind === "loading" ? <span className="text-muted-foreground">Checking stored prices…</span> :
          <span role="alert" className="text-muted-foreground">{state.message}</span>}
    </div>
    {session.role === "admin" && state.kind === "data" && next > 0 && (
      <Button
        type="button"
        size="sm"
        variant="outline"
        disabled={pricing || marketUnsupported}
        onClick={() => void priceDevice()}
        title="Sends only this device’s public manufacturer and part numbers to the configured price provider."
      >
        {pricing ? "Checking prices…" : `Price ${next} unpriced part${next === 1 ? "" : "s"}`}
      </Button>
    )}
    <Link href={"/console/part-prices?device_id=" + encodeURIComponent(device)} className="shrink-0 text-xs font-medium underline underline-offset-4">
      View part prices
    </Link>
    {notice && (
      <p role={notice.kind === "error" ? "alert" : "status"} className={notice.kind === "error" ? "w-full text-xs text-destructive" : "w-full text-xs text-muted-foreground"}>
        {notice.text}
      </p>
    )}
  </div>;
}
