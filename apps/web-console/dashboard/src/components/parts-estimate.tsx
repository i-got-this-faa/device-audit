"use client";

import Link from "next/link";
import { useState } from "react";
import { money } from "@/lib/part-prices";
import { isRecord, useConsoleData } from "@/lib/use-console-data";

export type PartsEstimate = {
  Currency: string;
  Low: number | null;
  High: number | null;
  Providers: string[] | null;
  OldestCheck: string | null;
  Partial: boolean;
  Guidance: string;
};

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

export function PartsSummary({ estimate: e }: { estimate: PartsEstimate }) {
  if (e.Low === null || e.High === null || !e.OldestCheck) return <p>Replacement parts · {e.Guidance}</p>;
  return <details className="text-sm">
    <summary className="cursor-pointer">Replacement parts{e.Partial ? " subtotal" : ""} · {e.Currency} {money(e.Low, e.Currency)}
      {e.High !== e.Low && "–" + money(e.High, e.Currency)} · {e.Providers?.join(", ")} · oldest checked {new Date(e.OldestCheck).toLocaleString()}
      {e.Guidance && " · " + e.Guidance}</summary>
    <p className="text-muted-foreground">Public listings for replacing all priced inventory components. Excludes labour, shipping and tax. Separate from installed quotes and whole-system costs.</p>
  </details>;
}

export function DevicePartsEstimate({ device }: { device: string }) {
  const [market, setMarket] = useState("IN");
  const { state } = useConsoleData("/console/api/part-prices/fleet?" + new URLSearchParams({ market, device_id: device }), readEstimate);
  return <div data-device-pricing="true" className="flex flex-wrap items-baseline gap-x-3 gap-y-1.5 rounded-lg border bg-card/90 px-3 py-2 text-sm backdrop-blur-[2px]">
    <select aria-label="Replacement parts market" value={market} onChange={event => setMarket(event.target.value)}
      className="rounded border border-input bg-background px-2 py-0.5 text-xs">
      <option value="IN">India</option><option value="US">United States</option>
      <option value="GB">United Kingdom</option><option value="DE">Germany</option>
    </select>
    <div className="min-w-0 flex-1">
      {state.kind === "data" ? <PartsSummary estimate={state.value} /> :
        state.kind === "loading" ? <span className="text-muted-foreground">Checking stored prices…</span> :
        state.status === 503 ? <span className="text-muted-foreground">Check part pricing and DEVICE_AUDIT_PART_PRICES_API_KEY on the controller.</span> :
          <span className="text-muted-foreground">Retry loading stored part prices.</span>}
    </div>
    <Link href={"/console/part-prices?device_id=" + encodeURIComponent(device)} className="shrink-0 text-xs font-medium underline underline-offset-4">
      View part prices
    </Link>
  </div>;
}
