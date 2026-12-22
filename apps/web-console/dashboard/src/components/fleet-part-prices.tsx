"use client";

import { useEffect, useState } from "react";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { DeviceLink } from "@/components/device-name";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  defaultMarketFor, estimate, formatPartPriceError, isBracket, partPriceMarkets,
  readPartPriceError, readSupportedMarkets, type Bracket,
} from "@/lib/part-prices";
import { isRecord } from "@/lib/use-console-data";

const api = "/console/api/part-prices/fleet";
const batch = 6;
// The most common parts come first; the rest stay one click away.
const shown = 20;

type Part = { model?: string; manufacturer: string; part_number: string; type: string; devices: number; bracket: Bracket | null; outdated: boolean };
type Fleet = { device_name?: string; market: string; supported_markets?: string[]; parts: Part[]; unpriced: number; truncated: boolean };
type Feedback = { kind: "status" | "error"; text: string };

function isPart(value: unknown): value is Part {
  return isRecord(value) && typeof value.manufacturer === "string" && typeof value.part_number === "string" &&
    typeof value.type === "string" && Number.isSafeInteger(value.devices) && typeof value.outdated === "boolean" &&
    (value.bracket === null || isBracket(value.bracket));
}

function isFleet(value: unknown): value is Fleet {
  return isRecord(value) && (value.device_name === undefined || typeof value.device_name === "string") &&
    typeof value.market === "string" && Array.isArray(value.parts) && value.parts.every(isPart) &&
    Number.isSafeInteger(value.unpriced) && typeof value.truncated === "boolean";
}

/** Market estimates for the part numbers enrolled devices report. Listing never calls a provider; pricing is an explicit admin action. */
export function FleetPartPrices({ device, supportedMarkets, onLookup }: {
  device: string;
  supportedMarkets?: readonly string[];
  onLookup: () => void;
}) {
  const { session, sessionExpired } = useConsoleWorkspace();
  const [market, setMarket] = useState(() => defaultMarketFor(supportedMarkets));
  const [marketPicked, setMarketPicked] = useState(false);
  const [fleet, setFleet] = useState<Fleet>();
  const [error, setError] = useState("");
  const [loads, setLoads] = useState(0);
  const [confirmed, setConfirmed] = useState(false);
  const [working, setWorking] = useState(false);
  const [feedback, setFeedback] = useState<Feedback>();
  const [showAll, setShowAll] = useState(false);

  const effectiveSupported = supportedMarkets ?? readSupportedMarkets(fleet?.supported_markets);
  useEffect(() => {
    if (marketPicked || !effectiveSupported || effectiveSupported.includes(market)) return;
    setMarket(defaultMarketFor(effectiveSupported));
  }, [marketPicked, effectiveSupported, market]);

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        const response = await fetch(`${api}?market=${market}${device ? "&device_id=" + encodeURIComponent(device) : ""}`, {
          cache: "no-store", credentials: "same-origin", signal: controller.signal, headers: { Accept: "application/json" },
        });
        if (response.status === 401) { sessionExpired(); return; }
        const raw: unknown = await response.json().catch(() => undefined);
        if (controller.signal.aborted) return;
        if (response.ok && isFleet(raw)) {
          setFleet(raw);
          setError("");
        } else {
          setFleet(undefined);
          setError(formatPartPriceError(readPartPriceError(raw), response.status, session.role));
        }
      } catch {
        if (!controller.signal.aborted) setError(formatPartPriceError({ reason: "network" }, 0, session.role));
      }
    })();
    return () => controller.abort();
  }, [market, device, loads, session.role, sessionExpired]);

  const marketUnsupported = Boolean(effectiveSupported && !effectiveSupported.includes(market));
  const marketWarning = marketUnsupported && session.role === "admin"
    ? formatPartPriceError({ reason: "unsupported_market", supportedMarkets: [...effectiveSupported!] }, 400, session.role)
    : "";

  async function price() {
    if (!confirmed || working || marketUnsupported) return;
    setWorking(true);
    setFeedback(undefined);
    try {
      const response = await fetch(api, {
        method: "POST", credentials: "same-origin", cache: "no-store",
        headers: { "Content-Type": "application/json", Accept: "application/json", "X-CSRF-Token": session.csrf_token },
        body: JSON.stringify(device
          ? { market, device_id: device, public_parts_confirmed: true }
          : { market, public_parts_confirmed: true }),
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
      } else {
        setFeedback({ kind: "error", text: formatPartPriceError(readPartPriceError(raw), response.status, session.role) });
      }
    } catch {
      setFeedback({ kind: "error", text: formatPartPriceError({ reason: "network" }, 0, session.role) });
    } finally {
      setWorking(false);
      onLookup();
      setLoads(n => n + 1);
    }
  }

  const next = Math.min(fleet?.unpriced ?? 0, batch);
  const notice = marketWarning ? { kind: "error" as const, text: marketWarning } : feedback;
  return <Card>
    <CardHeader>
      <CardTitle>
        {device ? <span className="inline-flex flex-wrap items-center gap-x-2">
          <span>Parts in</span>
          <DeviceLink id={device} name={fleet?.device_name} href={"/console/devices/" + encodeURIComponent(device)} />
        </span> : "Parts in your fleet"}
      </CardTitle>
    </CardHeader>
    <CardContent className="space-y-3">
      <div className="max-w-xs space-y-2"><Label htmlFor="fleet-market">Estimate market</Label>
        <NativeSelect id="fleet-market" value={market} onChange={e => { setMarketPicked(true); setMarket(e.target.value); setFeedback(undefined); }}>
          {partPriceMarkets.map(([code, label]) => <option key={code} value={code}>{label}</option>)}
        </NativeSelect></div>
      {session.role === "admin" && fleet && next > 0 && <div className="space-y-2">
        <label className="flex items-start gap-2 text-sm"><input type="checkbox" checked={confirmed} onChange={e => setConfirmed(e.target.checked)} />
          Send these parts’ manufacturer and part number to the configured price provider. No device or user information is sent.</label>
        <Button type="button" disabled={!confirmed || working || marketUnsupported} onClick={() => void price()}>{working ? "Checking prices…" : fleet.unpriced > next ? `Price ${next} of ${fleet.unpriced} unpriced parts` : `Price ${next} part${next === 1 ? "" : "s"}`}</Button>
      </div>}
      <a className="block text-sm underline" href="/console/components">View components and manual prices</a>
      {device && <a className="text-sm underline" href="/console/part-prices">View and price fleet parts</a>}
      {notice && <p role={notice.kind === "error" ? "alert" : "status"} className={notice.kind === "error" ? "text-sm text-destructive" : "text-sm"}>{notice.text}</p>}
      {error ? <p role="alert" className="text-sm text-destructive">{error}</p> : !fleet ? <p role="status">Loading fleet parts…</p> :
        fleet.parts.length === 0 ? <p>No searchable catalog part numbers reported yet.</p> :
        <Table>
          <TableHeader><TableRow><TableHead>Part</TableHead><TableHead>Type</TableHead><TableHead className="text-right">Devices</TableHead><TableHead>Market estimate</TableHead></TableRow></TableHeader>
          <TableBody>{(showAll ? fleet.parts : fleet.parts.slice(0, shown)).map(part => <TableRow key={JSON.stringify([part.type, part.manufacturer, part.part_number, part.model])}>
            <TableCell className="[overflow-wrap:anywhere]">{part.manufacturer} {part.part_number || part.model}</TableCell>
            <TableCell>{part.type}</TableCell>
            <TableCell className="text-right tabular-nums">{part.devices}</TableCell>
            <TableCell>{!part.bracket ? <span className="text-muted-foreground">Not priced</span> :
              <>{part.bracket.typical_minor === null ? <span className="text-muted-foreground">No matching listings</span> : estimate(part.bracket)}
                {part.outdated && <span className="block text-xs text-muted-foreground">Checked over 30 days ago</span>}</>}</TableCell>
          </TableRow>)}</TableBody>
        </Table>}
      {fleet && !showAll && fleet.parts.length > shown &&
        <Button type="button" variant="outline" size="sm" onClick={() => setShowAll(true)}>Show all {fleet.parts.length} parts</Button>}
      {fleet?.truncated && showAll && <p className="text-sm text-muted-foreground">Showing the 500 most common parts.</p>}
    </CardContent>
  </Card>;
}
