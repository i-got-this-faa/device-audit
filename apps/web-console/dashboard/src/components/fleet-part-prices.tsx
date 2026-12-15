"use client";

import { useEffect, useState } from "react";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { estimate, isBracket, type Bracket } from "@/lib/part-prices";
import { isRecord } from "@/lib/use-console-data";

const api = "/console/api/part-prices/fleet";
const markets = [["IN", "India"], ["US", "United States"], ["GB", "United Kingdom"], ["DE", "Germany"]];
const batch = 6;
// The most common parts come first; the rest stay one click away.
const shown = 20;

type Part = { manufacturer: string; part_number: string; type: string; devices: number; bracket: Bracket | null; outdated: boolean };
type Fleet = { market: string; parts: Part[]; unpriced: number; truncated: boolean };

function isPart(value: unknown): value is Part {
  return isRecord(value) && typeof value.manufacturer === "string" && typeof value.part_number === "string" &&
    typeof value.type === "string" && Number.isSafeInteger(value.devices) && typeof value.outdated === "boolean" &&
    (value.bracket === null || isBracket(value.bracket));
}

function isFleet(value: unknown): value is Fleet {
  return isRecord(value) && typeof value.market === "string" && Array.isArray(value.parts) && value.parts.every(isPart) &&
    Number.isSafeInteger(value.unpriced) && typeof value.truncated === "boolean";
}

/** Market estimates for the part numbers enrolled devices report. Listing never calls a provider; pricing is an explicit admin action. */
export function FleetPartPrices({ device, onLookup }: { device: string; onLookup: () => void }) {
  const { session, sessionExpired } = useConsoleWorkspace();
  const [market, setMarket] = useState(markets[0][0]);
  const [fleet, setFleet] = useState<Fleet>();
  const [error, setError] = useState("");
  const [loads, setLoads] = useState(0);
  const [confirmed, setConfirmed] = useState(false);
  const [working, setWorking] = useState(false);
  const [note, setNote] = useState("");
  const [showAll, setShowAll] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      try {
        const response = await fetch(`${api}?market=${market}${device ? "&device_id=" + encodeURIComponent(device) : ""}`, { cache: "no-store", credentials: "same-origin", signal: controller.signal, headers: { Accept: "application/json" } });
        if (response.status === 401) { sessionExpired(); return; }
        const raw: unknown = response.ok ? await response.json() : undefined;
        if (controller.signal.aborted) return;
        if (isFleet(raw)) { setFleet(raw); setError(""); } else { setFleet(undefined); setError("Fleet parts couldn’t be loaded."); }
      } catch {
        if (!controller.signal.aborted) setError("Fleet parts couldn’t be loaded.");
      }
    })();
    return () => controller.abort();
  }, [market, device, loads, sessionExpired]);

  async function price() {
    if (!confirmed || working) return;
    setWorking(true);
    setNote("");
    try {
      const response = await fetch(api, {
        method: "POST", credentials: "same-origin", cache: "no-store",
        headers: { "Content-Type": "application/json", Accept: "application/json", "X-CSRF-Token": session.csrf_token },
        body: JSON.stringify({ market, public_parts_confirmed: true }),
      });
      if (response.status === 401) { sessionExpired(); return; }
      const raw: unknown = response.ok ? await response.json() : undefined;
      if (isRecord(raw) && Number.isSafeInteger(raw.priced) && Number.isSafeInteger(raw.remaining)) {
        setNote(raw.remaining === 0 && raw.priced === 0 ? "No prices found in this batch." : raw.remaining === 0 ? `Priced ${raw.priced} part${raw.priced === 1 ? "" : "s"}.` :
          `Priced ${raw.priced}. ${raw.remaining} still need a lookup.`);
      } else {
        setNote("The batch couldn’t be completed.");
      }
    } catch {
      setNote("The price provider couldn’t be reached.");
    } finally {
      setWorking(false);
      onLookup();
      setLoads(n => n + 1);
    }
  }

  const next = Math.min(fleet?.unpriced ?? 0, batch);
  return <Card>
    <CardHeader>
      <CardTitle>{device ? "Parts in " + device : "Parts in your fleet"}</CardTitle>
      <CardDescription>Market estimates for the memory and storage part numbers your devices report. They come from public listings: confirm with a supplier quote before you buy.</CardDescription>
    </CardHeader>
    <CardContent className="space-y-3">
      <div className="max-w-xs space-y-2"><Label htmlFor="fleet-market">Estimate market</Label>
        <NativeSelect id="fleet-market" value={market} onChange={e => { setMarket(e.target.value); setNote(""); }}>
          {markets.map(([code, label]) => <option key={code} value={code}>{label}</option>)}
        </NativeSelect></div>
      {!device && session.role === "admin" && fleet && next > 0 && <div className="space-y-2">
        <label className="flex items-start gap-2 text-sm"><input type="checkbox" checked={confirmed} onChange={e => setConfirmed(e.target.checked)} />
          Send these parts’ manufacturer and part number to the configured price provider. No device or user information is sent.</label>
        <Button type="button" disabled={!confirmed || working} onClick={() => void price()}>{working ? "Checking prices…" : fleet.unpriced > next ? `Price ${next} of ${fleet.unpriced} unpriced parts` : `Price ${next} part${next === 1 ? "" : "s"}`}</Button>
      </div>}
      {device && <a className="text-sm underline" href="/console/part-prices">View and price fleet parts</a>}
      {note && <p role="status" className="text-sm">{note}</p>}
      {error ? <p role="alert">{error}</p> : !fleet ? <p role="status">Loading fleet parts…</p> :
        fleet.parts.length === 0 ? <p>No searchable catalog part numbers reported yet.</p> :
        <Table>
          <TableHeader><TableRow><TableHead>Part</TableHead><TableHead>Type</TableHead><TableHead className="text-right">Devices</TableHead><TableHead>Market estimate</TableHead></TableRow></TableHeader>
          <TableBody>{(showAll ? fleet.parts : fleet.parts.slice(0, shown)).map(part => <TableRow key={`${part.manufacturer}|${part.part_number}`}>
            <TableCell className="[overflow-wrap:anywhere]">{part.manufacturer} {part.part_number}</TableCell>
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
