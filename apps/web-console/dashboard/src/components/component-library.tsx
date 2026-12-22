"use client";

import { useState, type FormEvent } from "react";
import { z } from "zod";
import type { SortingState } from "@tanstack/react-table";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { adminRequest } from "@/lib/admin-request";
import { signInTarget } from "@/lib/console-routes";
import { defaultMarketFor, money, partPriceMarkets } from "@/lib/part-prices";
import { NativeSelect } from "@/components/ui/native-select";
import { DataTable, columnsFor } from "@/components/data-table";
import { DeviceLink } from "@/components/device-name";
import { StatusText } from "@/components/status-text";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Checkbox } from "@/components/ui/checkbox";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { useConsoleData } from "@/lib/use-console-data";

const api = "/console/api/component-library";
const count = z.int().nonnegative();
const period = z.object({ observed: count, affected: count, observed_device_days: count, rate: z.number().nullable() });
const device = z.object({ manufacturer: z.string(), model: z.string() });
const group = device.extend({ devices: count, removed: count, current: count, previous: count });
const member = device.extend({ id: z.string(), name: z.string(), installed: z.boolean(), current: z.boolean(), previous: z.boolean() });
const entry = device.extend({
  type: z.string(), part_number: z.string(), id: z.string(), devices: count, current: period, previous: period,
  trend: z.number().nullable(), fails_across_makers: z.boolean(), breakdown: group.array(), members: member.array().optional(),
});
const library = z.object({
  pending: z.boolean(), total: count, entries: entry.array(), currency: z.string().optional(),
  manual: z.object({ amount_minor: count, note: z.string().optional(), set_at: z.string() }).optional(),
  estimate: z.object({ typical_minor: count, provider: z.string(), checked_at: z.string() }).optional(),
});
type Entry = z.infer<typeof entry>;
const readLibrary = (value: unknown) => library.safeParse(value).data;
const col = columnsFor<Entry>();
const byModel = columnsFor<z.infer<typeof group>>();
const byDevice = columnsFor<z.infer<typeof member>>();

function result(window: Entry["current"]) {
  return <>{window.affected} of {window.observed} · {window.rate === null ? "Not enough devices" : (window.rate * 100).toFixed(1) + "%"}</>;
}

function trend(value: number | null) {
  if (value === null) return "—";
  return <StatusText tone={value > 0 ? "warn" : value < 0 ? "good" : "idle"}>
    {value > 0 ? "+" : ""}{(value * 100).toFixed(1)} pp
  </StatusText>;
}

function ComponentPrice({ id, data, market, setMarket, refresh }: {
  id: string; data: z.infer<typeof library>; market: string; setMarket: (market: string) => void; refresh: () => void;
}) {
  const { session, sessionExpired } = useConsoleWorkspace();
  const { manual, estimate, currency } = data;
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ message: string; status?: number }>();
  if (!currency) return null;
  const automated = estimate && estimate.provider !== "manual";
  async function change(values?: FormData) {
    if (busy) return;
    setBusy(true);
    setFeedback(undefined);
    const payload = values ? {
      id, market, amount_minor: Math.round(Number(values.get("amount")) * 100), note: values.get("note"),
    } : { id, market };
    const result = await adminRequest(api + (values ? "/price" : "/price/remove"), "POST", session.csrf_token, payload, sessionExpired);
    setBusy(false);
    if (!result.ok) { setFeedback(result); return; }
    setFeedback({ message: values ? "Manual price saved." : "Manual price removed." });
    refresh();
  }
  return <section className="grid gap-3 border-y py-4 text-sm" aria-label="Unit price">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <Label htmlFor="component-market">Unit price · {currency}</Label>
      <NativeSelect id="component-market" disabled={busy} value={market} onChange={e => setMarket(e.target.value)}>
        {partPriceMarkets.map(([code, label]) => <option key={code} value={code}>{label}</option>)}
      </NativeSelect>
    </div>
    {estimate ? <p>{money(estimate.typical_minor, currency)} · {automated ? "Market estimate" : "Manual price"} · {new Date(estimate.checked_at).toLocaleDateString()}</p>
      : <p className="text-muted-foreground">No current price for this market.</p>}
    {session.role === "admin" && <>
      {automated && manual && <p>Manual fallback · {money(manual.amount_minor, currency)} · {new Date(manual.set_at).toLocaleDateString()}</p>}
      {!automated && <form key={manual?.set_at ?? "new"} className="grid gap-3" onSubmit={event => {
        event.preventDefault();
        void change(new FormData(event.currentTarget));
      }}>
        <Label htmlFor="manual-price">Manual unit price ({currency})</Label>
        <Input required type="number" id="manual-price" name="amount" min="0.01" max="1000000000" step="0.01"
          defaultValue={manual && (manual.amount_minor / 100).toFixed(2)} />
        <Label htmlFor="price-note">Note (optional)</Label>
        <Input id="price-note" name="note" maxLength={500} defaultValue={manual?.note} />
        <Button type="submit" disabled={busy}>{busy ? "Saving…" : "Save manual price"}</Button>
        <p className="text-xs text-muted-foreground">A current market estimate takes priority. Your price stays saved until you change or remove it.</p>
      </form>}
      {manual && <Button variant="outline" disabled={busy} onClick={() => void change()}>Remove manual price</Button>}
      {feedback && <p role="status">{feedback.message} {feedback.status === 403 && <a className="underline" href={signInTarget("/console/components")}>Sign in again</a>}</p>}
    </>}
  </section>;
}

function Detail({ id }: { id: string }) {
  const [market, setMarket] = useState(() => defaultMarketFor());
  const { state, refresh } = useConsoleData(api + "?id=" + id + "&market=" + market, readLibrary);
  if (state.kind === "loading") return <SheetTitle>Loading component…</SheetTitle>;
  const item = state.kind === "data" && state.value.entries[0];
  if (!item) return <><SheetTitle>Component unavailable</SheetTitle><Button onClick={refresh}>Retry</Button></>;
  const pending = state.kind === "data" && state.value.pending;
  return <>
    <SheetHeader className="px-0">
      <SheetTitle className="break-all">{item.manufacturer} · {item.part_number || item.model}</SheetTitle>
      <SheetDescription>{item.type} · Currently installed on {item.devices} {item.devices === 1 ? "device" : "devices"}. Findings show associations and do not establish cause.</SheetDescription>
    </SheetHeader>
    {pending ? <p>Daily findings are still processing.</p> : <dl className="grid gap-2 text-sm tabular-nums">
      <div><dt>Last 30 days</dt><dd>{result(item.current)}</dd></div>
      <div><dt>Previous 30 days</dt><dd>{result(item.previous)}</dd></div>
      <div><dt>Change in percentage points</dt><dd>{trend(item.trend)}</dd></div>
    </dl>}
    {state.kind === "data" && <ComponentPrice id={id} data={state.value} market={market} setMarket={setMarket} refresh={refresh} />}
    <h3 className="font-medium">Device makers and models</h3>
    <DataTable label="Device makers and models" data={item.breakdown} getRowId={d => JSON.stringify([d.manufacturer,d.model])}
      columns={[
        byModel.accessor("manufacturer", { header: "Maker", cell: c => c.getValue() || "Unknown" }),
        byModel.accessor("model", { header: "Model", cell: c => c.getValue() || "Unknown" }),
        byModel.accessor("devices", { header: "Installed now" }),
        byModel.accessor("removed", { header: "Replaced or removed" }),
        byModel.accessor("current", { header: "Affected", cell: c => pending ? "—" : c.getValue() }),
        byModel.accessor("previous", { header: "Previous", cell: c => pending ? "—" : c.getValue() }),
      ]} align={{ devices: "right", removed: "right", current: "right", previous: "right" }} />
    <h3 className="font-medium">Device history</h3>
    <DataTable label="Device history" data={item.members ?? []} getRowId={d => d.id}
      columns={[
        byDevice.accessor(d => d.name || d.id, { id: "device", header: "Device", cell: c => {
          const d = c.row.original;
          return <DeviceLink id={d.id} name={d.name} href={"/console/devices/" + encodeURIComponent(d.id)} />;
        }}),
        byDevice.accessor("installed", { header: "Status", cell: c => c.getValue() ? "Installed" : "Replaced or removed" }),
        byDevice.accessor("manufacturer", { header: "Maker", cell: c => c.getValue() || "Unknown" }),
        byDevice.accessor("current", { header: "Last 30 days", cell: c => !pending && c.getValue() ? "Finding" : "—" }),
        byDevice.accessor("previous", { header: "Previous", cell: c => !pending && c.getValue() ? "Finding" : "—" }),
      ]} />
  </>;
}

export function ComponentLibrary() {
  const [selected, select] = useState("");
  const [filters, setFilters] = useState("");
  const [sorting, setSorting] = useState<SortingState>([]);
  const [pagination, setPagination] = useState({ pageIndex: 0, pageSize: 20 });
  const params = new URLSearchParams(filters);
  params.set("limit", String(pagination.pageSize));
  params.set("offset", String(pagination.pageIndex * pagination.pageSize));
  if (sorting.length) params.set("sort", (sorting[0].desc ? "-" : "") + sorting[0].id);
  const { state, refresh } = useConsoleData(api + "?" + params, readLibrary);
  function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const query = new URLSearchParams();
    new FormData(event.currentTarget).forEach((value, name) => {
      if (String(value).trim()) query.set(name, String(value).trim());
    });
    setFilters(query.toString());
    setPagination({ ...pagination, pageIndex: 0 });
  }
  const pending = state.kind === "data" && state.value.pending;
  return <div className="flex min-w-0 flex-col gap-4 px-4 py-4 md:gap-6 md:py-6 lg:px-6">
    <form onSubmit={apply} className="flex flex-wrap items-end gap-3" onReset={() => {
      setFilters(""); setPagination({ ...pagination, pageIndex: 0 });
    }}>
      {Object.entries({ type: "Type", component_maker: "Component maker", device_maker: "Device maker" }).map(([name, label]) =>
        <div key={name} className="grid gap-2"><Label htmlFor={name}>{label}</Label><Input id={name} name={name} maxLength={80} placeholder="All" /></div>)}
      <Label className="h-8"><Checkbox name="fails_across_makers" value="true" />Fails across makers</Label>
      <Button type="submit">Filter</Button><Button type="reset" variant="outline">Reset</Button>
    </form>
    <p className="text-sm text-muted-foreground">Each 30-day window counts findings against the part installed at the time, including parts since replaced or removed. Rates require 3 observed devices and 30 observed device-days. Change is in percentage points (pp).</p>
    {pending && <p role="status">Daily findings are still processing. Inventory is available.</p>}
    {state.kind === "loading" ? <p role="status">Loading components…</p> : state.kind === "error" ?
      <div role="alert">{state.status === 400 ? "Check the filter values." : "Couldn’t load components."} <Button onClick={refresh}>Retry</Button></div> :
      <DataTable label="Components" data={state.value.entries} getRowId={e => e.id} empty="No matching components in current inventory or recent observations."
        server={{ total: state.value.total, pagination, sorting, onPaginationChange: setPagination, onSortingChange: change => {
          setSorting(change); setPagination({ ...pagination, pageIndex: 0 });
        } }}
        align={{ devices: "right", current: "right", previous: "right", trend: "right" }}
        columns={[
          col.accessor(e => e.part_number || e.model, { id: "part", header: "Part or model", cell: c =>
            <Button variant="link" className="px-0 font-mono" onClick={() => select(c.row.original.id)}>{c.getValue()}</Button> }),
          col.accessor("manufacturer", { header: "Maker" }),
          col.accessor("type", { header: "Type" }),
          col.accessor("devices", { header: "Installed now" }),
          col.accessor(e => e.current.affected, { id: "current", header: "Last 30 days", cell: c => pending ? "—" : result(c.row.original.current) }),
          col.accessor(e => e.previous.affected, { id: "previous", header: "Previous", cell: c => pending ? "—" : result(c.row.original.previous) }),
          col.accessor("trend", { header: "Change", cell: c => trend(c.getValue()) }),
          col.accessor(e => e.fails_across_makers, { id: "across", header: "Across makers", cell: c =>
            c.getValue() ? <StatusText tone="warn">Fails across makers</StatusText> : c.row.original.current.rate === null ? "—" : "No" }),
        ]} />}
    <Sheet open={!!selected} onOpenChange={open => { if (!open) select(""); }}>
      <SheetContent className="block space-y-4 overflow-y-auto px-4 pb-4 data-[side=right]:w-full data-[side=right]:sm:max-w-2xl">
        {selected && <Detail id={selected} />}
      </SheetContent>
    </Sheet>
  </div>;
}
