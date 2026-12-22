"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { formatHardwareLabel, formatHardwareName } from "@/lib/format";
import { useConsoleData } from "@/lib/use-console-data";
import type { DeviceInventory } from "@/components/views/device-views";

const endpoint = "/console/api/views/devices";
// Stop listing after 20 pages (1,000 devices) so a large fleet does not wait
// on every page; exact IDs past the cap can still be typed.
const maxPages = 20;
// packages/contracts OpaqueIDPattern: only text that can be a device ID is
// offered as a typed choice.
const opaqueID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export type DeviceChoice = { id: string; name: string; model: string; label: string };

export function useDeviceChoices(options?: { allowViewer?: boolean; enabled?: boolean }) {
  const allowViewer = options?.allowViewer ?? false;
  const enabled = options?.enabled ?? true;
  const { session, sessionExpired, revision } = useConsoleWorkspace();
  const [devices, setDevices] = useState<DeviceChoice[] | null>();
  const [partial, setPartial] = useState(false);
  const [attempt, retry] = useState(0);
  useEffect(() => {
    if (!enabled || (session.role !== "admin" && !allowViewer)) return;
    const controller = new AbortController();
    const { signal } = controller;
    async function load() {
      setDevices(undefined);
      const choices: DeviceChoice[] = [];
      let url = endpoint;
      const seen = new Set<string>();
      for (let pages = 0; url && pages < maxPages; pages++) {
        if (seen.has(url)) throw new Error("Repeated inventory cursor");
        seen.add(url);
        const response = await fetch(url, { signal, cache: "no-store", headers: { Accept: "application/json" } });
        if (response.status === 401) return sessionExpired();
        if (!response.ok) throw new Error();
        const { Inventory: page }: { Inventory: DeviceInventory } = await response.json();
        if (page.State === "empty") { url = ""; break; }
        if (page.State !== "ready" || !Array.isArray(page.Rows)) throw new Error();
        for (const row of page.Rows) {
          if (row.RevokedAt || row.FixtureSource) continue;
          const name = row.Name ?? "";
          const model = formatHardwareName(row.Manufacturer, row.HardwareModel);
          choices.push({ id: row.ID, name, model, label: [name, row.ID, model].filter(Boolean).join(" · ") });
        }
        url = page.NextURL ? endpoint + new URL(page.NextURL, location.origin).search : "";
      }
      if (!signal.aborted) { setDevices(choices); setPartial(Boolean(url)); }
    }
    load().catch(() => { if (!signal.aborted) setDevices(null); });
    return () => controller.abort();
  }, [allowViewer, attempt, enabled, revision, session.role, session.subject, sessionExpired]);
  return { devices, partial, reload: () => retry(n => n + 1) };
}

type Choices = ReturnType<typeof useDeviceChoices>;

// max caps a multiple selection; the bulk field fits max 128-character IDs.
export function DevicePicker({ choices, id, label, componentId, max = 100 }: {
  choices: Choices; id: string; label: string; componentId?: string; max?: number;
}) {
  const [search, setSearch] = useState("");
  const [value, setValue] = useState("");
  const selected = value.split(/[\s,]+/).filter(Boolean);
  const { devices, partial, reload } = choices;
  const typed = search.trim();
  const query = typed.toLowerCase();
  const limit = 20;
  const exact = devices?.find(d => d.id === typed);
  // An exact ID match leads, so twenty label matches cannot hide it.
  const matches = [...(exact ? [exact] : []), ...(devices?.filter(d => d !== exact && d.label.toLowerCase().includes(query)) ?? [])];
  const shown = matches.slice(0, limit);
  if (partial && !exact && opaqueID.test(typed)) shown.push({ id: typed, name: "", model: "", label: "Use device ID “" + typed + "”" });
  const single = componentId !== undefined;
  const selectedChoice = single && value ? devices?.find(d => d.id === value) : undefined;
  return <>
    <fieldset className="min-w-0 space-y-2 text-sm">
      <legend className="font-medium">{label}{!single && selected.length > 0 && " · " + selected.length + " of " + max.toLocaleString("en") + " selected"}</legend>
      {devices === undefined ? <p role="status">Loading devices…</p> :
        devices === null ? <p role="alert">Couldn’t load devices. <button type="button" className="underline" onClick={reload}>Retry loading devices</button></p> :
        !devices.length && !partial ? <p>No enrolled devices yet. <Link className="underline" href="/console/onboarding">Open Onboarding</Link></p> :
        <>
          <Input id={id} aria-label={"Search " + label} placeholder="Search by name, ID or model" value={search}
            onChange={e => setSearch(e.target.value)} onKeyDown={e => { if (e.key === "Enter") e.preventDefault(); }} />
          {partial && <p>Listing the first 1,000 devices. Type an exact device ID to use another.</p>}
          {matches.length > limit && <p>Showing {limit} of {matches.length}. Narrow your search.</p>}
          {!shown.length && <p>No matches. Try another name or model.</p>}
          <div className="max-h-44 overflow-auto">
            {shown.map(d => {
              const checked = selected.includes(d.id);
              return <label key={d.id} className="flex items-start gap-2 py-1 [overflow-wrap:anywhere]">
                <input type={single ? "radio" : "checkbox"} className="mt-0.5 shrink-0" name={single ? id + "-choice" : undefined}
                  checked={checked} disabled={!single && !checked && selected.length >= max}
                  onChange={() => setValue(single ? d.id : (checked ? selected.filter(v => v !== d.id) : [...selected, d.id]).join("\n"))} />
                {d.name ? <span className="grid min-w-0">
                  <span className="font-mono text-[13px] font-medium">{d.name}</span>
                  <span className="font-mono text-[11px] text-muted-foreground">{d.id}{d.model ? " · " + d.model : ""}</span>
                </span> : <span>{d.label}</span>}
              </label>;
            })}
          </div>
        </>}
      {single ? <>
        <input type="hidden" name={id} value={value} />
        {value && !shown.some(d => d.id === value) && <p className="text-xs text-muted-foreground">
          Selected:{" "}
          {selectedChoice?.name ? <>
            <span className="font-mono font-medium text-foreground">{selectedChoice.name}</span>{" "}
            <span className="font-mono">({value})</span>
          </> : <span className="font-mono text-foreground">{value}</span>}
        </p>}
      </> : <details>
        <summary className="cursor-pointer underline">Review selection or paste IDs in bulk</summary>
        <Textarea aria-label="Bulk device IDs" name="devices" maxLength={Math.max(14500, max * 129)} rows={3} value={value}
          placeholder="Separate IDs with commas or new lines" onChange={e => setValue(e.target.value)} />
      </details>}
    </fieldset>
    {single && value && <ComponentPicker key={value} device={value} id={componentId} />}
  </>;
}

function components(raw: unknown) {
  const detail = (raw as { Inventory?: DeviceInventory } | null)?.Inventory?.Detail;
  if (!detail || detail.InventoryError) return;
  return detail.Components ?? [];
}

function ComponentPicker({ device, id }: { device: string; id: string }) {
  const { state, refresh } = useConsoleData(endpoint + "/" + encodeURIComponent(device), components);
  if (state.kind === "loading") return <p role="status">Loading components…</p>;
  if (state.kind === "error") return <p role="alert">Couldn’t load components. <button type="button" className="underline" onClick={refresh}>Retry loading components</button></p>;
  if (!state.value.length) return <p>No components reported. Choose another device or refresh after inventory arrives.</p>;
  return <div className="space-y-1">
    <Label htmlFor={id}>Component</Label>
    <NativeSelect id={id} name={id} required defaultValue="">
      <option value="" disabled>Choose a component</option>
      {state.value.map(c => <option key={c.id} value={c.id}>{[c.id, c.type, formatHardwareLabel(c.model)].filter(Boolean).join(" · ")}</option>)}
    </NativeSelect>
  </div>;
}
