"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { useConsoleData } from "@/lib/use-console-data";
import type { DeviceInventory } from "@/components/views/device-views";

const endpoint = "/console/api/views/devices";
type Device = { id: string; label: string };

export function useDeviceChoices() {
  const { session, sessionExpired, revision } = useConsoleWorkspace();
  const [devices, setDevices] = useState<Device[] | null>();
  const [attempt, retry] = useState(0);
  useEffect(() => {
    if (session.role !== "admin") return;
    const controller = new AbortController();
    const { signal } = controller;
    async function load() {
      setDevices(undefined);
      const choices: Device[] = [];
      let url = endpoint;
      const seen = new Set<string>();
      while (url) {
        if (seen.has(url)) throw new Error("Repeated inventory cursor");
        seen.add(url);
        const response = await fetch(url, { signal, cache: "no-store", headers: { Accept: "application/json" } });
        if (response.status === 401) return sessionExpired();
        if (!response.ok) throw new Error();
        const { Inventory: page }: { Inventory: DeviceInventory } = await response.json();
        if (page.State === "empty") break;
        if (page.State !== "ready" || !Array.isArray(page.Rows)) throw new Error();
        for (const row of page.Rows) {
          if (row.RevokedAt || row.FixtureSource) continue;
          const model = [row.Manufacturer, row.HardwareModel].filter(Boolean).join(" ");
          choices.push({ id: row.ID, label: model ? row.ID + " · " + model : row.ID });
        }
        url = page.NextURL ? endpoint + new URL(page.NextURL, location.origin).search : "";
      }
      if (!signal.aborted) setDevices(choices);
    }
    load().catch(() => { if (!signal.aborted) setDevices(null); });
    return () => controller.abort();
  }, [attempt, revision, session.role, session.subject, sessionExpired]);
  return { devices, reload: () => retry(n => n + 1) };
}

type Choices = ReturnType<typeof useDeviceChoices>;

export function DevicePicker({ choices, id, label, componentId }: {
  choices: Choices; id: string; label: string; componentId?: string;
}) {
  const [search, setSearch] = useState("");
  const [value, setValue] = useState("");
  const selected = value.split(/[\s,]+/).filter(Boolean);
  const { devices, reload } = choices;
  const query = search.trim().toLowerCase();
  const limit = 20;
  const matches = devices?.filter(d => d.label.toLowerCase().includes(query)) ?? [];
  const single = componentId !== undefined;
  return <>
    <fieldset className="min-w-0 space-y-2 text-sm">
      <legend className="font-medium">{label}{!single && " · " + selected.length + " of 100 selected"}</legend>
      {devices === undefined ? <p role="status">Loading devices…</p> :
        devices === null ? <p role="alert">Couldn’t load devices. <button type="button" className="underline" onClick={reload}>Retry loading devices</button></p> :
        !devices.length ? <p>No enrolled devices yet. <Link className="underline" href="/console/onboarding">Open Onboarding</Link></p> :
        <>
          <Input id={id} aria-label={"Search " + label} placeholder="Search by device name or model" value={search}
            onChange={e => setSearch(e.target.value)} onKeyDown={e => { if (e.key === "Enter") e.preventDefault(); }} />
          {matches.length > limit && <p>Showing {limit} of {matches.length}. Narrow your search.</p>}
          {!matches.length && <p>No matches. Try another name or model.</p>}
          <div className="max-h-44 overflow-auto">
            {matches.slice(0, limit).map(d => {
              const checked = selected.includes(d.id);
              return <label key={d.id} className="flex items-center gap-2 py-1 [overflow-wrap:anywhere]">
                <input type={single ? "radio" : "checkbox"} name={single ? id + "-choice" : undefined}
                  checked={checked} disabled={!single && !checked && selected.length >= 100}
                  onChange={() => setValue(single ? d.id : (checked ? selected.filter(v => v !== d.id) : [...selected, d.id]).join("\n"))} />
                {d.label}
              </label>;
            })}
          </div>
        </>}
      {single ? <>
        <input type="hidden" name={id} value={value} />
        {value && !matches.slice(0, limit).some(d => d.id === value) && <p>Selected: {value}</p>}
      </> : <details>
        <summary className="cursor-pointer underline">Review selection or paste IDs in bulk</summary>
        <Textarea aria-label="Bulk device IDs" name="devices" maxLength={14500} rows={3} value={value}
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
      {state.value.map(c => <option key={c.id} value={c.id}>{[c.id, c.type, c.model].filter(Boolean).join(" · ")}</option>)}
    </NativeSelect>
  </div>;
}
