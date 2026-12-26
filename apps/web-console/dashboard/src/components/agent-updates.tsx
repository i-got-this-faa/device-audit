"use client";

import { useState } from "react";
import type { SortingState } from "@tanstack/react-table";
import { z } from "zod";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { DataTable, columnsFor } from "@/components/data-table";
import { DeviceLink } from "@/components/device-name";
import { SectionCards } from "@/components/section-cards";
import { StatusText, type Tone } from "@/components/status-text";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { adminRequest } from "@/lib/admin-request";
import { signInTarget } from "@/lib/console-routes";
import { useConsoleData } from "@/lib/use-console-data";

const api = "/console/api/agent-updates";
const count = z.int().nonnegative();
const device = z.object({ id: z.string(), name: z.string(), version: z.string(), state: z.enum(["waiting", "updating", "failed", "manual"]), reason: z.string() });
const report = z.object({
  window_utc: z.string(), outside_window: z.boolean(),
  version: z.string(), problem: z.string(), automatic: z.boolean(), approved_version: z.string(), changed_at: z.string().nullable(),
  matched: count, paused: z.boolean(), current: count, waiting: count, updating: count, failed: count, manual: count, devices: device.array(),
});
const readReport = (value: unknown) => report.safeParse(value).data;
type Report = z.infer<typeof report>;
type Device = z.infer<typeof device>;
const byDevice = columnsFor<Device>();

const reasons: Record<string, string> = {
  start_failed: "The new agent did not start, so the old one was put back.",
  untrusted: "The device refused the download: it did not match the signed release.",
  storage: "The device could not write the new agent. Check its free disk space.",
  interrupted: "The computer stopped during each try, so the old agent was put back.",
  unfinished: "The device began to install and has not reported with the new version since.",
};

function status(d: Device, data: Report): { text: string; tone: Tone; detail: string } {
  switch (d.state) {
    case "failed": return { text: "Failed", tone: "bad", detail: reasons[d.reason] ?? "The update did not work." };
    case "updating": return { text: "Updating", tone: "good", detail: "Downloading or installing." };
    case "manual": return { text: "By hand", tone: "idle", detail: "This agent cannot update itself. Run the installer from Onboarding once." };
  }
  if (!data.version) return { text: "Waiting", tone: "idle", detail: "This controller has no signed release to offer." };
  if (data.paused) return { text: "Paused", tone: "warn", detail: "Waits until you let the update continue." };
  if (!approved(data)) return { text: "Not approved", tone: "warn", detail: `Waits until you approve ${data.version}.` };
  if (data.outside_window) return { text: "Scheduled", tone: "idle", detail: `Waits for the daily window at ${data.window_utc.slice(0, 5)} UTC.` };
  return { text: "Next", tone: "idle", detail: "Updates when its turn comes." };
}

const approved = (data: Report) => data.automatic || data.approved_version === data.version;

export function AgentUpdates() {
  const { session } = useConsoleWorkspace();
  if (session.role !== "admin") return <p className="p-6" role="alert">Agent updates require a deployment administrator.</p>;
  return <AgentUpdatesAdmin />;
}

function AgentUpdatesAdmin() {
  const [filter, setFilter] = useState("");
  const [sorting, setSorting] = useState<SortingState>([]);
  const [pagination, setPagination] = useState({ pageIndex: 0, pageSize: 10 });
  const offset = pagination.pageIndex * pagination.pageSize;
  const params = new URLSearchParams({ limit: String(pagination.pageSize), offset: String(offset) });
  if (filter) params.set("state", filter);
  if (sorting.length) params.set("sort", (sorting[0].desc ? "-" : "") + sorting[0].id);
  const { state, refresh } = useConsoleData(api + "?" + params, readReport);
  const firstPage = () => setPagination({ ...pagination, pageIndex: 0 });
  if (state.kind === "loading") return <p className="p-6" role="status">Loading agent updates…</p>;
  if (state.kind === "error") return <div className="p-6" role="alert">Couldn’t load agent updates. <Button onClick={refresh}>Retry</Button></div>;
  const data = state.value;
  const behind = data.waiting + data.updating + data.failed + data.manual;
  return <div className="flex min-w-0 flex-col gap-4 py-4 md:gap-6 md:py-6">
    <SectionCards items={[
      { label: "Up to date", value: `${data.current} of ${data.current + behind}`, summary: data.version },
      { label: "Updating now", value: data.updating },
      { label: "Waiting", value: data.waiting },
      { label: "Need attention", value: data.failed + data.manual, summary: data.manual ? `${data.manual} to update by hand` : undefined },
    ]} />
    <div className="flex min-w-0 flex-col gap-4 px-4 md:gap-6 lg:px-6">
      <Policy data={data} onChanged={refresh} />
      <section className="grid gap-2"><h2 className="font-medium">Devices with an older agent</h2>
        <DataTable label="Devices with an older agent" data={data.devices} getRowId={d => d.id}
          empty={offset ? <Button variant="outline" onClick={firstPage}>Return to first page</Button> : filter ? "No devices with this status." : "Every device runs the current agent."}
          statusNote={data.matched ? `${data.matched} ${data.matched === 1 ? "device" : "devices"}` : undefined}
          toolbar={<>
            <Label htmlFor="update-state">Update status</Label>
            <NativeSelect id="update-state" value={filter} onChange={e => { setFilter(e.target.value); firstPage(); }}>
              <option value="">All older agents ({behind})</option>
              <option value="failed">Failed ({data.failed})</option>
              <option value="updating">Updating ({data.updating})</option>
              <option value="waiting">Waiting ({data.waiting})</option>
              <option value="manual">By hand ({data.manual})</option>
            </NativeSelect>
          </>}
          server={{ total: data.matched, pagination, sorting, onPaginationChange: setPagination, onSortingChange: change => {
            setSorting(change); firstPage();
          } }}
          columns={[
            byDevice.accessor(d => d.name || d.id, { id: "device", header: "Device", cell: c => {
              const d = c.row.original;
              return <DeviceLink id={d.id} name={d.name} href={"/console/devices/" + encodeURIComponent(d.id)} />;
            } }),
            byDevice.accessor("version", { header: "Agent" }),
            byDevice.accessor(d => status(d, data).text, { id: "status", enableSorting: false, header: "Status", cell: c => <StatusText tone={status(c.row.original, data).tone}>{c.getValue()}</StatusText> }),
            byDevice.accessor(d => status(d, data).detail, { id: "detail", enableSorting: false, header: "What happens next", cell: c => <span className="whitespace-normal">{c.getValue()}</span> }),
          ]} />
      </section>
    </div>
  </div>;
}

function Policy({ data, onChanged }: { data: Report; onChanged: () => void }) {
  const { session, sessionExpired } = useConsoleWorkspace();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<{ message: string; status?: number }>();
  async function send(path: string, method: string, body: unknown) {
    setBusy(true);
    setProblem(undefined);
    const result = await adminRequest(api + path, method, session.csrf_token, body, sessionExpired, { 409: "This controller now serves another version. Reload the page." });
    setBusy(false);
    if (result.ok) onChanged();
    else setProblem(result);
  }
  return <Card><CardHeader>
    <CardTitle>{!data.version ? "No signed release" : data.paused ? `${data.version} is paused` : approved(data) ? `${data.version} is approved` : `${data.version} waits for your approval`}</CardTitle>
    <CardDescription>{data.version
      ? "Devices take the agent version that comes with this controller. One device in ten updates at a time, and the update pauses if two devices have trouble."
      : data.problem}</CardDescription>
  </CardHeader><CardContent className="grid gap-4">
    {data.paused && <div role="alert" className="grid justify-items-start gap-2">
      <p className="text-sm"><StatusText tone="bad">{data.failed} devices had trouble with {data.version}.</StatusText> Look at them below before you let the update continue.</p>
      <Button variant="outline" disabled={busy} onClick={() => void send("/retry", "POST", {})}>Try again on all devices</Button>
    </div>}
    {!data.paused && data.failed > 0 && <Button variant="outline" className="justify-self-start" disabled={busy} onClick={() => void send("/retry", "POST", {})}>Try the failed {data.failed === 1 ? "device" : "devices"} again</Button>}
    <div className="grid justify-items-start gap-2">
      <Label htmlFor="agent-update-policy">New versions</Label>
      <NativeSelect id="agent-update-policy" value={data.automatic ? "automatic" : "manual"} disabled={busy}
        onChange={e => void send("", "PUT", e.target.value === "automatic" ? { automatic: true } : { automatic: false, approve: data.version })}>
        <option value="automatic">Install automatically</option>
        <option value="manual">Wait for my approval</option>
      </NativeSelect>
      <p className="text-xs text-muted-foreground">{data.automatic
        ? "Each controller upgrade also updates the agents."
        : "Each controller upgrade waits here until you approve its agent version."}</p>
    </div>
    {!data.automatic && data.version && (approved(data)
      ? <Button variant="outline" className="justify-self-start" disabled={busy} onClick={() => void send("", "PUT", { automatic: false })}>Withdraw approval of {data.version}</Button>
      : <Button className="justify-self-start" disabled={busy} onClick={() => void send("", "PUT", { automatic: false, approve: data.version })}>Approve {data.version}</Button>)}
    <UpdateWindow key={data.window_utc} saved={data.window_utc} busy={busy}
      save={window_utc => void send("", "PUT", { window_utc })} />
    {problem && <p role="alert" className="text-sm">{problem.message}{problem.status === 403 && <> <a className="underline" href={signInTarget("/console/agent-updates")}>Sign in again</a></>}</p>}
  </CardContent></Card>;
}

function UpdateWindow({ saved, busy, save }: { saved: string; busy: boolean; save: (value: string) => void }) {
  const [start, setStart] = useState(saved.slice(0, 5));
  const [end, setEnd] = useState(saved.slice(6));
  const value = start + "-" + end;
  return <form className="grid gap-2 border-t pt-4" onSubmit={event => {
    event.preventDefault();
    if (start && end && start !== end && !busy) save(value);
  }}>
    <h3 className="text-sm font-medium">Maintenance window</h3>
    <p className="text-sm" role="status">{saved ? `Daily from ${saved.slice(0, 5)} to ${saved.slice(6)} UTC.` : "Updates can start at any time."}</p>
    <div className="flex flex-wrap items-end gap-3">
      <div className="grid gap-1">
        <Label htmlFor="update-start">Start (UTC)</Label>
        <Input id="update-start" type="time" required value={start} onChange={e => setStart(e.target.value)} />
      </div>
      <div className="grid gap-1">
        <Label htmlFor="update-end">End (UTC)</Label>
        <Input id="update-end" type="time" required value={end} onChange={e => setEnd(e.target.value)} />
      </div>
      <Button type="submit" variant="outline" disabled={busy || !start || !end || start === end || value === saved}>Save window</Button>
      {saved && <Button type="button" variant="ghost" disabled={busy} onClick={() => save("")}>Clear window</Button>}
    </div>
    <p className="text-xs text-muted-foreground">{start && end && start === end ? "Choose different start and end times."
      : start && end && start > end ? "The window ends the following day. Installations already started can finish."
      : "Agents check about every 10 minutes. Allow time for the download. Installations already started can finish."}</p>
  </form>;
}
