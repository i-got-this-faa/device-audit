"use client";

import { useState, type FormEvent } from "react";
import { z } from "zod";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { DataTable, columnsFor } from "@/components/data-table";
import { DeviceLink } from "@/components/device-name";
import { DevicePicker, useDeviceChoices } from "@/components/device-picker";
import { SectionCards } from "@/components/section-cards";
import { StatusText } from "@/components/status-text";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { adminRequest } from "@/lib/admin-request";
import { signInTarget } from "@/lib/console-routes";
import { formatAge, formatHardwareLabel } from "@/lib/format";
import { useConsoleData } from "@/lib/use-console-data";

const api = "/console/api/performance-feedback";
const count = z.int().nonnegative();
const summary = z.object({ answers: count, average: z.number().nullable(), ratings: z.array(count).length(5) });
const schedule = z.object({
  id: z.string(), every_days: count.nullable(), times: z.array(z.string()).nullable(), all_devices: z.boolean(),
  created_at: z.string(), closes_at: z.string().nullable(), eligible: count, answered: count,
});
const model = z.object({ manufacturer: z.string(), model: z.string(), devices: count, current: summary, previous: summary });
const device = z.object({
  id: z.string(), name: z.string(), manufacturer: z.string(), model: z.string(),
  rating: z.int().min(1).max(5), issue: z.string(), received_at: z.string(), current: summary,
});
const report = z.object({
  schedules: schedule.array(), current: summary, previous: summary, issues: z.record(z.string(), count),
  models: model.array(), devices: device.array(),
});
const readReport = (value: unknown) => report.safeParse(value).data;
type Summary = z.infer<typeof summary>;
const bySchedule = columnsFor<z.infer<typeof schedule>>();
const byModel = columnsFor<z.infer<typeof model>>();
const byDevice = columnsFor<z.infer<typeof device>>();

// The words users see for ratings 1 to 5.
const ratingLabels = ["Very slow", "Slow", "Okay", "Fast", "Very fast"];
const issueLabels: Record<string, string> = {
  slow_start: "Slow to start or sign in", slow_apps: "Slow apps", freezes: "Freezes", heat_or_noise: "Hot or loud", network: "Slow network",
};
const maxTimes = 6;

function Average({ value }: { value: Summary }) {
  if (value.average === null) return "—";
  return <StatusText tone={value.average < 2.5 ? "bad" : value.average < 3.5 ? "warn" : "good"}>{value.average.toFixed(1)} / 5</StatusText>;
}

function when({ every_days, times, closes_at }: z.infer<typeof schedule>) {
  if (every_days === null) return "Once" + (closes_at ? ", until " + new Date(closes_at).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "");
  return (every_days === 1 ? "Every day" : `Every ${every_days} days`) + (times?.length ? " at " + times.join(", ") : ", 08:00–20:00");
}

export function PerformanceFeedback() {
  const { session } = useConsoleWorkspace();
  if (session.role !== "admin") return <p className="p-6" role="alert">User feedback requires a deployment administrator.</p>;
  return <FeedbackAdmin />;
}

function FeedbackAdmin() {
  const { state, refresh } = useConsoleData(api, readReport);
  return <div className="flex min-w-0 flex-col gap-4 py-4 md:gap-6 md:py-6">
    {state.kind === "data" && <Totals data={state.value} />}
    <div className="flex min-w-0 flex-col gap-4 px-4 md:gap-6 lg:px-6">
      <AskUsers onCreated={refresh} />
      {state.kind === "loading" ? <p role="status">Loading feedback…</p> :
        state.kind === "error" ? <div role="alert">Couldn’t load feedback. <Button onClick={refresh}>Retry</Button></div> : <>
          <Schedules rows={state.value.schedules} onStopped={refresh} />
          <section className="grid gap-2"><h2 className="font-medium">Ratings by model</h2>
            <DataTable label="Ratings by model" data={state.value.models} getRowId={m => JSON.stringify([m.manufacturer, m.model])}
              empty="No ratings in the last 60 days."
              align={{ devices: "right", answers: "right", current: "right", previous: "right" }}
              columns={[
                byModel.accessor("manufacturer", { header: "Maker", cell: c => c.getValue() || "Unknown" }),
                byModel.accessor("model", { header: "Model", cell: c => formatHardwareLabel(c.getValue()) || "Unknown" }),
                byModel.accessor("devices", { header: "Devices rated" }),
                byModel.accessor(m => m.current.answers, { id: "answers", header: "Answers" }),
                byModel.accessor(m => m.current.average ?? 6, { id: "current", header: "Last 30 days", cell: c => <Average value={c.row.original.current} /> }),
                byModel.accessor(m => m.previous.average ?? 6, { id: "previous", header: "Previous 30 days", cell: c => <Average value={c.row.original.previous} /> }),
              ]} /></section>
          <section className="grid gap-2"><h2 className="font-medium">Lowest rated devices</h2>
            <DataTable label="Lowest rated devices" data={state.value.devices} getRowId={d => d.id} empty="No ratings in the last 30 days."
              align={{ average: "right", received: "right" }}
              columns={[
                byDevice.accessor(d => d.name || d.id, { id: "device", header: "Device", cell: c => {
                  const d = c.row.original;
                  return <DeviceLink id={d.id} name={d.name} href={"/console/devices/" + encodeURIComponent(d.id)} />;
                } }),
                byDevice.accessor("model", { header: "Model", cell: c => formatHardwareLabel(c.getValue()) || "Unknown" }),
                byDevice.accessor("rating", { header: "Latest rating", cell: c =>
                  <StatusText tone={c.getValue() < 3 ? "bad" : c.getValue() === 3 ? "warn" : "good"}>{ratingLabels[c.getValue() - 1]}</StatusText> }),
                byDevice.accessor("issue", { header: "Reason", cell: c => issueLabels[c.getValue()] ?? "—" }),
                byDevice.accessor(d => d.current.average ?? 6, { id: "average", header: "30-day average", cell: c => <Average value={c.row.original.current} /> }),
                byDevice.accessor("received_at", { id: "received", header: "Answered", cell: c =>
                  formatAge((Date.now() - new Date(c.getValue()).getTime()) / 1000) }),
              ]} /></section>
        </>}
    </div>
  </div>;
}

function Totals({ data }: { data: z.infer<typeof report> }) {
  const { current, previous, issues } = data;
  const [top] = Object.entries(issues).sort((a, b) => b[1] - a[1]);
  const slow = current.ratings[0] + current.ratings[1];
  return <SectionCards items={[
    { label: "Average rating, last 30 days", value: <Average value={current} />,
      summary: previous.average === null ? undefined : `${previous.average.toFixed(1)} in the previous 30 days` },
    { label: "Answers", value: current.answers },
    { label: "Slow or very slow", value: slow, summary: current.answers ? `${Math.round(slow / current.answers * 100)}% of answers` : undefined },
    { label: "Most common reason", value: top ? issueLabels[top[0]] ?? top[0] : "—", summary: top && `${top[1]} ${top[1] === 1 ? "answer" : "answers"}` },
  ]} />;
}

function AskUsers({ onCreated }: { onCreated: () => void }) {
  const { session, sessionExpired } = useConsoleWorkspace();
  const choices = useDeviceChoices();
  const [repeat, setRepeat] = useState(false);
  const [picked, setPicked] = useState(false);
  const [times, setTimes] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{ message: string; status?: number }>();

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const data = new FormData(event.currentTarget);
    const devices = picked ? String(data.get("devices") ?? "").split(/[\s,]+/).filter(Boolean) : [];
    if (picked && (!devices.length || devices.length > 100)) { setNote({ message: "Select 1 to 100 devices." }); return; }
    if (new Set(times).size !== times.length) { setNote({ message: "Use each time once." }); return; }
    setBusy(true);
    setNote(undefined);
    const result = await adminRequest(api, "POST", session.csrf_token, {
      all_devices: !picked, devices,
      ...(repeat ? { every_days: Number(data.get("every_days")), times: [...times].sort() } : { open_hours: Number(data.get("open_hours")) }),
    }, sessionExpired, {
      409: "This deployment has the most schedules it can hold. Stop one first.",
      422: "One or more devices aren’t active in this deployment.",
    });
    setBusy(false);
    if (!result.ok) { setNote(result); return; }
    setNote({ message: repeat ? "Schedule saved." : "Question sent. Signed-in users see it within about 10 minutes." });
    onCreated();
  }

  return <Card><CardHeader><CardTitle>Ask users how their computer performs</CardTitle>
    <CardDescription>A small window asks for one rating. Users can choose “Not now”, and are then asked again after 4 hours. Answers are linked to the device, not to a person.</CardDescription>
  </CardHeader><CardContent>
    <form className="grid gap-4" onSubmit={submit}>
      <div className="flex flex-wrap items-end gap-4">
        <div className="grid gap-2"><Label htmlFor="feedback-when">When</Label>
          <NativeSelect id="feedback-when" value={repeat ? "repeat" : "now"} onChange={e => setRepeat(e.target.value === "repeat")}>
            <option value="now">Now, once</option><option value="repeat">On a schedule</option>
          </NativeSelect></div>
        {repeat ? <div className="grid gap-2"><Label htmlFor="feedback-every">Repeat every (days)</Label>
          <Input className="w-28" id="feedback-every" name="every_days" type="number" min={1} max={90} defaultValue={30} required /></div> :
          <div className="grid gap-2"><Label htmlFor="feedback-hours">Accept answers for (hours)</Label>
            <Input className="w-28" id="feedback-hours" name="open_hours" type="number" min={1} max={168} defaultValue={24} required /></div>}
        <div className="grid gap-2"><Label htmlFor="feedback-scope">Devices</Label>
          <NativeSelect id="feedback-scope" value={picked ? "some" : "all"} onChange={e => setPicked(e.target.value === "some")}>
            <option value="all">All devices</option><option value="some">Selected devices</option>
          </NativeSelect></div>
      </div>
      {repeat && <fieldset className="grid gap-2"><legend className="mb-2 text-sm font-medium">Times of day</legend>
        <div className="flex flex-wrap items-center gap-2">
          {times.map((time, index) => <span key={index} className="flex items-center gap-1">
            <Input className="w-32" type="time" required aria-label={`Time ${index + 1}`} value={time}
              onChange={e => setTimes(times.map((old, i) => i === index ? e.target.value : old))} />
            <Button type="button" variant="ghost" size="sm" aria-label={`Remove time ${index + 1}`} onClick={() => setTimes(times.filter((_, i) => i !== index))}>Remove</Button>
          </span>)}
          {times.length < maxTimes && <Button type="button" variant="outline" size="sm" onClick={() => setTimes([...times, ""])}>Add time</Button>}
        </div>
        <p className="text-xs text-muted-foreground">{times.length
          ? "Times use each computer’s own clock. The question appears within an hour after each time."
          : "Without a time, the question appears between 08:00 and 20:00 on each computer’s own clock."}</p>
      </fieldset>}
      {picked && <DevicePicker choices={choices} id="feedback-devices" label="Devices to ask" />}
      <Button type="submit" className="justify-self-start" disabled={busy}>{busy ? "Saving…" : repeat ? "Save schedule" : "Ask now"}</Button>
      {note && <p role="status" className="text-sm">{note.message}{note.status === 403 && <> <a className="underline" href={signInTarget("/console/feedback")}>Sign in again</a></>}</p>}
    </form>
  </CardContent></Card>;
}

function Schedules({ rows, onStopped }: { rows: z.infer<typeof schedule>[]; onStopped: () => void }) {
  const { session, sessionExpired } = useConsoleWorkspace();
  const [stopping, setStopping] = useState("");
  const [problem, setProblem] = useState<{ message: string; status?: number }>();
  async function stop(id: string) {
    setStopping(id);
    setProblem(undefined);
    const result = await adminRequest(api + "/stop", "POST", session.csrf_token, { id }, sessionExpired, { 404: "This schedule was already stopped." });
    setStopping("");
    if (!result.ok) setProblem(result);
    if (result.ok || result.status === 404) onStopped();
  }
  return <section className="grid gap-2"><h2 className="font-medium">Active questions</h2>
    {problem && <p role="alert" className="text-sm">{problem.message}{problem.status === 403 && <> <a className="underline" href={signInTarget("/console/feedback")}>Sign in again</a></>}</p>}
    <DataTable label="Active questions" data={rows} getRowId={s => s.id} empty="No active questions." align={{ answered: "right", stop: "right" }}
      columnLabels={{ stop: "Stop" }}
      columns={[
        bySchedule.accessor(when, { id: "when", header: "When" }),
        bySchedule.accessor(s => s.all_devices ? "All devices" : `${s.eligible} selected`, { id: "devices", header: "Devices" }),
        bySchedule.accessor("answered", { header: "Answered this round", cell: c => `${c.getValue()} of ${c.row.original.eligible}` }),
        bySchedule.display({ id: "stop", header: "", cell: c => <Button variant="outline" size="sm" disabled={!!stopping}
          aria-label={"Stop asking " + when(c.row.original).toLowerCase()} onClick={() => void stop(c.row.original.id)}>{stopping === c.row.original.id ? "Stopping…" : "Stop"}</Button> }),
      ]} />
  </section>;
}
