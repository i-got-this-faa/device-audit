"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Textarea } from "@/components/ui/textarea";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { isRecord, useConsoleData } from "@/lib/use-console-data";
import { signInTarget } from "@/lib/console-routes";

const api = "/console/api/peripheral-surveys";
type Breakdown = { Working: number; Intermittent: number; NotWorking: number; NotPresent: number; NotSure: number };
type Campaign = {
  survey_id: string; opens_at: string; closes_at: string;
  quiet_from?: number; quiet_until?: number; defer_hours?: number; cooldown_days?: number;
  trend: { EligibleDevices: number; RespondedDevices: number; Nonrespondents: number; ResponseRatePercent: number | null;
    Monitor: Breakdown; Keyboard: Breakdown; Mouse: Breakdown };
};

const hour = (h: number) => `${String(h).padStart(2, "0")}:00`;
const optionalNumber = (value: FormDataEntryValue | null) => (value === null || String(value).trim() === "" ? undefined : Number(value));

// Problem share among devices that answered. Nonrespondents are reported
// separately and never counted as working.
function problemShare(b: Breakdown) {
  const answered = b.Working + b.Intermittent + b.NotWorking + b.NotPresent + b.NotSure;
  return answered ? Math.round(((b.Intermittent + b.NotWorking) / answered) * 100) : null;
}

function decode(value: unknown): Campaign[] | undefined {
  if (Array.isArray(value) && value.every(row => isRecord(row) && typeof row.survey_id === "string" && isRecord(row.trend))) return value;
}

export function PeripheralSurveys() {
  const { session } = useConsoleWorkspace();
  if (session.role !== "admin") return <p className="p-6" role="alert">Peripheral surveys require a deployment administrator.</p>;
  return <SurveyAdmin />;
}

function SurveyAdmin() {
  const { session, sessionExpired, requestRefresh } = useConsoleWorkspace();
  const { state } = useConsoleData(api, decode);
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState("");
  const [stepUp, setStepUp] = useState(false);

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const data = new FormData(event.currentTarget);
    const devices = String(data.get("devices") ?? "").split(/[\s,]+/).filter(Boolean);
    const days = Number(data.get("days"));
    const quietFrom = optionalNumber(data.get("quiet_from")), quietUntil = optionalNumber(data.get("quiet_until"));
    if (!devices.length || devices.length > 100 || new Set(devices).size !== devices.length) {
      setMessage("Enter 1 to 100 unique device IDs."); return;
    }
    if ((quietFrom === undefined) !== (quietUntil === undefined)) {
      setMessage("Enter both quiet-hour bounds or leave both empty."); return;
    }
    const body = {
      devices, days, cycles: optionalNumber(data.get("cycles")), interval_days: optionalNumber(data.get("interval_days")),
      quiet_from: quietFrom, quiet_until: quietUntil, defer_hours: optionalNumber(data.get("defer_hours")),
      cooldown_days: optionalNumber(data.get("cooldown_days")),
    };
    setPending(true);
    setStepUp(false);
    setMessage("");
    try {
      const r = await fetch(api, {
        method: "POST", cache: "no-store", credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": session.csrf_token, Accept: "application/json" },
        body: JSON.stringify(body),
      });
      if (r.status === 401) { sessionExpired(); return; }
      if (r.status === 403) { setStepUp(true); setMessage("A recent administrator sign-in is required to start a survey."); return; }
      if (!r.ok) {
        setMessage(r.status === 422 ? "One or more devices aren’t active in this deployment." : "The survey couldn’t be created. Check the inputs and retry.");
        return;
      }
      const created = await r.json().catch(() => null) as { cycles?: unknown[] } | null;
      const count = Array.isArray(created?.cycles) ? created.cycles.length : 1;
      setMessage(count > 1
        ? `Scheduled ${count} survey cycles. The first is open now; endpoints with a desktop prompt enabled can answer at the next check.`
        : "Survey opened. Endpoints with a desktop prompt enabled can answer at the next check.");
      requestRefresh();
    } catch {
      setMessage("The survey request didn’t complete. Refresh to see whether it was created before retrying.");
    } finally { setPending(false); }
  }

  return <div className="mx-auto w-full max-w-5xl space-y-4 p-4 md:p-6">
    <Card><CardHeader><CardTitle>Ask users about their peripherals</CardTitle>
      <CardDescription>Ask people how their monitor, keyboard and mouse are working. Surveys are tied to enrolled devices, not a person's name.</CardDescription>
    </CardHeader><CardContent>
      <form className="grid gap-3" onSubmit={create}>
        <div className="space-y-2"><Label htmlFor="survey-devices">Eligible device IDs</Label>
          <Textarea id="survey-devices" name="devices" maxLength={14500} rows={3} required placeholder="One device ID per line." />
          <p className="text-xs text-muted-foreground">Select up to 100 IDs from <Link className="underline" href="/console/devices">Devices</Link>.</p></div>
        <div className="space-y-2"><Label htmlFor="survey-days">Days to accept responses</Label>
          <Input className="w-28" id="survey-days" name="days" type="number" min={1} max={30} defaultValue={7} required /></div>
        <fieldset className="grid gap-3 sm:grid-cols-3">
          <legend className="mb-1 text-sm font-medium">Cadence and prompting (optional)</legend>
          <div className="space-y-2"><Label htmlFor="survey-cycles">Cycles</Label>
            <Input id="survey-cycles" name="cycles" type="number" min={1} max={12} placeholder="1" /></div>
          <div className="space-y-2"><Label htmlFor="survey-interval">Days between cycle starts</Label>
            <Input id="survey-interval" name="interval_days" type="number" min={1} max={90} placeholder="Same as duration" /></div>
          <div className="space-y-2"><Label htmlFor="survey-cooldown">Cooldown after any answer (days)</Label>
            <Input id="survey-cooldown" name="cooldown_days" type="number" min={0} max={90} placeholder="0" /></div>
          <div className="space-y-2"><Label htmlFor="survey-quiet-from">Quiet from (local hour)</Label>
            <Input id="survey-quiet-from" name="quiet_from" type="number" min={0} max={23} placeholder="Endpoint default" /></div>
          <div className="space-y-2"><Label htmlFor="survey-quiet-until">Quiet until (local hour)</Label>
            <Input id="survey-quiet-until" name="quiet_until" type="number" min={0} max={23} placeholder="Endpoint default" /></div>
          <div className="space-y-2"><Label htmlFor="survey-defer">“Ask later” waits (hours)</Label>
            <Input id="survey-defer" name="defer_hours" type="number" min={1} max={72} placeholder="12" /></div>
          <p className="text-xs text-muted-foreground sm:col-span-3">Campaign quiet hours add to the endpoint’s own quiet hours (20:00–08:00); they never let a prompt appear earlier. The prompt is never forced and closing it counts as “Ask later”.</p>
        </fieldset>
        <Button type="submit" className="justify-self-start" disabled={pending}>{pending ? "Opening…" : "Open survey"}</Button>
        {message && <p role="status" className="text-sm">{message}{stepUp && <> <a className="underline" href={signInTarget("/console/peripheral-surveys")}>Sign in again</a></>}</p>}
      </form>
    </CardContent></Card>
    {state.kind === "loading" ? <p role="status">Loading survey trends…</p> :
      state.kind === "error" ? <p role="alert">Couldn’t load surveys. Try Refresh.</p> :
      state.value.length === 0 ? <p>No surveys have been opened yet.</p> : <>
      <Card><CardHeader><CardTitle>Response rate and reported problems by cycle</CardTitle>
        <CardDescription>Self-reported by device users, not measured. Problem share counts “works sometimes” and “not working” among devices that answered; devices that didn’t answer are shown as no response, never as working.</CardDescription>
      </CardHeader><CardContent className="overflow-x-auto">
        <table className="w-full text-sm tabular-nums" aria-label="Peripheral survey trend">
          <thead><tr className="text-left"><th scope="col" className="py-1 pr-3">Cycle opens</th><th scope="col" className="pr-3">Responded</th>
            <th scope="col" className="pr-3">No response</th><th scope="col" className="pr-3">Response rate</th>
            <th scope="col" className="pr-3">Monitor problems</th><th scope="col" className="pr-3">Keyboard problems</th><th scope="col">Mouse problems</th></tr></thead>
          <tbody>{[...state.value].reverse().map(({ survey_id, opens_at, trend }) => {
            const scheduled = new Date(opens_at).getTime() > Date.now();
            const share = (b: Breakdown) => { const v = problemShare(b); return v === null ? "—" : `${v}%`; };
            return <tr key={survey_id} className="border-t">
              <td className="py-1 pr-3">{new Date(opens_at).toLocaleDateString()}{scheduled && " (scheduled)"}</td>
              <td className="pr-3">{scheduled ? "—" : `${trend.RespondedDevices} of ${trend.EligibleDevices}`}</td>
              <td className="pr-3">{scheduled ? "—" : trend.Nonrespondents}</td>
              <td className="pr-3">{scheduled || trend.ResponseRatePercent === null ? "—" : `${Math.round(trend.ResponseRatePercent)}%`}</td>
              <td className="pr-3">{scheduled ? "—" : share(trend.Monitor)}</td>
              <td className="pr-3">{scheduled ? "—" : share(trend.Keyboard)}</td>
              <td>{scheduled ? "—" : share(trend.Mouse)}</td>
            </tr>;
          })}</tbody>
        </table>
      </CardContent></Card>
      {state.value.map(({ survey_id, opens_at, closes_at, quiet_from, quiet_until, defer_hours, cooldown_days, trend }) => {
        const scheduled = new Date(opens_at).getTime() > Date.now();
        const settings = [
          quiet_from !== undefined && quiet_until !== undefined && quiet_from !== quiet_until ? `quiet ${hour(quiet_from)}–${hour(quiet_until)}` : "",
          defer_hours ? `ask later waits ${defer_hours} h` : "",
          cooldown_days ? `${cooldown_days}-day cooldown` : "",
        ].filter(Boolean).join(" · ");
        return <Card key={survey_id}>
        <CardHeader><CardTitle>{scheduled ? "Survey scheduled for" : "Survey started"} {new Date(opens_at).toLocaleDateString()}</CardTitle>
          <CardDescription>{scheduled
            ? <>{trend.EligibleDevices} devices assigned · Closes {new Date(closes_at).toLocaleDateString()}</>
            : <>{trend.RespondedDevices} of {trend.EligibleDevices} devices responded · {trend.Nonrespondents} no response · Closes {new Date(closes_at).toLocaleDateString()}</>}
            {settings && <> · {settings}</>}</CardDescription>
        </CardHeader>{!scheduled && <CardContent className="grid gap-3 sm:grid-cols-3">
          {(["Monitor","Keyboard","Mouse"] as const).map(part => <section key={part} className="rounded-md border p-3 text-sm">
            <h3 className="font-semibold">{part}</h3>
            <p>{trend[part].Working} working · {trend[part].Intermittent} intermittent · {trend[part].NotWorking} not working</p>
            <p className="text-muted-foreground">{trend[part].NotPresent} not connected · {trend[part].NotSure} not sure</p>
          </section>)}
        </CardContent>}
      </Card>;
      })}
      </>}
  </div>;
}
