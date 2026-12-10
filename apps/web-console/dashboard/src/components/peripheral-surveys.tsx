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
  trend: { EligibleDevices: number; RespondedDevices: number; Nonrespondents: number; ResponseRatePercent: number | null;
    Monitor: Breakdown; Keyboard: Breakdown; Mouse: Breakdown };
};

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
    if (!devices.length || devices.length > 100 || new Set(devices).size !== devices.length) {
      setMessage("Enter 1 to 100 unique device IDs."); return;
    }
    setPending(true);
    setStepUp(false);
    setMessage("");
    try {
      const r = await fetch(api, {
        method: "POST", cache: "no-store", credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": session.csrf_token, Accept: "application/json" },
        body: JSON.stringify({ devices, days }),
      });
      if (r.status === 401) { sessionExpired(); return; }
      if (r.status === 403) { setStepUp(true); setMessage("A recent administrator sign-in is required to start a survey."); return; }
      if (!r.ok) {
        setMessage(r.status === 422 ? "One or more devices aren’t active in this deployment." : "The survey couldn’t be created. Check the inputs and retry.");
        return;
      }
      setMessage("Survey opened. Endpoints with a desktop prompt enabled can answer at the next check.");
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
        <Button type="submit" className="justify-self-start" disabled={pending}>{pending ? "Opening…" : "Open survey"}</Button>
        {message && <p role="status" className="text-sm">{message}{stepUp && <> <a className="underline" href={signInTarget("/console/peripheral-surveys")}>Sign in again</a></>}</p>}
      </form>
    </CardContent></Card>
    {state.kind === "loading" ? <p role="status">Loading survey trends…</p> :
      state.kind === "error" ? <p role="alert">Couldn’t load surveys. Try Refresh.</p> :
      state.value.length === 0 ? <p>No surveys have been opened yet.</p> :
      state.value.map(({ survey_id, opens_at, closes_at, trend }) => <Card key={survey_id}>
        <CardHeader><CardTitle>Survey started {new Date(opens_at).toLocaleDateString()}</CardTitle>
          <CardDescription>{trend.RespondedDevices} of {trend.EligibleDevices} devices responded · {trend.Nonrespondents} no response · Closes {new Date(closes_at).toLocaleDateString()}</CardDescription>
        </CardHeader><CardContent className="grid gap-3 sm:grid-cols-3">
          {(["Monitor","Keyboard","Mouse"] as const).map(part => <section key={part} className="rounded-md border p-3 text-sm">
            <h3 className="font-semibold">{part}</h3>
            <p>{trend[part].Working} working · {trend[part].Intermittent} intermittent · {trend[part].NotWorking} not working</p>
            <p className="text-muted-foreground">{trend[part].NotPresent} not connected · {trend[part].NotSure} not sure</p>
          </section>)}
        </CardContent>
      </Card>)}
  </div>;
}
