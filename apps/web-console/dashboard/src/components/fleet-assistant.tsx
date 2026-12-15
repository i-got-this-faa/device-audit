"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { isRecord, useConsoleData } from "@/lib/use-console-data";

const api = "/console/api/assistant";
const suggested = ["What needs attention today?", "How many devices are offline?", "What is missing from this overview?"];
const deviceSuggested = ["Why should this device be repaired?", "What should I do next with this device?", "What evidence is missing for this device?"];
const deviceIdPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
type Source = { label: string; path: string; kind: "observed" | "estimate"; asOf?: string };
type Answer = { question: string; text: string; asOf: string; partial: boolean; evidencePath: string; device: string; sources: Source[]; missing: string[] };

function readSources(value: unknown, evidencePath: string): Source[] {
  if (!Array.isArray(value)) return [];
  return value.slice(0, 5).flatMap((entry): Source[] => {
    if (!isRecord(entry) || typeof entry.label !== "string" || typeof entry.path !== "string") return [];
    if (entry.kind !== "observed" && entry.kind !== "estimate") return [];
    const kind: Source["kind"] = entry.kind;
    const asOf = typeof entry.as_of === "string" && Number.isFinite(Date.parse(entry.as_of)) ? entry.as_of : undefined;
    const source: Source = { label: entry.label, path: entry.path, kind, asOf };
    if (evidencePath === "/console/devices") return entry.path === "/console/insights" || entry.path === "/console/peripheral-surveys" ? [source] : [];
    if (!entry.path.startsWith(evidencePath + "/")) return [];
    const suffix = entry.path.slice(evidencePath.length + 1);
    return suffix === "diagnostics" || suffix === "predictions" || suffix === "lifecycle" || /^history\?from=[0-9A-FT:.%+Z-]+&to=[0-9A-FT:.%+Z-]+$/.test(suffix) ? [source] : [];
  });
}

function readMissing(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((entry): entry is string => typeof entry === "string" && entry.length > 0 && entry.length <= 200).slice(0, 12);
}

function readStatus(value: unknown) {
  return isRecord(value) && typeof value.enabled === "boolean" ? value.enabled : undefined;
}

export function FleetAssistant() {
  const { session, sessionExpired } = useConsoleWorkspace();
  const { state } = useConsoleData(api, readStatus);
  const params = useSearchParams();
  const [question, setQuestion] = useState("");
  const [device, setDevice] = useState(() => {
    const requested = params.get("device") ?? "";
    return deviceIdPattern.test(requested) ? requested : "";
  });
  const [answers, setAnswers] = useState<Answer[]>([]);
  const [error, setError] = useState("");
  const [errorField, setErrorField] = useState<"question" | "device">();
  const [pending, setPending] = useState(false);
  const [useContext, setUseContext] = useState(true);
  const [includeReliability, setIncludeReliability] = useState(false);
  const [includeSurveys, setIncludeSurveys] = useState(false);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  function editQuestion(value: string) {
    setQuestion(value);
    if (errorField === "question") { setError(""); setErrorField(undefined); }
  }

  function editDevice(value: string) {
    setDevice(value);
    if (errorField === "device") { setError(""); setErrorField(undefined); }
  }

  async function ask(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const prompt = question.trim();
    if (request.current || !prompt || state.kind !== "data" || !state.value) return;
    if (new TextEncoder().encode(prompt).length > 2000) {
      setError("That question is too long. Try a shorter question.");
      setErrorField("question");
      return;
    }
    const selectedDevice = device.trim();
    const prior = answers.at(-1);
    const previous = useContext && prior?.device === selectedDevice ? prior.question : undefined;
    const controller = new AbortController();
    request.current = controller;
    setError("");
    setErrorField(undefined);
    setPending(true);
    try {
      const response = await fetch(api, {
        method: "POST", credentials: "same-origin", cache: "no-store", signal: controller.signal,
        headers: { "Content-Type": "application/json", Accept: "application/json", "X-CSRF-Token": session.csrf_token },
        body: JSON.stringify({ question: prompt, device_id: selectedDevice || undefined, previous_question: previous, include_reliability: !selectedDevice && includeReliability || undefined, include_surveys: !selectedDevice && session.role === "admin" && includeSurveys || undefined }),
      });
      if (response.status === 401) { sessionExpired(); return; }
      if (response.status === 404) { setError("That device wasn’t found. Copy its ID from Devices and try again."); setErrorField("device"); return; }
      if (response.status === 429) { setError("The assistant is busy. Try again in a moment."); return; }
      if (!response.ok) { setError("The assistant couldn’t answer. Try again or open Devices directly."); return; }
      const body: unknown = await response.json();
      if (!isRecord(body) || typeof body.text !== "string" || typeof body.evidence_as_of !== "string" ||
          typeof body.evidence_partial !== "boolean" || typeof body.evidence_path !== "string" || !/^\/console\/devices(?:\/[A-Za-z0-9][A-Za-z0-9.%:_-]{0,380})?$/.test(body.evidence_path) || !Number.isFinite(Date.parse(body.evidence_as_of))) {
        setError("No usable answer came back. Open Devices to view the source.");
        return;
      }
      if (controller.signal.aborted) return;
      const { text, evidence_as_of: asOf, evidence_partial: partial, evidence_path: evidencePath } = body;
      setAnswers(current => [...current.slice(-9), { question: prompt, text, asOf, partial, evidencePath, device: selectedDevice, sources: readSources(body.sources, evidencePath), missing: readMissing(body.missing) }]);
      setQuestion("");
    } catch {
      if (!controller.signal.aborted) setError("The assistant couldn’t connect. Try again.");
    } finally {
      if (request.current === controller) {
        request.current = null;
        if (!controller.signal.aborted) setPending(false);
      }
    }
  }

  return <div className="mx-auto w-full max-w-3xl min-w-0 p-4 md:p-6">
    <Card>
      <CardHeader>
        <CardTitle>Ask about your fleet</CardTitle>
        <CardDescription>Get plain-English answers about fleet health, or select a device to ask about its readings, inventory and diagnostics.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {state.kind === "loading" ? <p role="status">Checking whether the assistant is available…</p> :
          state.kind === "error" ? <p role="alert">Assistant settings couldn’t be loaded. Try Refresh.</p> :
          !state.value ? <div role="status" className="space-y-2 text-sm">
            <p>The assistant is turned off. Ask your Device Audit administrator to enable it.</p>
            {session.role === "admin" && <p className="text-muted-foreground">Before enabling it, review what is sent to the AI provider: each question, aggregate fleet counts and, for a selected device, bounded reading, inventory, diagnostic and fault summaries. Administrators also send the lifecycle recommendation and its entered cost estimates. Reliability and survey trends are sent only when someone opts in. Device IDs, raw logs and the API key are never sent. The key stays on the controller; see the deployment guide’s “Optional fleet assistant” section.</p>}
          </div> :
          <>
            <p className="text-sm text-muted-foreground">Your question and aggregate fleet counts go to the AI provider. For a selected device, the provider also receives bounded sensor, inventory and diagnostic summaries and any permitted lifecycle recommendation and entered cost estimates. Reliability and survey trends are sent only if you tick their boxes. Only the previous question is sent for follow-ups, and only in the same scope. Device IDs stay in the console lookup. Don’t enter passwords, API keys, device identifiers, or other sensitive information. The assistant can’t change devices, start diagnostics or buy parts.</p>
            <div className="flex flex-wrap gap-2" aria-label="Suggested questions">
              {(device.trim() ? deviceSuggested : suggested).map(value => <Button key={value} variant="outline" size="sm" disabled={pending} onClick={() => editQuestion(value)}>{value}</Button>)}
            </div>
            <div className="space-y-3" aria-live="polite">
              {answers.map((answer, index) => <article key={index} className="space-y-2 rounded-lg border p-3 text-sm [overflow-wrap:anywhere]">
                <p className="font-medium">{answer.question}</p>
                <p className="whitespace-pre-wrap">{answer.text}</p>
                {answer.missing.length > 0 && <div className="text-xs">
                  <p className="font-medium">Missing or limited evidence</p>
                  <ul className="list-disc pl-4 text-muted-foreground">{answer.missing.map(gap => <li key={gap}>{gap}</li>)}</ul>
                </div>}
                <p className="text-xs text-muted-foreground"><Link href={answer.evidencePath} className="underline">{answer.evidencePath === "/console/devices" ? "Check the device list" : "Open the device evidence"}</Link>
                  {" · Snapshot "}<time dateTime={answer.asOf}>{new Date(answer.asOf).toLocaleString()}</time>
                  {answer.partial ? " · Partial evidence" : ""}</p>
                {answer.sources.length > 0 && <ul className="flex flex-wrap gap-x-3 gap-y-1 text-xs" aria-label="More evidence">
                  {answer.sources.map(source => <li key={source.path}><Link href={source.path} className="underline">{source.label}</Link>
                    <span className="text-muted-foreground">{source.kind === "estimate" ? " (estimate" : " (observed"}{source.asOf ? <>, as of <time dateTime={source.asOf}>{new Date(source.asOf).toLocaleString()}</time></> : ""})</span></li>)}
                </ul>}
              </article>)}
            </div>
            <form onSubmit={ask} className="grid gap-2">
              <Label htmlFor="assistant-device">Device ID (optional)</Label>
              <Input id="assistant-device" maxLength={128} value={device} onChange={e => editDevice(e.target.value)} disabled={pending} placeholder="Copy an ID from Devices to ask about it." />
              <Label htmlFor="fleet-question">Question</Label>
              <Textarea id="fleet-question" rows={3} maxLength={2000} required value={question} onChange={e => editQuestion(e.target.value)} disabled={pending} />
              <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={useContext} onChange={e => setUseContext(e.target.checked)} disabled={pending} /> Use my previous question for follow-ups</label>
              {!device.trim() && <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={includeReliability} onChange={e => setIncludeReliability(e.target.checked)} disabled={pending} /> Include the fleet reliability report</label>}
              {!device.trim() && session.role === "admin" && <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={includeSurveys} onChange={e => setIncludeSurveys(e.target.checked)} disabled={pending} /> Send recent aggregate peripheral survey trends to the provider</label>}
              <Button type="submit" disabled={pending || !question.trim()} className="justify-self-start">{pending ? "Checking fleet data…" : "Ask assistant"}</Button>
              {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
            </form>
          </>}
      </CardContent>
    </Card>
  </div>;
}
