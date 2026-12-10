"use client";

import Link from "next/link";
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
type Answer = { question: string; text: string; asOf: string; partial: boolean; evidencePath: string };

function readStatus(value: unknown) {
  return isRecord(value) && typeof value.enabled === "boolean" ? value.enabled : undefined;
}

export function FleetAssistant() {
  const { session, sessionExpired } = useConsoleWorkspace();
  const { state } = useConsoleData(api, readStatus);
  const [question, setQuestion] = useState("");
  const [device, setDevice] = useState("");
  const [answers, setAnswers] = useState<Answer[]>([]);
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  async function ask(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const prompt = question.trim();
    if (request.current || !prompt || state.kind !== "data" || !state.value) return;
    if (new TextEncoder().encode(prompt).length > 2000) {
      setError("That question is too long. Try a shorter question.");
      return;
    }
    const controller = new AbortController();
    request.current = controller;
    setError("");
    setPending(true);
    try {
      const response = await fetch(api, {
        method: "POST", credentials: "same-origin", cache: "no-store", signal: controller.signal,
        headers: { "Content-Type": "application/json", Accept: "application/json", "X-CSRF-Token": session.csrf_token },
        body: JSON.stringify({ question: prompt, ...(device.trim() ? { device_id: device.trim() } : {}) }),
      });
      if (response.status === 401) { sessionExpired(); return; }
      if (response.status === 404) { setError("That device wasn’t found. Copy its ID from Devices and try again."); return; }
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
      setAnswers(current => [...current.slice(-9), { question: prompt, text, asOf, partial, evidencePath }]);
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
        <CardDescription>Get plain-English answers about fleet health and reporting. For now, each question uses a fresh fleet overview or a selected device, not previous messages.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {state.kind === "loading" ? <p role="status">Checking whether the assistant is available…</p> :
          state.kind === "error" ? <p role="alert">Assistant settings couldn’t be loaded. Try Refresh.</p> :
          !state.value ? <p role="status">The assistant is turned off. Ask your Device Audit administrator to enable it.</p> :
          <>
            <p className="text-sm text-muted-foreground">Your question and aggregate fleet counts go to the configured AI provider, plus selected readings and any permitted lifecycle recommendation if you choose a device. Device IDs are only used for the console lookup. Don’t enter passwords, API keys, device identifiers, or other sensitive information. The assistant can’t change devices.</p>
            <div className="flex flex-wrap gap-2" aria-label="Suggested questions">
              {suggested.map(value => <Button key={value} variant="outline" size="sm" disabled={pending} onClick={() => setQuestion(value)}>{value}</Button>)}
            </div>
            <div className="space-y-3" aria-live="polite">
              {answers.map((answer, index) => <article key={index} className="space-y-2 rounded-lg border p-3 text-sm [overflow-wrap:anywhere]">
                <p className="font-medium">{answer.question}</p>
                <p className="whitespace-pre-wrap">{answer.text}</p>
                <p className="text-xs text-muted-foreground"><Link href={answer.evidencePath} className="underline">{answer.evidencePath === "/console/devices" ? "Check the device list" : "Open the device evidence"}</Link>
                  {" · Snapshot "}<time dateTime={answer.asOf}>{new Date(answer.asOf).toLocaleString()}</time>
                  {answer.partial ? " · Partial fleet coverage" : ""}</p>
              </article>)}
            </div>
            <form onSubmit={ask} className="grid gap-2">
              <Label htmlFor="assistant-device">Device ID (optional)</Label>
              <Input id="assistant-device" maxLength={128} value={device} onChange={e => setDevice(e.target.value)} disabled={pending} placeholder="Copy an ID from Devices to ask about it." />
              <Label htmlFor="fleet-question">Question</Label>
              <Textarea id="fleet-question" rows={3} maxLength={2000} required value={question} onChange={e => setQuestion(e.target.value)} disabled={pending} />
              <Button type="submit" disabled={pending || !question.trim()} className="justify-self-start">{pending ? "Checking fleet data…" : "Ask assistant"}</Button>
              {error && <p role="alert" className="text-sm text-destructive">{error}</p>}
            </form>
          </>}
      </CardContent>
    </Card>
  </div>;
}
