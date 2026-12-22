"use client";

import { useEffect, useState, type FormEvent } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { DeviceDisclosure } from "@/components/views/device-ui";
import { adminRequest } from "@/lib/admin-request";
import { signInTarget } from "@/lib/console-routes";
import { isRecord } from "@/lib/use-console-data";

type State = "active" | "revoked" | "retired" | "removed";
type Lifecycle = { state: State; cleanupAfter?: string; cleanedAt?: string };
// Why the lifecycle could not be read: each has its own next step.
type Unreadable = "not-enrolled" | "no-storage" | "retry";
type Action = "retire" | "revoke" | "remove";

// Every action is permanent; each says when to use it and what it does.
const actions: Record<Action, { label: string; when: string; route: string; schema: string }> = {
  retire: { label: "Retire", route: "retirement", schema: "device-audit.device-lifecycle-request.v1",
    when: "Decommissioned or replaced. The controller stops accepting its reports and keeps its history." },
  revoke: { label: "Revoke", route: "revocation", schema: "device-audit.device-revocation-request.v1",
    when: "Lost, stolen or compromised. The controller refuses anything it sends from now on." },
  remove: { label: "Remove records", route: "removal", schema: "device-audit.device-lifecycle-request.v1",
    when: "Schedule its audit evidence for deletion under the retention schedule. Its lifecycle record stays." },
};
const available: Record<State, Action[]> = { active: ["retire", "revoke"], revoked: ["retire", "remove"], retired: ["remove"], removed: [] };
const stateText: Record<State, string> = {
  active: "Active. The controller accepts its reports.",
  revoked: "Revoked. The controller refuses its reports.",
  retired: "Retired. The controller no longer accepts its reports.",
  removed: "Removed.",
};
// The controller accepts an opaque ticket or incident reference, never free text.
const referencePattern = "[A-Za-z0-9][A-Za-z0-9._:\\-]{0,127}";

function parseLifecycle(raw: unknown): Lifecycle | undefined {
  if (!isRecord(raw) || typeof raw.state !== "string" || !(raw.state in available)) return;
  const cleanup = isRecord(raw.evidence_cleanup) ? raw.evidence_cleanup : {};
  return { state: raw.state as State,
    cleanupAfter: typeof cleanup.complete_after === "string" ? cleanup.complete_after : undefined,
    cleanedAt: typeof cleanup.completed_at === "string" ? cleanup.completed_at : undefined };
}

function cleanupText(lifecycle: Lifecycle) {
  if (lifecycle.cleanedAt) return ` Its audit evidence was deleted on ${new Date(lifecycle.cleanedAt).toLocaleDateString()}.`;
  if (lifecycle.cleanupAfter) return ` Its audit evidence is deleted under the retention schedule, no earlier than ${new Date(lifecycle.cleanupAfter).toLocaleDateString()}.`;
  return "";
}

// DeviceLifecycle lets an administrator retire, revoke or remove one enrolled
// device. It stays collapsed so the device page leads with its condition.
export function DeviceLifecycle({ deviceId, deviceName }: { deviceId: string; deviceName?: string }) {
  const { session, sessionExpired, requestRefresh } = useConsoleWorkspace();
  const [lifecycle, setLifecycle] = useState<Lifecycle | Unreadable>();
  const [reload, setReload] = useState(0);
  const [action, setAction] = useState<Action>();
  const [reference, setReference] = useState("");
  const [problem, setProblem] = useState<string>();
  const [busy, setBusy] = useState(false);
  const base = `/console/api/devices/${encodeURIComponent(deviceId)}`;
  const admin = session.role === "admin";

  useEffect(() => {
    if (!admin) return;
    const controller = new AbortController();
    fetch(`${base}/lifecycle-history`, { cache: "no-store", credentials: "same-origin", headers: { Accept: "application/json" }, signal: controller.signal })
      .then(async (response) => {
        if (response.status === 401) sessionExpired();
        if (response.ok) return setLifecycle(parseLifecycle(await response.json().catch(() => undefined)) ?? "retry");
        // The controller names a device it does not know; any other 404 means
        // it has no lifecycle routes, which only its PostgreSQL storage adds.
        if (response.status === 404) return setLifecycle((await response.text()).includes("enrolled device not found") ? "not-enrolled" : "no-storage");
        setLifecycle("retry");
      })
      .catch(() => { if (!controller.signal.aborted) setLifecycle("retry"); });
    return () => controller.abort();
  }, [admin, base, reload, sessionExpired]);

  if (!admin || lifecycle === undefined) return null;

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!action) return;
    setBusy(true);
    setProblem(undefined);
    const spec = actions[action];
    const outcome = await adminRequest(`${base}/${spec.route}`, "POST", session.csrf_token,
      { schema_version: spec.schema, device_id: deviceId, reason_reference: reference.trim() }, sessionExpired, {
        400: "Use a ticket or incident reference: letters, digits and . _ : - only, up to 128 characters.",
        404: "The controller has no enrolled device with this ID. Reload the page.",
        409: "This device's current state does not allow that action. Reload to see its state.",
        503: "The controller could not confirm the change. Submit it again: a repeat returns the original record if it was saved.",
      });
    setBusy(false);
    if (!outcome.ok) {
      setProblem(outcome.message);
      return;
    }
    setAction(undefined);
    setReference("");
    setReload((n) => n + 1);
    requestRefresh();
  }

  return <DeviceDisclosure label="Manage device">
    {lifecycle === "not-enrolled" ? <p className="text-sm text-muted-foreground">This controller has no enrollment for this device, so there is nothing to retire or revoke.</p>
      : lifecycle === "no-storage" ? <p className="text-sm text-muted-foreground">Device actions need the controller’s PostgreSQL storage, which this controller runs without.</p>
      : lifecycle === "retry" ? <p className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">The controller did not return this device’s lifecycle.
        <Button type="button" size="sm" variant="outline" onClick={() => setReload((n) => n + 1)}>Try again</Button></p>
      : <div className="grid gap-3">
        <p className="text-sm">{stateText[lifecycle.state]}{cleanupText(lifecycle)}</p>
        {available[lifecycle.state].length > 0 && <div className="flex flex-wrap gap-2">
          {available[lifecycle.state].map((name) => <Button key={name} type="button" size="sm" variant={action === name ? "default" : "outline"}
            onClick={() => { setAction(name); setProblem(undefined); }}>{actions[name].label}</Button>)}
        </div>}
        {action && <form onSubmit={(event) => void submit(event)} className="grid max-w-xl gap-2">
          <p className="text-sm text-muted-foreground">{actions[action].when} This cannot be undone.</p>
          <Label htmlFor="lifecycle-reference">Ticket or incident reference</Label>
          <Input id="lifecycle-reference" required pattern={referencePattern} maxLength={128} placeholder="INC-1234"
            value={reference} onChange={(event) => setReference(event.target.value)} />
          <div className="flex flex-wrap gap-2">
            <Button type="submit" size="sm" variant="destructive" disabled={busy}>{busy ? "Saving…" : deviceName ? `${actions[action].label} ${deviceName} (${deviceId})` : `${actions[action].label} ${deviceId}`}</Button>
            <Button type="button" size="sm" variant="ghost" onClick={() => setAction(undefined)}>Cancel</Button>
          </div>
        </form>}
        {problem && <Alert role="alert" variant="destructive"><AlertDescription className="grid gap-2">
          <span>{problem}</span>
          {problem.includes("Sign in again") && <Button asChild variant="outline" size="sm" className="w-fit">
            <a href={signInTarget(location.pathname)}>Sign in again</a>
          </Button>}
        </AlertDescription></Alert>}
      </div>}
  </DeviceDisclosure>;
}
