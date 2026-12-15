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
type Lifecycle = { state: State; cleanupAfter?: string };
type Action = "retire" | "revoke" | "remove";

// Every action is permanent; each says when to use it and what it does.
const actions: Record<Action, { label: string; when: string; route: string; schema: string }> = {
  retire: { label: "Retire", route: "retirement", schema: "device-audit.device-lifecycle-request.v1",
    when: "Decommissioned or replaced. The controller stops accepting its reports and keeps its history." },
  revoke: { label: "Revoke", route: "revocation", schema: "device-audit.device-revocation-request.v1",
    when: "Lost, stolen or compromised. The controller refuses anything it sends from now on." },
  remove: { label: "Remove records", route: "removal", schema: "device-audit.device-lifecycle-request.v1",
    when: "Schedule its audit records for deletion under the retention schedule. Its history stays until then." },
};
const available: Record<State, Action[]> = { active: ["retire", "revoke"], revoked: ["remove"], retired: ["remove"], removed: [] };
const stateText: Record<State, string> = {
  active: "Active. The controller accepts its reports.",
  revoked: "Revoked. The controller refuses its reports.",
  retired: "Retired. The controller no longer accepts its reports.",
  removed: "Removed. Its audit records are scheduled for deletion.",
};
// The controller accepts an opaque ticket or incident reference, never free text.
const referencePattern = "[A-Za-z0-9][A-Za-z0-9._:\\-]{0,127}";

function parseLifecycle(raw: unknown): Lifecycle | undefined {
  if (!isRecord(raw) || typeof raw.state !== "string" || !(raw.state in available)) return;
  const cleanup = isRecord(raw.evidence_cleanup) && typeof raw.evidence_cleanup.complete_after === "string" ? raw.evidence_cleanup.complete_after : undefined;
  return { state: raw.state as State, cleanupAfter: cleanup };
}

// DeviceLifecycle lets an administrator retire, revoke or remove one enrolled
// device. It stays collapsed so the device page leads with its condition.
export function DeviceLifecycle({ deviceId }: { deviceId: string }) {
  const { session, sessionExpired, requestRefresh } = useConsoleWorkspace();
  const [lifecycle, setLifecycle] = useState<Lifecycle | "unavailable">();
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
        setLifecycle((response.ok && parseLifecycle(await response.json().catch(() => undefined))) || "unavailable");
      })
      .catch(() => { if (!controller.signal.aborted) setLifecycle("unavailable"); });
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
    {lifecycle === "unavailable"
      ? <p className="text-sm text-muted-foreground">Device actions need the controller’s database. Reload; if this persists, rerun infra/deploy/setup.sh to check it.</p>
      : <div className="grid gap-3">
        <p className="text-sm">{stateText[lifecycle.state]}{lifecycle.cleanupAfter && ` Deletion completes after ${new Date(lifecycle.cleanupAfter).toLocaleDateString()}.`}</p>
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
            <Button type="submit" size="sm" variant="destructive" disabled={busy}>{busy ? "Saving…" : `${actions[action].label} ${deviceId}`}</Button>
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
