"use client";

import { useState, type FormEvent } from "react";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { DevicePicker, useDeviceChoices } from "@/components/device-picker";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { adminRequest } from "@/lib/admin-request";
import { formatCount, groupIDPattern } from "@/lib/format";
import { isRecord } from "@/lib/use-console-data";

// MoveToGroup puts devices in a lab or area, so fleet views, insights and
// budgets can be read per group. An empty group removes them from every group.
export function MoveToGroup() {
  return <Sheet>
    <SheetTrigger asChild><Button variant="outline" size="sm" aria-label="Move devices to a group">
      <span className="sm:hidden">Group</span><span className="hidden sm:inline">Move to group</span>
    </Button></SheetTrigger>
    <SheetContent className="overflow-y-auto data-[side=right]:sm:max-w-md">
      <SheetHeader>
        <SheetTitle>Move devices to a group</SheetTitle>
        <SheetDescription>A group is a lab or area, such as crie.lab-1. To place new devices automatically, set a group on their installer in Onboarding.</SheetDescription>
      </SheetHeader>
      <MoveForm />
    </SheetContent>
  </Sheet>;
}

function MoveForm() {
  const { session, sessionExpired, requestRefresh } = useConsoleWorkspace();
  const choices = useDeviceChoices();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState("");

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const data = new FormData(event.currentTarget);
    const devices = String(data.get("devices") ?? "").split(/[\s,]+/).filter(Boolean);
    const group = String(data.get("group_id") ?? "").trim();
    if (!devices.length || devices.length > 1000 || new Set(devices).size !== devices.length) {
      setMessage("Select 1 to 1,000 unique devices."); return;
    }
    setPending(true);
    setMessage("");
    const outcome = await adminRequest("/console/api/device-groups", "POST", session.csrf_token,
      { schema_version: "device-audit.device-group-assignment.v1", group_id: group, device_ids: devices }, sessionExpired,
      { 404: "One of these devices isn’t enrolled here. Check the IDs.", 409: "One of these devices is revoked. Remove it and retry." });
    setPending(false);
    if (!outcome.ok) { setMessage(outcome.message); return; }
    const raw = outcome.raw;
    const changed = isRecord(raw) && typeof raw.changed === "number" ? raw.changed : 0;
    const unchanged = isRecord(raw) && typeof raw.unchanged === "number" ? raw.unchanged : 0;
    const where = group ? `to ${group}` : "out of their groups";
    setMessage(`Moved ${formatCount(changed)} ${changed === 1 ? "device" : "devices"} ${where}.` +
      (unchanged ? ` ${formatCount(unchanged)} ${unchanged === 1 ? "was" : "were"} already there.` : ""));
    requestRefresh();
  }

  return <form className="grid gap-4 px-4 pb-4" onSubmit={submit}>
    <DevicePicker choices={choices} id="group-devices" label="Devices" max={1000} />
    <div className="grid gap-2">
      <Label htmlFor="group-id">Group</Label>
      <Input id="group-id" name="group_id" maxLength={128} pattern={groupIDPattern} placeholder="crie.lab-1"
        autoComplete="off" spellCheck={false} className="font-mono text-[13px]" />
      <p className="text-xs text-muted-foreground">Leave empty to remove the devices from their group.</p>
    </div>
    <Button type="submit" className="justify-self-start" disabled={pending}>{pending ? "Moving…" : "Move devices"}</Button>
    {message && <p role="status" className="text-sm">{message}</p>}
  </form>;
}
