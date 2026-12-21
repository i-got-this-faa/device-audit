"use client";

import Link from "next/link";
import { useId, useState, type FormEvent } from "react";
import { Pencil } from "lucide-react";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetClose, SheetContent, SheetDescription, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { adminRequest } from "@/lib/admin-request";
import { signInTarget } from "@/lib/console-routes";
import { isRecord } from "@/lib/record";

type Device = { id: string; name?: string };

// DeviceLink leads with the memorable name and keeps the permanent ID visible
// beneath it, so a row can still be matched against logs and tickets.
export function DeviceLink({ id, name, href }: Device & { href: string }) {
  return <span className="inline-flex min-w-0 items-center gap-1">
    <span className="grid min-w-0">
      <Link className="device-id max-w-64 truncate font-mono text-[13px] font-medium hover:underline"
        href={href} title={name ? name + " · " + id : id}>{name || id}</Link>
      {name && <span className="max-w-64 truncate font-mono text-[11px] text-muted-foreground">{id}</span>}
    </span>
    <RenameDevice id={id} name={name} compact />
  </span>;
}

const namePattern = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;

// nameProblem names the first rule a draft breaks, so the hint says what to fix.
function nameProblem(draft: string) {
  if (!draft || namePattern.test(draft)) return undefined;
  if (draft.length > 64) return "Use at most 64 characters.";
  if (/[^a-z0-9-]/.test(draft)) return "Use only lowercase letters, numbers and hyphens.";
  return "Start and end with a letter or number.";
}

// normalizeName lowercases typed or pasted text and turns spaces and
// underscores into hyphens, the only separator names allow.
function normalizeName(value: string) {
  return value.toLowerCase().replace(/^\s+/, "").replace(/[\s_]+/g, "-");
}

export function RenameDevice({ id, name = "", compact }: Device & { compact?: boolean }) {
  const { session, sessionExpired, requestRefresh } = useConsoleWorkspace();
  const [open, setOpen] = useState(false);
  const [draft, setDraft] = useState(name);
  const [pending, setPending] = useState(false);
  const [problem, setProblem] = useState<{ message: string; status?: number }>();
  const [saved, setSaved] = useState("");
  const field = useId();
  if (session.role !== "admin") return null;
  const valid = namePattern.test(draft);
  const invalid = nameProblem(draft);
  const action = name ? "Rename device" : "Set device name";
  const target = name ? "Rename device " + name : "Set device name for " + id;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!valid || pending || draft === name) return;
    setProblem(undefined);
    setPending(true);
    const result = await adminRequest("/console/api/devices/" + encodeURIComponent(id) + "/name", "PUT", session.csrf_token,
      { schema_version: "device-audit.device-name-update.v1", name: draft }, sessionExpired,
      { 400: "The controller refused this name. Use 1 to 64 lowercase letters, numbers and inner hyphens.",
        404: "This device is no longer enrolled. Refresh the device list.", 409: "Another device already uses this name. Choose a different one." });
    setPending(false);
    if (!result.ok) { setProblem(result); return; }
    if (!isRecord(result.raw) || result.raw.device_id !== id || result.raw.name !== draft) {
      setProblem({ message: "Couldn’t confirm the saved name. Refresh the device list to check." });
      return;
    }
    setSaved("Renamed to " + draft + ".");
    setOpen(false);
    requestRefresh();
  }

  // A close request while saving is ignored, so a refusal is never lost.
  return <><Sheet open={open} onOpenChange={(next) => {
    if (pending && !next) return;
    if (next) { setDraft(name); setProblem(undefined); setSaved(""); }
    setOpen(next);
  }}>
    <SheetTrigger asChild>
      <Button type="button" variant={compact ? "ghost" : "outline"} size={compact ? "icon-xs" : "sm"}
        title={action} disabled={pending} aria-label={compact ? target : action}>
        <Pencil aria-hidden="true" className="size-3.5 text-muted-foreground" />
        {!compact && <span className="hidden sm:inline">{name ? "Rename" : "Set name"}</span>}
      </Button>
    </SheetTrigger>
    <SheetContent className="overflow-y-auto data-[side=right]:w-full data-[side=right]:sm:max-w-md">
      <SheetHeader>
        <SheetTitle>{action}</SheetTitle>
        <SheetDescription>Update the name shown in device lists. The device ID and history stay the same.</SheetDescription>
      </SheetHeader>
      <form onSubmit={submit} className="grid min-w-0 gap-5 px-4 pb-4">
        <div className="grid min-w-0 gap-1 border-b pb-4">
          <span className="text-xs text-muted-foreground">Device ID</span>
          <code className="text-[13px] break-all">{id}</code>
        </div>
        <div className="grid gap-2">
          <div className="flex items-baseline justify-between">
            <Label htmlFor={field}>Device name</Label>
            <span className="text-xs text-muted-foreground tabular-nums">{draft.length} / 64</span>
          </div>
          <Input id={field} name="name" required maxLength={64} value={draft} placeholder="lab-a-014"
            autoComplete="off" autoCapitalize="none" spellCheck={false} readOnly={pending} className="font-mono"
            aria-describedby={field + "-hint" + (problem ? " " + field + "-problem" : "")} aria-invalid={!!invalid}
            onChange={(event) => { setDraft(normalizeName(event.target.value)); setProblem(undefined); }} />
          <p id={field + "-hint"} className={invalid ? "text-sm text-destructive" : "text-xs text-muted-foreground"}>
            {invalid ?? "Lowercase letters and numbers, with hyphens between them. Must be unique."}
          </p>
          {problem && <p id={field + "-problem"} role="alert" className="text-sm text-destructive">{problem.message}</p>}
          {problem?.status === 403 && <a href={signInTarget(location.pathname)} className="w-fit text-sm underline underline-offset-4">Sign in again</a>}
        </div>
        <div className="flex items-center gap-2">
          <Button type="submit" disabled={!valid || draft === name || pending}>{pending ? "Saving…" : "Save name"}</Button>
          <SheetClose asChild><Button type="button" variant="outline" disabled={pending}>Cancel</Button></SheetClose>
        </div>
      </form>
    </SheetContent>
  </Sheet>
  <span role="status" className="sr-only">{saved}</span></>;
}
