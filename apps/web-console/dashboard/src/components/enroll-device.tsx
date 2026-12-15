"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { adminRejectionFix } from "@/lib/admin-request";
import { isRecord } from "@/lib/use-console-data";

export function EnrollDevice({ csrf }: { csrf: string }) {
  return <Sheet>
    <SheetTrigger asChild><Button variant="outline" size="sm" aria-label="Enroll a device">
      <span className="sm:hidden">Enroll</span><span className="hidden sm:inline">Enroll a device</span>
    </Button></SheetTrigger>
    <SheetContent className="overflow-y-auto data-[side=right]:sm:max-w-md">
      <SheetHeader>
        <SheetTitle>Enroll a device</SheetTitle>
        <SheetDescription>Issue a one-use credential for one endpoint. It appears once. To enroll many machines without copying credentials, create an installer on the <Link className="underline underline-offset-4" href="/console/onboarding">Onboarding</Link> page.</SheetDescription>
      </SheetHeader>
      <EnrollmentForm csrf={csrf} />
    </SheetContent>
  </Sheet>;
}

type Result =
  | { kind: "error"; message: string }
  | { kind: "issued"; device: string; expires: string; credential: string };

function EnrollmentForm({ csrf }: { csrf: string }) {
  const [result, setResult] = useState<Result>();
  const [pending, setPending] = useState(false);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = event.currentTarget;
    const deviceId = new FormData(form).get("device_id");
    if (typeof deviceId !== "string") return;
    const controller = new AbortController();
    request.current = controller;
    setPending(true);
    setResult(undefined);
    try {
      const response = await fetch("/admin/bootstrap-tokens", {
        method: "POST", credentials: "same-origin", cache: "no-store", signal: controller.signal,
        headers: { Accept: "application/json", "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({ schema_version: "device-audit.bootstrap-token-request.v1", device_id: deviceId }),
      });
      const raw: unknown = await response.json().catch(() => undefined);
      if (!response.ok) {
        const message = response.status === 401 ? "Your session has ended. Sign in again." :
          adminRejectionFix(isRecord(raw) ? raw.reason : undefined) ?? (response.status === 403 ? "Sign in again as an administrator to issue a token." :
          response.status === 409 ? "This device ID is already enrolled or has an unused token." :
          `Token issuance failed (HTTP ${response.status}).`);
        if (!controller.signal.aborted) setResult({ kind: "error", message });
        return;
      }
      if (!isRecord(raw) || typeof raw.device_id !== "string" || typeof raw.expires_at !== "string") throw new Error("Malformed credential");
      if (controller.signal.aborted) return;
      setResult({ kind: "issued", device: raw.device_id, expires: raw.expires_at, credential: JSON.stringify(raw) });
      form.reset();
    } catch {
      if (!controller.signal.aborted) setResult({ kind: "error", message: `Token issuance could not be confirmed for ${deviceId}. If a retry reports an unused token, wait for it to expire.` });
    } finally {
      if (!controller.signal.aborted) setPending(false);
    }
  }

  const command = `endpoint-agent --enroll --state-dir <state-dir> --enrollment-origin ${typeof location === "undefined" ? "" : location.origin} < bootstrap.json`;
  return <>
    <form id="enroll-form" onSubmit={submit} className="flex flex-col gap-4 px-4">
      <div className="grid gap-2">
        <Label htmlFor="enroll-device-id">Device ID</Label>
        <Input id="enroll-device-id" name="device_id" required maxLength={128} pattern={"[A-Za-z0-9][A-Za-z0-9._\\-]*"} autoComplete="off" spellCheck={false} />
        <p className="text-xs text-muted-foreground">Letters, digits, dot, underscore and hyphen, up to 128 characters.</p>
      </div>
      <SheetFooter className="p-0">
        <Button type="submit" disabled={pending}>{pending ? "Issuing…" : "Issue enrollment token"}</Button>
      </SheetFooter>
    </form>
    {result && <div id="enroll-result" className="px-4 pb-6" role={result.kind === "error" ? "alert" : "status"} data-state={result.kind}>
      {result.kind === "error" ? <Alert variant="destructive"><AlertDescription>{result.message}</AlertDescription></Alert> :
        <Alert>
          <AlertTitle>Credential for {result.device}</AlertTitle>
          <AlertDescription className="grid gap-2">
            <span>Valid until {new Date(result.expires).toLocaleString()}. Save this as bootstrap.json on the endpoint.</span>
            <code className="rounded-md bg-muted p-2 font-mono text-xs break-all text-foreground">{result.credential}</code>
            <code className="rounded-md bg-muted p-2 font-mono text-xs break-all text-foreground">{command}</code>
            <Button type="button" variant="outline" size="sm" className="w-fit" onClick={() => void navigator.clipboard?.writeText(result.credential)}>Copy credential</Button>
          </AlertDescription>
        </Alert>}
    </div>}
  </>;
}
