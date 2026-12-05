"use client";

import Link from "next/link";
import { useId, type FormEvent, type ReactNode } from "react";
import { useRouter } from "next/navigation";
import { ChevronDown } from "lucide-react";
import { cn } from "cn";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { StatusText, toneOf, type Tone } from "@/components/status-text";

export type Sensor = {
  Name: string;
  Value: string;
  Unit: string;
  Explanation: string;
  Measured: boolean;
};

export type TimeWindow = {
  From: string;
  To: string;
  Presets: { Label: string; URL: string }[] | null;
};

// dashboard-01 page body: section cards carry their own inset; every other child gets the same margin.
export function Page({ children }: { children: ReactNode }) {
  return <div className="flex flex-col gap-4 py-4 md:gap-6 md:py-6 [&>*:not([data-slot=section-cards])]:mx-4 [&>*:not([data-slot=section-cards])]:w-auto lg:[&>*:not([data-slot=section-cards])]:mx-6">{children}</div>;
}

// Server timestamps are RFC 3339 UTC; tables show them as "2026-12-05 09:31:17".
export function utc(value: string) {
  return value.replace("T", " ").replace(/Z$/, "");
}

// Whole seconds between two RFC 3339 instants, or undefined when unparseable or in the future.
export function secondsBetween(later: string, earlier: string) {
  const seconds = (Date.parse(later) - Date.parse(earlier)) / 1000;
  return Number.isFinite(seconds) && seconds >= 0 ? seconds : undefined;
}

export function unitSymbol(unit: string) {
  switch (unit) {
    case "percent": return "%";
    case "celsius": return "°C";
    case "milliseconds": return " ms";
    default: return unit ? ` ${unit}` : "";
  }
}

export function measuredValue(sensor: Sensor | undefined) {
  if (!sensor?.Measured || !sensor.Value.trim()) return undefined;
  const value = Number(sensor.Value);
  return Number.isFinite(value) ? value : undefined;
}

const stateTone: Record<string, Tone> = { live: "good", unknown: "idle", "no-sample": "idle", info: "idle", cancel_requested: "warn" };

export function DeviceStatus({ state, children, className = "" }: {
  state: string;
  children: ReactNode;
  className?: string;
}) {
  return <StatusText state={state} tone={stateTone[state] ?? toneOf(state)} className={cn("device-status", className)}>{children}</StatusText>;
}

export function Warning({ children }: { children: ReactNode }) {
  return <Alert role="status" className="state-warning"><AlertDescription>{children}</AlertDescription></Alert>;
}

export function DeviceEmpty({ title, children, role, href, link }: {
  title: string;
  children?: ReactNode;
  role?: "status" | "alert";
  href?: string;
  link?: string;
}) {
  return <Card role={role} className="empty-state max-w-2xl">
    <CardHeader>
      <CardTitle><h2>{title}</h2></CardTitle>
      {children && <CardDescription>{children}</CardDescription>}
    </CardHeader>
    {href && link && <CardFooter className="pb-(--card-spacing)!">
      <Button asChild size="sm" variant="outline"><Link href={href}>{link}</Link></Button>
    </CardFooter>}
  </Card>;
}

export function DeviceNotFound() {
  return <DeviceEmpty title="Device not found" href="/console/devices" link="Open enrolled devices">
    No enrolled device has this ID in the configured deployment.
  </DeviceEmpty>;
}

export function DeviceDisclosure({ label, children }: { label: string; children: ReactNode }) {
  return <Collapsible>
    <CollapsibleTrigger asChild>
      <Button type="button" variant="ghost" size="sm" className="group w-full justify-between text-left">
        {label}<ChevronDown aria-hidden="true" className="transition-transform group-data-[state=open]:rotate-180" />
      </Button>
    </CollapsibleTrigger>
    <CollapsibleContent className="grid gap-3 pt-2">{children}</CollapsibleContent>
  </Collapsible>;
}

export function Fact({ label, children, className, valueClass }: {
  label: ReactNode;
  children: ReactNode;
  className?: string;
  valueClass?: string;
}) {
  return <div className={cn("min-w-0", className)}>
    <dt className="text-xs text-muted-foreground">{label}</dt>
    <dd className={cn("font-medium break-words", valueClass)}>{children}</dd>
  </div>;
}

export function FactGrid({ children, className, ...rest }: { children: ReactNode; className?: string; "aria-label"?: string }) {
  return <dl className={cn("grid grid-cols-2 gap-x-6 gap-y-3 text-sm @xl/main:grid-cols-4", className)} {...rest}>{children}</dl>;
}

// Sensor readings as a dense grid, one cell per sensor. The explanation of an
// unmeasured sensor stays on the same row as its "Unknown" value.
export function SensorList({ sensors, className }: { sensors: Sensor[] | null; className?: string }) {
  return <FactGrid className={cn("sensor-list", className)}>
    {(sensors ?? []).map((sensor) => <Fact key={sensor.Name} label={sensor.Name} valueClass="tabular-nums">
      {sensor.Measured
        ? <><span className="sensor-value">{sensor.Value}</span><span className="sensor-unit">{unitSymbol(sensor.Unit)}</span></>
        : <span className="font-normal text-muted-foreground" title={sensor.Explanation}><span className="sensor-value">Unknown</span><span className="sr-only">. {sensor.Explanation}</span></span>}
    </Fact>)}
  </FactGrid>;
}

export function WindowPicker({ window, label, action }: { window: TimeWindow; label: string; action: string }) {
  const router = useRouter();
  const id = useId();
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const filter = new URLSearchParams({ from: String(form.get("from")), to: String(form.get("to")) });
    router.push(`${action}?${filter}`);
  }

  return <div className="flex flex-wrap items-end justify-between gap-3">
    <form key={`${window.From}/${window.To}`} method="get" action={action} className="flex flex-wrap items-end gap-3" onSubmit={submit}>
      <div className="grid gap-1.5">
        <Label htmlFor={`${id}-from`}>From (RFC 3339)</Label>
        <Input id={`${id}-from`} name="from" defaultValue={window.From} required className="w-56" />
      </div>
      <div className="grid gap-1.5">
        <Label htmlFor={`${id}-to`}>To (RFC 3339)</Label>
        <Input id={`${id}-to`} name="to" defaultValue={window.To} required className="w-56" />
      </div>
      <Button type="submit" variant="outline">Show window</Button>
    </form>
    <nav aria-label={label} className="flex flex-wrap gap-2">
      {(window.Presets ?? []).map((preset) => <Button key={preset.URL} asChild size="sm" variant="outline">
        <Link href={preset.URL}>{preset.Label}</Link>
      </Button>)}
    </nav>
  </div>;
}

export function NextPage({ href }: { href?: string }) {
  return href ? <div className="flex justify-end">
    <Button asChild variant="outline" size="sm"><Link href={href}>Next page <span aria-hidden="true">→</span></Link></Button>
  </div> : null;
}
