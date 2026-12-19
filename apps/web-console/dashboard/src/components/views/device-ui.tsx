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
  // Readable value with its unit, such as "1.5 MB/s"; set for byte rates.
  Display?: string;
  Missing?: string;
};

// A metric the sample does not carry, or that does not apply to this
// hardware, tells the admin nothing; a denied or failed reading does.
export function isIrrelevantSensor(sensor: Sensor | undefined) {
  return !sensor || sensor.Missing === "unreported" || sensor.Missing === "not_applicable";
}

export type TimeWindow = {
  From: string;
  To: string;
  Presets: { Label: string; URL: string }[] | null;
};

// dashboard-01 page body: section cards carry their own inset; every other child gets the same margin.
export function Page({ children }: { children: ReactNode }) {
  return <div className="flex flex-col gap-4 py-4 md:gap-5 md:py-5 [&>*:not([data-slot=section-cards])]:mx-4 [&>*:not([data-slot=section-cards])]:w-auto lg:[&>*:not([data-slot=section-cards])]:mx-6">{children}</div>;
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
    case "bytes_per_second": return " B/s";
    default: return unit ? ` ${unit}` : "";
  }
}

// The unit shown after sensorDisplayValue; a server Display already carries it.
export function sensorUnit(sensor: Sensor) {
  return sensor.Display ? "" : unitSymbol(sensor.Unit);
}

export function measuredValue(sensor: Sensor | undefined) {
  if (!sensor?.Measured || !sensor.Value.trim()) return undefined;
  const value = Number(sensor.Value);
  return Number.isFinite(value) ? value : undefined;
}

const compactPercent = new Intl.NumberFormat("en-US", {
  maximumFractionDigits: 2,
  useGrouping: false,
});

// Round only at render time. Thresholds, utilization bars and history
// evidence still use the measured value from the controller.
export function sensorDisplayValue(sensor: Sensor) {
  if (sensor.Display && sensor.Measured) return sensor.Display;
  const numeric = measuredValue(sensor);
  return sensor.Unit === "percent" && numeric !== undefined
    ? compactPercent.format(numeric === 0 ? 0 : numeric)
    : sensor.Value;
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
  return <div className={cn("flex min-w-0 flex-wrap items-baseline justify-between gap-x-4 gap-y-0.5 border-b border-border/50 py-1.5 last:border-b-0", className)}>
    <dt className="shrink-0 text-xs text-muted-foreground">{label}</dt>
    <dd className={cn("min-w-0 text-right font-medium break-words", valueClass)}>{children}</dd>
  </div>;
}

export function FactGrid({ children, className, ...rest }: { children: ReactNode; className?: string; "aria-label"?: string }) {
  return <dl className={cn("grid grid-cols-1 gap-x-8 text-sm @xl/main:grid-cols-2", className)} {...rest}>{children}</dl>;
}

// Sensor readings as compact single-line rows: label on the left, fixed-position
// utilization bar + fixed-width right-aligned value (or Unknown + reason) on the right.
export function SensorList({ sensors, className }: { sensors: Sensor[] | null; className?: string }) {
  return <dl className={cn("sensor-list grid grid-cols-1 gap-x-8 @2xl/main:grid-cols-2", className)}>
    {(sensors ?? []).map((sensor) => {
      const numeric = sensor.Measured && sensor.Unit === "percent" ? measuredValue(sensor) : undefined;
      const clamped = numeric === undefined ? undefined : Math.max(0, Math.min(100, numeric));
      const utilizationScale = !/battery/i.test(sensor.Name);
      const barTone = clamped === undefined
        ? ""
        : utilizationScale && clamped >= 90
          ? "bg-status-bad"
          : utilizationScale && clamped >= 75
            ? "bg-status-warn"
            : "bg-chart-1";
      return (
        <div key={sensor.Name} className="flex min-w-0 flex-wrap items-baseline justify-between gap-x-3 gap-y-1 border-b border-border/60 py-2 text-sm last:border-b-0">
          <dt className="min-w-0 text-xs font-medium break-words text-muted-foreground">{sensor.Name}</dt>
          <dd className="ml-auto flex min-w-0 items-center justify-end gap-2.5 tabular-nums">
            {sensor.Measured ? (
              <>
                {clamped !== undefined && (
                  <span className="hidden h-1.5 w-20 shrink-0 overflow-hidden rounded-full bg-muted sm:inline-block" aria-hidden="true">
                    <span className={cn("block h-full rounded-full", barTone)} style={{ width: `${clamped}%` }} />
                  </span>
                )}
                <span className={cn("min-w-0 text-right font-mono text-[13px] font-semibold [overflow-wrap:anywhere]", clamped !== undefined && "min-w-[7ch] whitespace-nowrap")}>
                  <span className="sensor-value" title={sensor.Value}>{sensorDisplayValue(sensor)}</span>
                  <span className="sensor-unit text-xs font-normal text-muted-foreground">{sensorUnit(sensor)}</span>
                </span>
              </>
            ) : (
              <span className="text-right text-xs [overflow-wrap:anywhere] text-muted-foreground" title={sensor.Explanation}>
                <span className="sensor-value font-medium">Unknown</span>
                {sensor.Explanation && <span className="text-muted-foreground/80"> · {sensor.Explanation}</span>}
              </span>
            )}
          </dd>
        </div>
      );
    })}
  </dl>;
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

  return <div className="flex flex-wrap items-center justify-between gap-2">
    <form key={`${window.From}/${window.To}`} method="get" action={action} className="flex flex-wrap items-center gap-2" onSubmit={submit}>
      <div className="flex items-center gap-1.5">
        <Label htmlFor={`${id}-from`} className="text-xs text-muted-foreground">From</Label>
        <Input id={`${id}-from`} name="from" defaultValue={window.From} required className="h-8 w-48 font-mono text-xs" />
      </div>
      <div className="flex items-center gap-1.5">
        <Label htmlFor={`${id}-to`} className="text-xs text-muted-foreground">To</Label>
        <Input id={`${id}-to`} name="to" defaultValue={window.To} required className="h-8 w-48 font-mono text-xs" />
      </div>
      <Button type="submit" variant="outline" size="sm">Show window</Button>
    </form>
    <nav aria-label={label} className="flex flex-wrap gap-1.5">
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
