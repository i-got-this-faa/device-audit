"use client";

import type { ReactNode } from "react";
import Link from "next/link";
import { ChevronDown } from "lucide-react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { StatusText } from "@/components/status-text";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";

// Go encodes nil slices as null.
export type List<T> = T[] | null | undefined;
export const list = <T,>(items: List<T>): T[] => items ?? [];

export type ScenarioLink = { Label: string; URL: string; Selected: boolean };

export const formatCount = new Intl.NumberFormat("en-US").format;

// humanize mirrors the Go template helper: insufficient_evidence → "Insufficient evidence".
export function humanize(code: string) {
  const text = code.replaceAll("_", " ");
  return text && text[0].toUpperCase() + text.slice(1);
}

// Strict decimal parse for server-formatted values. Anything else is not plotted.
export function parseDecimal(value: string | undefined | null): number | undefined {
  const text = value?.trim();
  if (!text || !/^-?\d+(?:\.\d+)?$/.test(text)) return undefined;
  return Number(text);
}

// Parses Go's formatPercentPtr output ("12.50%"); "Insufficient evidence" yields undefined.
export function parsePercent(value: string | undefined | null) {
  const match = value?.trim().match(/^(-?\d+(?:\.\d+)?)%$/);
  return match ? Number(match[1]) : undefined;
}

export function StatusBadge({ state, children }: { state: string; children: ReactNode }) {
  return <StatusText state={state} className="device-status text-xs">{children}</StatusText>;
}

export function StateCard({ title, badge, badgeState = "denied", children, action, alert }: {
  title: string; badge?: string; badgeState?: string; children?: ReactNode;
  action?: { href: string; label: string }; alert?: boolean;
}) {
  return <Card role={alert ? "alert" : undefined} className="max-w-2xl">
    <CardHeader>
      {badge && <StatusBadge state={badgeState}>{badge}</StatusBadge>}
      <CardTitle><h2 className="text-base font-semibold">{title}</h2></CardTitle>
      {children && <CardDescription>{children}</CardDescription>}
    </CardHeader>
    {action && <CardContent>
      <Button asChild size="sm" variant="outline"><Link href={action.href}>{action.label}</Link></Button>
    </CardContent>}
  </Card>;
}

export function Notice({ error, children }: { error?: boolean; children: ReactNode }) {
  return <Alert role={error ? "alert" : "status"} variant={error ? "destructive" : "default"}>
    <AlertDescription>{children}</AlertDescription>
  </Alert>;
}

export type Fact = [label: ReactNode, value: ReactNode] | false | null | undefined;

export function Facts({ items, className = "" }: { items: Fact[]; className?: string }) {
  return <dl className={`grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2 ${className}`}>
    {items.filter((item): item is [ReactNode, ReactNode] => Boolean(item)).map(([label, value], index) => <div key={index} className="min-w-0">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="break-words">{value}</dd>
    </div>)}
  </dl>;
}

export function Mono({ children }: { children: ReactNode }) {
  return <code className="font-mono text-[0.8125rem] break-all">{children}</code>;
}

// Headline figure: small caption, large value, optional note. Mirrors the
// reference composition without inventing deltas.
export function Stat({ label, value, note, children }: { label: string; value: ReactNode; note?: ReactNode; children?: ReactNode }) {
  return <Card size="sm">
    <CardContent className="grid gap-1">
      <span className="text-xs font-medium text-muted-foreground">{label}</span>
      <span className="text-2xl font-semibold leading-tight tabular-nums">{value}</span>
      {note && <span className="text-xs text-muted-foreground">{note}</span>}
      {children}
    </CardContent>
  </Card>;
}

// Segmented meter for a real part-of-whole count (for example inventoried of
// enrolled). Renders nothing when the whole is zero, so no ratio is implied.
export function Meter({ value, total, label, status = "current", segments = 24 }: {
  value: number; total: number; label: string; status?: string; segments?: number;
}) {
  if (total <= 0) return null;
  const filled = Math.round(Math.min(1, Math.max(0, value / total)) * segments);
  return <div role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={total} aria-valuenow={value}
    aria-valuetext={`${formatCount(value)} of ${formatCount(total)}`} className="mt-2 flex h-5 gap-[3px]" data-status={status}>
    {Array.from({ length: segments }, (_, index) => <span key={index} aria-hidden="true"
      className="flex-1 rounded-[2px]" style={{ background: index < filled ? "var(--status)" : "var(--muted)" }} />)}
  </div>;
}

export function Section({ id, title, aside, children, ...rest }: {
  id: string; title: ReactNode; aside?: ReactNode; children: ReactNode; [data: `data-${string}`]: string | boolean | undefined;
}) {
  return <section aria-labelledby={id} className="grid grid-cols-1 gap-3" {...rest}>
    <header className="flex flex-wrap items-baseline justify-between gap-2">
      <h2 id={id} className="text-base font-semibold">{title}</h2>
      {aside}
    </header>
    {children}
  </section>;
}

export function Disclosure({ summary, children, defaultOpen }: { summary: ReactNode; children: ReactNode; defaultOpen?: boolean }) {
  return <Collapsible defaultOpen={defaultOpen} className="console-disclosure">
    <CollapsibleTrigger asChild>
      <Button type="button" variant="ghost" size="sm" className="group w-full justify-between text-left">
        {summary}<ChevronDown aria-hidden="true" className="transition-transform group-data-[state=open]:rotate-180" />
      </Button>
    </CollapsibleTrigger>
    <CollapsibleContent className="grid gap-3 pt-2 data-[state=closed]:hidden">{children}</CollapsibleContent>
  </Collapsible>;
}

export function ChartCaption({ children }: { children: ReactNode }) {
  return <p className="text-xs text-muted-foreground">{children}</p>;
}
