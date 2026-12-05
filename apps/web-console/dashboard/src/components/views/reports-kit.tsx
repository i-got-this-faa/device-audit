import type { ReactNode } from "react";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { StatusText } from "@/components/status-text";

export const pageClass = "flex flex-col gap-4 py-4 md:gap-6 md:py-6";
export const padClass = "px-4 lg:px-6";
export const chartRowClass = "grid grid-cols-1 gap-4 px-4 lg:px-6 @3xl/main:grid-cols-2";
export const linkClass = "text-primary underline-offset-3 hover:underline";
export const monoClass = "font-mono text-[13px]";

// Chart colours come from the five status tokens and the stock chart palette.
export const colors = {
  good: "var(--status-good)", warn: "var(--status-warn)", bad: "var(--status-bad)",
  idle: "var(--status-idle)", primary: "var(--primary)", muted: "var(--chart-3)",
};

export function Page({ children, ...rest }: { children: ReactNode; [data: `data-${string}`]: string | undefined }) {
  return <div className={pageClass} {...rest}>{children}</div>;
}

export function Padded({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <div className={`${padClass} ${className}`}>{children}</div>;
}

// One Card holding a title, a one-line description and a single action: the empty, denied and error pattern.
export function ReportState({ title, label, state, alert, action, children }: {
  title: string; label?: string; state?: string; alert?: boolean; children?: ReactNode;
  action?: { href: string; label: string };
}) {
  return <Padded>
    <Card role={alert ? "alert" : undefined} className="max-w-xl">
      <CardHeader>
        <CardTitle><h2 className="text-base font-semibold">{title}</h2></CardTitle>
        {children && <CardDescription>{children}</CardDescription>}
        {label && <CardAction><StatusText state={state ?? "denied"} className="text-sm">{label}</StatusText></CardAction>}
      </CardHeader>
      {action && <CardFooter>
        <Button asChild size="sm" variant="outline"><Link href={action.href}>{action.label}</Link></Button>
      </CardFooter>}
    </Card>
  </Padded>;
}

export type FactItem = [label: ReactNode, value: ReactNode, mono?: boolean] | false | null | undefined;

export function FactList({ items, className = "@xl/main:grid-cols-4" }: { items: FactItem[]; className?: string }) {
  return <dl className={`grid grid-cols-2 gap-x-6 gap-y-3 text-sm ${className}`}>
    {items.filter((item): item is [ReactNode, ReactNode, boolean?] => Boolean(item)).map(([label, value, mono], index) => <div key={index} className="min-w-0">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className={mono ? `${monoClass} font-medium break-all` : "font-medium break-words"}>{value}</dd>
    </div>)}
  </dl>;
}

// A Card with a header and a key/value grid. Never nested inside another Card.
export function FactsCard({ title, description, action, items, className, children }: {
  title: ReactNode; description?: ReactNode; action?: ReactNode; items: FactItem[]; className?: string; children?: ReactNode;
}) {
  return <Card className="@container/card">
    <CardHeader>
      <CardTitle className="text-base">{title}</CardTitle>
      {description && <CardDescription>{description}</CardDescription>}
      {action && <CardAction>{action}</CardAction>}
    </CardHeader>
    <CardContent className="grid gap-3">
      <FactList items={items} className={className} />
      {children}
    </CardContent>
  </Card>;
}

export function TableSection({ id, title, description, action, children }: {
  id: string; title: string; description?: ReactNode; action?: ReactNode; children: ReactNode;
}) {
  return <section aria-labelledby={id} className="grid grid-cols-1 gap-3">
    <div className="flex flex-wrap items-end justify-between gap-2">
      <div className="grid gap-0.5">
        <h3 id={id} className="text-base font-semibold">{title}</h3>
        {description && <p className="text-sm text-muted-foreground">{description}</p>}
      </div>
      {action}
    </div>
    {children}
  </section>;
}

export function ReasonList({ reasons }: { reasons: string[] }) {
  if (!reasons.length) return null;
  return <ul className="grid list-disc gap-1 pl-5 text-sm">{reasons.map((reason) => <li key={reason}>{reason}</li>)}</ul>;
}

export const dash = <span className="text-muted-foreground" aria-label="Not reported">—</span>;
