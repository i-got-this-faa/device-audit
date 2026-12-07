"use client";

import Link from "next/link";
import { cn } from "cn";

export type LinkTab = { href: string; label: string; current: boolean; count?: number };

// The shadcn TabsList look for route-backed tabs, where each tab is a URL rather than local state.
export function LinkTabs({ tabs, label, className, onNavigate }: {
  tabs: LinkTab[];
  label: string;
  className?: string;
  onNavigate?: (href: string) => void;
}) {
  return <nav aria-label={label} className={cn("inline-flex h-8 w-fit max-w-full items-center overflow-x-auto rounded-lg bg-muted p-[3px] text-muted-foreground", className)}>
    {tabs.map(({ href, label: text, current, count }) => <Link key={href} href={href} scroll={false} aria-current={current ? "page" : undefined}
      prefetch={onNavigate ? false : undefined} onNavigate={onNavigate && ((event) => {
        event.preventDefault();
        onNavigate(href);
      })}
      className="inline-flex h-full items-center gap-1.5 rounded-md px-2.5 text-sm font-medium whitespace-nowrap text-foreground/60 transition-all hover:text-foreground focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-1 focus-visible:outline-ring aria-[current=page]:bg-background aria-[current=page]:text-foreground aria-[current=page]:shadow-sm">
      {text}
      {count !== undefined && <span className="flex size-5 items-center justify-center rounded-full bg-muted-foreground/30 text-xs tabular-nums">{count}</span>}
    </Link>)}
  </nav>;
}
