"use client";

import Link from "next/link";
import { cn } from "cn";

export type LinkTab = {
  href: string;
  label: string;
  current: boolean;
  count?: number;
  group?: string;
};

// Route-backed tabs that wrap cleanly instead of spawning horizontal scrollbars.
export function LinkTabs({ tabs, label, variant = "pills", className, onNavigate }: {
  tabs: LinkTab[];
  label: string;
  variant?: "underline" | "pills";
  className?: string;
  onNavigate?: (href: string) => void;
}) {
  if (variant === "underline") {
    return (
      <nav aria-label={label} className={cn("flex flex-wrap items-center gap-x-1 gap-y-1 border-b border-border", className)}>
        {tabs.map(({ href, label: text, current, count }) => (
          <Link
            key={href}
            href={href}
            scroll={false}
            aria-current={current ? "page" : undefined}
            prefetch={onNavigate ? false : undefined}
            onNavigate={onNavigate && ((event) => {
              event.preventDefault();
              onNavigate(href);
            })}
            className="relative -mb-px inline-flex items-center gap-1.5 border-b-2 border-transparent px-3 py-2 text-sm font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:rounded-sm focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-1 focus-visible:outline-ring aria-[current=page]:border-chart-1 aria-[current=page]:text-foreground"
          >
            {text}
            {count !== undefined && (
              <span className="rounded-full bg-muted px-1.5 py-0.5 text-[11px] leading-none text-muted-foreground tabular-nums">
                {count}
              </span>
            )}
          </Link>
        ))}
      </nav>
    );
  }

  return (
    <nav aria-label={label} className={cn("flex flex-wrap items-center gap-1.5", className)}>
      {tabs.map(({ href, label: text, current, count, group }, index) => {
        const prevGroup = index > 0 ? tabs[index - 1]?.group : undefined;
        const showDivider = Boolean(group && prevGroup && group !== prevGroup);
        return (
          <span key={href} className="contents">
            {showDivider && <span aria-hidden="true" className="mx-0.5 hidden h-4 w-px bg-border sm:inline-block" />}
            <Link
              href={href}
              scroll={false}
              aria-current={current ? "page" : undefined}
              prefetch={onNavigate ? false : undefined}
              onNavigate={onNavigate && ((event) => {
                event.preventDefault();
                onNavigate(href);
              })}
              className="inline-flex min-h-7 items-center gap-1.5 rounded-md border border-border/80 bg-card px-2.5 py-1 text-xs font-medium text-muted-foreground transition-colors hover:border-foreground/25 hover:text-foreground focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-1 focus-visible:outline-ring aria-[current=page]:border-primary aria-[current=page]:bg-primary aria-[current=page]:text-primary-foreground aria-[current=page]:shadow-xs"
            >
              <span className="[overflow-wrap:anywhere]">{text}</span>
              {count !== undefined && (
                <span className="rounded-full bg-muted px-1.5 py-0.5 text-[11px] leading-none tabular-nums">
                  {count}
                </span>
              )}
            </Link>
          </span>
        );
      })}
    </nav>
  );
}
