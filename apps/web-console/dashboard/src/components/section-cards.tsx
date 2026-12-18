import type { ReactNode } from "react"
import Link from "next/link"
import { cn } from "cn"
import { Badge } from "@/components/ui/badge"

export type MetricTone = "default" | "good" | "warn" | "bad"

export type Metric = {
  label: string
  value: ReactNode
  badge?: ReactNode
  summary?: ReactNode
  meter?: { percent: number; tone?: MetricTone }
  href?: string
  onClick?: () => void
  active?: boolean
}

const meterFill: Record<MetricTone, string> = {
  default: "bg-chart-1",
  good: "bg-status-good",
  warn: "bg-status-warn",
  bad: "bg-status-bad",
}

// Unified architectural KPI rail: crisp hairline divisions, compact single-line
// value + inline context, and optional progress meter.
export function SectionCards({ items }: { items: Metric[] }) {
  const cols = items.length <= 1
    ? "grid-cols-1"
    : items.length === 2
      ? "grid-cols-1 divide-y @xl/main:grid-cols-2 @xl/main:divide-y-0 @xl/main:divide-x"
      : items.length === 3
        ? "grid-cols-1 divide-y @xl/main:grid-cols-3 @xl/main:divide-y-0 @xl/main:divide-x"
        : items.length === 4
          ? "grid-cols-1 divide-y @xl/main:grid-cols-2 @xl/main:divide-y-0 @xl/main:[&>*:nth-child(even)]:border-l @xl/main:[&>*:nth-child(n+3)]:border-t @4xl/main:grid-cols-4 @4xl/main:[&>*:nth-child(n+3)]:border-t-0 @4xl/main:[&>*:nth-child(n+2)]:border-l"
          : "grid-cols-1 divide-y @xl/main:grid-cols-2 @xl/main:divide-y-0 @xl/main:[&>*:nth-child(even)]:border-l @xl/main:[&>*:nth-child(n+3)]:border-t @5xl/main:grid-cols-5 @5xl/main:[&>*:nth-child(n+3)]:border-t-0 @5xl/main:[&>*:nth-child(n+2)]:border-l"

  return (
    <div data-slot="section-cards" className="px-4 lg:px-6">
      <div className={cn("grid overflow-hidden rounded-xl border bg-card/88 shadow-2xs backdrop-blur-[2px]", cols)}>
        {items.map((item) => {
          const content = (
            <>
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-medium text-muted-foreground">{item.label}</span>
                {item.badge && <Badge variant="outline" className="h-4.5 px-1.5 text-[10px] font-normal">{item.badge}</Badge>}
              </div>
              <div className="mt-1 flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                <span className="text-xl leading-tight font-semibold tracking-tight tabular-nums">{item.value}</span>
                {item.summary && <span className="text-xs text-muted-foreground">{item.summary}</span>}
              </div>
              {item.meter && (
                <div className="mt-2 h-1 w-full overflow-hidden rounded-full bg-muted" aria-hidden="true">
                  <div
                    className={cn("h-full rounded-full transition-all", meterFill[item.meter.tone ?? "default"])}
                    style={{ width: `${Math.max(0, Math.min(100, item.meter.percent))}%` }}
                  />
                </div>
              )}
            </>
          )

          if (item.href) {
            return (
              <Link
                key={item.label}
                href={item.href}
                className="flex min-w-0 flex-col justify-center px-4 py-2.5 text-left transition-colors hover:bg-muted/40 focus-visible:z-10 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-1 focus-visible:outline-ring lg:px-5"
              >
                {content}
              </Link>
            )
          }

          if (item.onClick) {
            return (
              <button
                key={item.label}
                type="button"
                onClick={item.onClick}
                aria-pressed={item.active}
                className={cn(
                  "flex min-w-0 flex-col justify-center px-4 py-2.5 text-left transition-colors hover:bg-muted/40 focus-visible:z-10 focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-1 focus-visible:outline-ring lg:px-5",
                  item.active && "bg-muted/60"
                )}
              >
                {content}
              </button>
            )
          }

          return (
            <div key={item.label} className="flex min-w-0 flex-col justify-center px-4 py-2.5 lg:px-5">
              {content}
            </div>
          )
        })}
      </div>
    </div>
  )
}
