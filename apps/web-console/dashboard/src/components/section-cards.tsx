import type { ReactNode } from "react"
import { Badge } from "@/components/ui/badge"
import {
  Card,
  CardAction,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card"

export type Metric = {
  label: string
  value: ReactNode
  badge?: ReactNode
  summary?: ReactNode
  detail?: ReactNode
}

// The dashboard-01 section cards with the figures supplied by the caller.
export function SectionCards({ items }: { items: Metric[] }) {
  return (
    <div data-slot="section-cards" className="grid grid-cols-1 gap-4 px-4 *:data-[slot=card]:bg-gradient-to-t *:data-[slot=card]:from-primary/5 *:data-[slot=card]:to-card *:data-[slot=card]:shadow-xs lg:px-6 @xl/main:grid-cols-2 @5xl/main:grid-cols-4 dark:*:data-[slot=card]:bg-card">
      {items.map((item) => (
        <Card key={item.label} className="@container/card">
          <CardHeader>
            <CardDescription>{item.label}</CardDescription>
            <CardTitle className="text-2xl font-semibold tabular-nums @[250px]/card:text-3xl">{item.value}</CardTitle>
            {item.badge && <CardAction><Badge variant="outline">{item.badge}</Badge></CardAction>}
          </CardHeader>
          {(item.summary || item.detail) && (
            <CardFooter className="flex-col items-start gap-1.5 text-sm">
              {item.summary && <div className="line-clamp-1 flex gap-2 font-medium">{item.summary}</div>}
              {item.detail && <div className="text-muted-foreground">{item.detail}</div>}
            </CardFooter>
          )}
        </Card>
      ))}
    </div>
  )
}
