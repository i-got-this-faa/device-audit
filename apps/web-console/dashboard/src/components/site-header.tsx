import Link from "next/link"
import { Fragment, type ReactNode } from "react"
import { cn } from "cn"
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb"
import { Separator } from "@/components/ui/separator"
import { SidebarTrigger } from "@/components/ui/sidebar"

export type Crumb = { label: string; href: string }

export function SiteHeader({ title, parents = [], summary, navigation, actions }: {
  title: string
  parents?: Crumb[]
  summary?: ReactNode
  navigation?: ReactNode
  actions?: ReactNode
}) {
  return (
    <header className="sticky top-0 z-20 flex shrink-0 flex-col rounded-t-xl border-b bg-card/82 backdrop-blur-md transition-[width,height] ease-linear">
      <div className={cn("flex w-full min-w-0 items-center gap-x-2 px-4 lg:px-6", summary && "flex-wrap @5xl/main:flex-nowrap @5xl/main:gap-x-4")}>
        <div className={cn("flex h-(--header-height) min-w-0 items-center gap-1 lg:gap-2", summary && "flex-1 @5xl/main:max-w-2/5 @5xl/main:flex-none")}>
          <SidebarTrigger className="-ml-1" aria-label="Toggle navigation" />
          <Separator orientation="vertical" className="mx-2 data-[orientation=vertical]:h-4" />
          {parents.length ? (
            <Breadcrumb className="min-w-0">
              <BreadcrumbList className="flex-nowrap">
                {parents.map((crumb) => (
                  <Fragment key={crumb.href}>
                    <BreadcrumbItem className="hidden md:inline-flex">
                      <BreadcrumbLink asChild><Link href={crumb.href}>{crumb.label}</Link></BreadcrumbLink>
                    </BreadcrumbItem>
                    <BreadcrumbSeparator className="hidden md:block" />
                  </Fragment>
                ))}
                <BreadcrumbItem className="min-w-0">
                  <BreadcrumbPage className="min-w-0"><h1 title={title} className="truncate text-[15px] font-semibold tracking-tight">{title}</h1></BreadcrumbPage>
                </BreadcrumbItem>
              </BreadcrumbList>
            </Breadcrumb>
          ) : (
            <h1 className="truncate text-[15px] font-semibold tracking-tight">{title}</h1>
          )}
        </div>
        {summary && <div className="order-last w-full min-w-0 pb-2 @5xl/main:order-none @5xl/main:w-auto @5xl/main:flex-1 @5xl/main:pb-0">{summary}</div>}
        <div className="ml-auto flex shrink-0 items-center gap-2">{actions}</div>
      </div>
      {navigation && (
        <div className="w-full min-w-0 border-t border-border/60 bg-muted/40 px-4 py-2 lg:px-6">
          {navigation}
        </div>
      )}
    </header>
  )
}
