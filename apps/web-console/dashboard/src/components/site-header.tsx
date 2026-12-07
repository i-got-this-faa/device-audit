import Link from "next/link"
import { Fragment, type ReactNode } from "react"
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

export function SiteHeader({ title, parents = [], navigation, actions }: {
  title: string
  parents?: Crumb[]
  navigation?: ReactNode
  actions?: ReactNode
}) {
  return (
    <header className="sticky top-0 z-20 flex shrink-0 flex-col rounded-t-xl border-b bg-card/95 backdrop-blur-sm transition-[width,height] ease-linear">
      <div className="flex h-(--header-height) w-full min-w-0 items-center gap-x-2 px-4 lg:px-6">
        <div className="flex min-w-0 items-center gap-1 lg:gap-2">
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
                  <BreadcrumbPage><h1 className="truncate text-[15px] font-semibold tracking-tight">{title}</h1></BreadcrumbPage>
                </BreadcrumbItem>
              </BreadcrumbList>
            </Breadcrumb>
          ) : (
            <h1 className="truncate text-[15px] font-semibold tracking-tight">{title}</h1>
          )}
        </div>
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
