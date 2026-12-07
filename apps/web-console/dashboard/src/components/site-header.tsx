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
import { cn } from "cn"

export type Crumb = { label: string; href: string }

export function SiteHeader({ title, parents = [], navigation, actions }: {
  title: string
  parents?: Crumb[]
  navigation?: ReactNode
  actions?: ReactNode
}) {
  return (
    <header className={cn("sticky top-0 z-10 flex shrink-0 items-center rounded-t-xl border-b bg-background transition-[width,height] ease-linear", !navigation && "h-(--header-height)")}>
      <div className={cn("w-full min-w-0 items-center gap-x-2 px-4 lg:px-6", navigation
        ? "grid grid-cols-[minmax(0,1fr)_auto] @3xl/main:grid-cols-[auto_minmax(0,1fr)_auto]"
        : "flex")}>
        <div className={cn("flex min-w-0 items-center gap-1 lg:gap-2", navigation && "h-(--header-height)")}>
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
                  <BreadcrumbPage><h1 className="truncate text-base font-medium">{title}</h1></BreadcrumbPage>
                </BreadcrumbItem>
              </BreadcrumbList>
            </Breadcrumb>
          ) : (
            <h1 className="truncate text-base font-medium">{title}</h1>
          )}
        </div>
        {navigation && <div className="col-span-full row-start-2 flex min-w-0 pb-2 @3xl/main:col-span-1 @3xl/main:col-start-2 @3xl/main:row-start-1 @3xl/main:pb-0">{navigation}</div>}
        <div className="ml-auto flex shrink-0 items-center gap-2">{actions}</div>
      </div>
    </header>
  )
}
