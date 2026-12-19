"use client"

import Link from "next/link"
import { ChartBarIcon, CircleAlertIcon, LaptopIcon, SettingsIcon, TagIcon, type LucideIcon } from "lucide-react"
import { NavMain } from "@/components/nav-main"
import { NavUser } from "@/components/nav-user"
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar"
import { visibleNavGroups, type NavGroupId } from "@/lib/console-routes"
import { dashboardPath, type Session } from "@/lib/dashboard"

const groupIcons: Record<NavGroupId, LucideIcon> = {
  attention: CircleAlertIcon, devices: LaptopIcon, costs: TagIcon, insights: ChartBarIcon, admin: SettingsIcon,
}

export function AppSidebar({ section, session, signOut, signingOut, ...props }: React.ComponentProps<typeof Sidebar> & {
  section: string
  session: Pick<Session, "subject" | "role">
  signOut: () => void
  signingOut: boolean
}) {
  return (
    <Sidebar collapsible="offcanvas" {...props}>
      <SidebarHeader className="pb-1">
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton asChild size="lg" className="data-[slot=sidebar-menu-button]:px-2! hover:bg-transparent">
              <Link href={dashboardPath}>
                <svg viewBox="0 0 32 32" fill="currentColor" aria-hidden="true" className="size-7! shrink-0 text-sidebar-foreground">
                  <path d="M4 5h24l-5 5H9v3h12l-5 5H9v3h14l5 5H4z" />
                  <path d="m24 14 4 4h-8z" />
                </svg>
                <span className="grid leading-tight">
                  <span className="text-sm font-semibold tracking-tight">Device Audit</span>
                  <span className="text-[11px] font-normal text-muted-foreground">Operations console</span>
                </span>
              </Link>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>
      <SidebarContent>
        <nav aria-label="Main navigation" className="contents">
          <NavMain active={section} items={visibleNavGroups(session.role).map((group) => ({
            title: group.title, url: group.tabs[0].url, icon: groupIcons[group.id], sections: group.tabs.map((tab) => tab.section),
          }))} />
        </nav>
      </SidebarContent>
      <SidebarFooter>
        <NavUser session={session} signOut={signOut} signingOut={signingOut} />
      </SidebarFooter>
    </Sidebar>
  )
}
