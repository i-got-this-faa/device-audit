"use client"

import Link from "next/link"
import {
  ChartLineIcon,
  FileCheck2Icon,
  KeyRoundIcon,
  LaptopIcon,
  LayoutDashboardIcon,
  NetworkIcon,
  ShieldCheckIcon,
  WorkflowIcon,
} from "lucide-react"
import { NavMain, type NavItem } from "@/components/nav-main"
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
import { dashboardPath, type Session } from "@/lib/dashboard"

const operate: NavItem[] = [
  { section: "overview", title: "Dashboard", url: dashboardPath, icon: LayoutDashboardIcon },
  { section: "devices", title: "Devices", url: "/console/devices", icon: LaptopIcon },
  { section: "fleet", title: "Fleet trends", url: "/console/fleet", icon: ChartLineIcon },
  { section: "workflows", title: "Workflows", url: "/console/workflows", icon: WorkflowIcon },
  { section: "federated", title: "Federated rounds", url: "/console/federated", icon: NetworkIcon },
]
const administer: NavItem[] = [
  { section: "audit_manifests", title: "Audit reports", url: "/console/audit-manifests", icon: FileCheck2Icon },
  { section: "access", title: "Console access", url: "/console/access", icon: KeyRoundIcon },
]

export function AppSidebar({ section, session, signOut, signingOut, ...props }: React.ComponentProps<typeof Sidebar> & {
  section: string
  session: Pick<Session, "subject" | "role">
  signOut: () => void
  signingOut: boolean
}) {
  return (
    <Sidebar collapsible="offcanvas" {...props}>
      <SidebarHeader>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton asChild className="data-[slot=sidebar-menu-button]:p-1.5!">
              <Link href={dashboardPath}>
                <ShieldCheckIcon className="size-5!" />
                <span className="text-base font-semibold">Device Audit</span>
              </Link>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>
      <SidebarContent>
        <nav aria-label="Main navigation" className="contents">
          <NavMain items={operate} active={section} />
          {session.role === "admin" && <NavMain items={administer} active={section} label="Administration" />}
        </nav>
      </SidebarContent>
      <SidebarFooter>
        <NavUser session={session} signOut={signOut} signingOut={signingOut} />
      </SidebarFooter>
    </Sidebar>
  )
}
