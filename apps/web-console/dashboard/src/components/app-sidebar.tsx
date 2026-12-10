"use client"

import Link from "next/link"
import {
  ChartBarIcon,
  CalculatorIcon,
  ClipboardListIcon,
  ChartLineIcon,
  FileCheck2Icon,
  HardDriveDownloadIcon,
  KeyRoundIcon,
  LaptopIcon,
  LayoutDashboardIcon,
  MessageCircleIcon,
  TagIcon,
  NetworkIcon,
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
  { section: "assistant", title: "Fleet assistant", url: "/console/assistant", icon: MessageCircleIcon },
  { section: "devices", title: "Devices", url: "/console/devices", icon: LaptopIcon },
  { section: "fleet", title: "Fleet trends", url: "/console/fleet", icon: ChartLineIcon },
  { section: "part-prices", title: "Part prices", url: "/console/part-prices", icon: TagIcon },
  { section: "insights", title: "Hardware insights", url: "/console/insights", icon: ChartBarIcon },
  { section: "workflows", title: "Workflows", url: "/console/workflows", icon: WorkflowIcon },
  { section: "federated", title: "Federated rounds", url: "/console/federated", icon: NetworkIcon },
]
const administer: NavItem[] = [
  { section: "replacement-budget", title: "Replacement budget", url: "/console/replacement-budget", icon: CalculatorIcon },
  { section: "peripheral-surveys", title: "Peripheral surveys", url: "/console/peripheral-surveys", icon: ClipboardListIcon },
  { section: "onboarding", title: "Onboarding", url: "/console/onboarding", icon: HardDriveDownloadIcon },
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
