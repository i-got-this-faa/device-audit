"use client"

import Link from "next/link"
import type { LucideIcon } from "lucide-react"
import {
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar"

export type NavItem = { sections: readonly string[]; title: string; url: string; icon: LucideIcon }

export function NavMain({ items, active, label }: { items: NavItem[]; active: string; label?: string }) {
  const { setOpenMobile } = useSidebar()
  return (
    <SidebarGroup>
      {label && <SidebarGroupLabel>{label}</SidebarGroupLabel>}
      <SidebarGroupContent>
        <SidebarMenu>
          {items.map(({ sections, title, url, icon: Icon }) => (
            <SidebarMenuItem key={url}>
              <SidebarMenuButton
                asChild
                tooltip={title}
                isActive={sections.includes(active)}
                className="data-[active=true]:border data-[active=true]:border-border/80 data-[active=true]:bg-sidebar-accent data-[active=true]:font-medium data-[active=true]:text-foreground data-[active=true]:shadow-2xs data-[active=true]:[&_svg]:text-chart-1"
              >
                <Link href={url} onNavigate={() => setOpenMobile(false)} aria-current={sections.includes(active) ? "page" : undefined}>
                  <Icon />
                  <span>{title}</span>
                </Link>
              </SidebarMenuButton>
            </SidebarMenuItem>
          ))}
        </SidebarMenu>
      </SidebarGroupContent>
    </SidebarGroup>
  )
}
