"use client";

import { createContext, Fragment, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { flushSync } from "react-dom";
import { usePathname, useRouter } from "next/navigation";
import Link from "next/link";
import { BellIcon, MessageCircleIcon, RotateCwIcon } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { AppSidebar } from "@/components/app-sidebar";
import { ConsoleAccess, type AccessState } from "@/components/console-access";
import { HardwareBackdrop } from "@/components/hardware-backdrop";
import { LinkTabs } from "@/components/link-tabs";
import { SiteHeader, type Crumb } from "@/components/site-header";
import { readAlertPage } from "@/lib/alerts";
import { consoleScreen, screenTitles, visibleNavGroups } from "@/lib/console-routes";
import { dashboardRequest, type Session } from "@/lib/dashboard";
import { formatCount } from "@/lib/format";

type Auth = { state: AccessState } | { state: "ready"; session: Session; expiry: number };
type Header = { path: string; title: string; parents?: Crumb[]; summary?: ReactNode; navigation?: ReactNode; actions?: ReactNode; assistantHref?: string };
type Workspace = {
  session: Session;
  revision: number;
  requestRefresh: () => void;
  sessionExpired: () => void;
  setHeader: (header: Header) => void;
};
const WorkspaceContext = createContext<Workspace | null>(null);

export function useConsoleWorkspace() {
  const value = useContext(WorkspaceContext);
  if (!value) throw new Error("Console workspace is missing");
  return value;
}

export function ConsoleHeader({ title, parents, summary, navigation, actions, assistantHref }: Omit<Header, "path">) {
  const path = usePathname();
  const { setHeader } = useConsoleWorkspace();
  const crumbs = JSON.stringify(parents ?? []);
  useEffect(() => setHeader({ path, title, parents: JSON.parse(crumbs) as Crumb[], summary, navigation, actions, assistantHref }), [path, title, crumbs, summary, navigation, actions, assistantHref, setHeader]);
  return null;
}

function isSession(value: unknown): value is Session {
  return !!value && typeof value === "object" && "subject" in value && typeof value.subject === "string" &&
    "role" in value && (value.role === "viewer" || value.role === "admin") &&
    "csrf_token" in value && typeof value.csrf_token === "string";
}

export function ConsoleWorkspace({ children }: { children: ReactNode }) {
  const path = usePathname();
  const router = useRouter();
  const [auth, setAuth] = useState<Auth>({ state: "checking" });
  const [concealed, setConcealed] = useState(false);
  const [revision, setRevision] = useState(0);
  const [header, setHeader] = useState<Header>();
  const [signingOut, setSigningOut] = useState(false);
  const [alertCounts, setAlertCounts] = useState<{ open: number; critical: number }>({ open: 0, critical: 0 });
  const requestRefresh = useCallback(() => setRevision((version) => version + 1), []);
  const sessionExpired = useCallback(() => setAuth({ state: "expired" }), []);

  useEffect(() => {
    let request: AbortController | undefined;
    const check = async () => {
      request?.abort();
      const controller = new AbortController();
      request = controller;
      try {
        const response = await dashboardRequest("/auth/session", controller.signal);
        if (controller.signal.aborted) return;
        if (response.status === 401) {
          setAuth((current) => ({ state: current.state === "ready" || current.state === "expired" ? "expired" : "anonymous" }));
          return;
        }
        if (!response.ok) {
          setAuth({ state: response.status === 404 ? "unconfigured" : response.status === 403 ? "denied" : "unavailable" });
          return;
        }
        const session: unknown = await response.json();
        const expiresAt = Date.parse(response.headers.get("X-Session-Expires-At") ?? "");
        const serverTime = Date.parse(response.headers.get("Date") ?? "");
        if (controller.signal.aborted) return;
        if (!isSession(session) || !Number.isFinite(expiresAt)) {
          setAuth({ state: "unavailable" });
          return;
        }
        setAuth({ state: "ready", session, expiry: Date.now() + Math.max(0, expiresAt - (Number.isFinite(serverTime) ? serverTime : Date.now())) });
      } catch {
        if (!controller.signal.aborted) setAuth({ state: "unavailable" });
      } finally {
        if (!controller.signal.aborted) setConcealed(false);
      }
    };
    if (!document.hidden) void check();
    const hide = () => {
      request?.abort();
      flushSync(() => setConcealed(true));
    };
    const visibility = () => {
      if (document.hidden) hide();
      else void check();
    };
    const pageshow = (event: PageTransitionEvent) => { if (event.persisted) void check(); };
    document.addEventListener("visibilitychange", visibility);
    window.addEventListener("pagehide", hide);
    window.addEventListener("pageshow", pageshow);
    return () => {
      request?.abort();
      document.removeEventListener("visibilitychange", visibility);
      window.removeEventListener("pagehide", hide);
      window.removeEventListener("pageshow", pageshow);
    };
  }, [revision, path]);

  const expiry = auth.state === "ready" ? auth.expiry : undefined;
  const sessionKey = auth.state === "ready" ? `${auth.session.subject}:${auth.session.role}` : "";
  useEffect(() => {
    if (expiry === undefined) return;
    const timer = window.setTimeout(sessionExpired, Math.max(0, expiry - Date.now()));
    return () => window.clearTimeout(timer);
  }, [expiry, sessionExpired]);

  useEffect(() => {
    if (!sessionKey) {
      setAlertCounts({ open: 0, critical: 0 });
      return;
    }
    const controller = new AbortController();
    void (async () => {
      try {
        const response = await dashboardRequest("/console/api/alerts?state=open&limit=1", controller.signal);
        if (controller.signal.aborted) return;
        if (response.status === 401) {
          sessionExpired();
          return;
        }
        if (!response.ok) return;
        const raw: unknown = await response.json().catch(() => undefined);
        if (controller.signal.aborted) return;
        const page = readAlertPage(raw);
        if (page) setAlertCounts({ open: page.open_count, critical: page.critical_count });
      } catch {
        // Keep the last known count; the Alerts page surfaces detailed errors.
      }
    })();
    return () => controller.abort();
  }, [sessionKey, revision, path, sessionExpired]);

  if (auth.state !== "ready") return <ConsoleAccess state={auth.state} returnTo={path} retry={requestRefresh} />;
  const { session } = auth;
  async function signOut() {
    if (signingOut) return;
    setSigningOut(true);
    try {
      const response = await dashboardRequest("/auth/logout", new AbortController().signal, session.csrf_token);
      if (response.ok) {
        setConcealed(true);
        router.replace("/signed-out");
      } else if (response.status === 401) sessionExpired();
      else setAuth({ state: "unavailable" });
    } catch {
      setAuth({ state: "unavailable" });
    } finally {
      setSigningOut(false);
    }
  }

  const [, area, ...rest] = path.split("/").filter(Boolean);
  const screen = consoleScreen(area ? [area, ...rest] : []);
  const activeHeader = header?.path === path ? header : undefined;
  const section = area === "audit-manifests" ? "audit_manifests" : area === "dashboard" || !area ? "overview" : area;
  const groupTabs = visibleNavGroups(session.role).find((group) => group.tabs.some((tab) => tab.section === section))?.tabs ?? [];
  return <WorkspaceContext.Provider value={{ session, revision, requestRefresh, sessionExpired, setHeader }}>
    <SidebarProvider data-console-chrome="ready" data-dashboard-paused={concealed} inert={concealed}
      style={{ "--sidebar-width": "calc(var(--spacing) * 64)", "--header-height": "calc(var(--spacing) * 12)" } as React.CSSProperties}>
      <a className="sr-only z-50 focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:rounded-md focus:bg-card focus:px-3 focus:py-2 focus:ring-[3px] focus:ring-ring/50 focus:outline-1 focus:outline-ring" href="#main">Skip to content</a>
      <AppSidebar variant="inset" section={section}
        session={session} signOut={signOut} signingOut={signingOut} />
      <SidebarInset id="main" tabIndex={-1} className="@container/main relative min-w-0 bg-background">
        <HardwareBackdrop />
        <SiteHeader title={activeHeader?.title ?? (screen ? screenTitles[screen] : "Needs action")} parents={activeHeader?.parents} summary={activeHeader?.summary} navigation={activeHeader?.navigation}
          actions={<>
            {activeHeader?.actions}
            <Button asChild variant="outline" size="sm">
              <Link
                href="/console/alerts"
                aria-label={alertCounts.open > 0 ? `Alerts (${formatCount(alertCounts.open)} open)` : "Alerts"}
                aria-current={section === "alerts" ? "page" : undefined}
              >
                <BellIcon aria-hidden="true" />
                <span className="hidden sm:inline">Alerts</span>
                {alertCounts.open > 0 && (
                  <Badge
                    variant={alertCounts.critical > 0 ? "destructive" : "secondary"}
                    className="h-4.5 min-w-4.5 rounded-full px-1.5 text-[11px] tabular-nums"
                  >
                    {alertCounts.open > 99 ? "99+" : formatCount(alertCounts.open)}
                  </Badge>
                )}
              </Link>
            </Button>
            {section !== "assistant" && <Button asChild variant="outline" size="sm">
              <Link href={activeHeader?.assistantHref ?? "/console/assistant"} aria-label="Fleet assistant"><MessageCircleIcon /><span className="hidden sm:inline">Fleet assistant</span></Link>
            </Button>}
            <Button variant="outline" size="sm" onClick={requestRefresh} aria-label="Refresh">
              <RotateCwIcon /><span className="hidden sm:inline">Refresh</span>
            </Button>
          </>} />
        {groupTabs.length > 1 && <div className="relative z-10 px-4 pt-1 lg:px-6">
          <LinkTabs label="Section views" variant="underline" tabs={groupTabs.map((tab) => ({ href: tab.url, label: tab.title, current: tab.section === section }))} />
        </div>}
        <Fragment key={session.subject + ":" + session.role}>{children}</Fragment>
      </SidebarInset>
    </SidebarProvider>
  </WorkspaceContext.Provider>;
}
