"use client";

import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { columnsFor, DataTable } from "@/components/data-table";
import { SectionCards } from "@/components/section-cards";
import { formatCount } from "@/lib/format";
import { ConsoleHeader, useConsoleWorkspace } from "@/components/console-workspace";
import { EnrollDevice } from "@/components/enroll-device";
import { RenameDevice } from "@/components/device-name";
import { MoveToGroup } from "@/components/move-to-group";
import {
  DeviceFixturesView, DeviceInventoryView, DiagnosticsView, HistoryView, InventorySummary, PredictionsView,
  type DeviceDiagnostics, type DeviceFixtures, type DeviceHistory, type DeviceInventory, type DevicePredictions,
} from "@/components/views/device-views";
import { LifecycleView, type LifecycleData } from "@/components/views/lifecycle-view";
import { FleetFilters, FleetScopeTabs, FleetView, type FleetData } from "@/components/views/fleet-view";
import { InsightsView, type InsightsData } from "@/components/views/insights-view";
import { AuditView, FederatedView, type AuditData, type FederatedListData, type FederatedRoundData } from "@/components/views/reports-view";
import { consoleScreen, screenTitles, type ConsoleScreen } from "@/lib/console-routes";
import { isRecord, useConsoleData } from "@/lib/use-console-data";

type ConsolePage = {
  Title: string;
  Section: string;
  Subject: string;
  Role: string;
  Message?: string;
  // The memorable name of the device a per-device page shows, when it has one.
  DeviceName?: string;
  Bindings?: { Subject: string; Role: string }[] | null;
  Devices?: DeviceFixtures;
  Inventory?: DeviceInventory;
  History?: DeviceHistory;
  Predictions?: DevicePredictions;
  Diagnostics?: DeviceDiagnostics;
  Lifecycle?: LifecycleData;
  Fleet?: FleetData;
  Insights?: InsightsData;
  AuditManifests?: AuditData;
  FederatedRounds?: FederatedListData;
  FederatedRound?: FederatedRoundData;
};

function readPage(raw: unknown): ConsolePage | undefined {
  if (!isRecord(raw) || typeof raw.Title !== "string" || typeof raw.Section !== "string" ||
    typeof raw.Role !== "string" || typeof raw.Subject !== "string") return;
  return raw as ConsolePage;
}

function ActionLink({ href, label, compact, download = false }: { href: string; label: string; compact?: string; download?: boolean }) {
  const text = compact ? <><span className="sm:hidden">{compact}</span><span className="hidden sm:inline">{label}</span></> : label;
  return <Button asChild size="sm" variant="outline">
    {download ? <a href={href} aria-label={label} download>{text}</a> : <Link href={href} aria-label={label}>{text}</Link>}
  </Button>;
}

function PageActions({ data, csrf, admin, screen, device }: {
  data: ConsolePage | undefined; csrf: string; admin: boolean; screen: ConsoleScreen; device?: string;
}) {
  if (!data) return null;
  if (data.Devices) return <ActionLink href="/console/devices" label="Enrolled devices" compact="Enrolled" />;
  if (data.Inventory && screen === "devices") {
    return admin && data.Inventory.State !== "not-configured" ? <div className="flex gap-2"><MoveToGroup /><EnrollDevice csrf={csrf} /></div> : null;
  }
  if (data.Inventory?.Detail) {
    const detail = data.Inventory.Detail;
    return <>
      <RenameDevice key={detail.ID} id={detail.ID} name={detail.Name} />
      {detail.FleetDeviceURL && <ActionLink href={detail.FleetDeviceURL} label="Fleet trends" compact="Fleet" />}
    </>;
  }
  if (data.Fleet?.State === "ready") return <FleetFilters fleet={data.Fleet} />;
  if (data.Lifecycle && device && !data.Lifecycle.AccessDenied && !data.Lifecycle.FatalError) {
    return <ActionLink href={`/console/exports/devices/${device}/lifecycle`} label="Export report" compact="Export" download />;
  }
  if (data.AuditManifests?.Detail) {
    return <ActionLink href="/console/audit-manifests" label="All audit reports" compact="Reports" />;
  }
  if (data.AuditManifests?.Manifests?.length) {
    return <ActionLink href="/console/exports/audit-manifests" label="Export JSON" compact="Export" download />;
  }
  if (data.FederatedRound) return <ActionLink href="/console/federated" label="All rounds" />;
  return null;
}

const workflows = [
  { title: "Device diagnostics", text: "Request a read-only storage or system error probe from a device’s Diagnostics tab.", href: "/console/devices", action: "Find a device" },
  { title: "Diagnostic history", text: "Review assignments and results across the fleet.", href: "/console/fleet#fleet-diagnostics-heading", action: "Open fleet history" },
  { title: "Component cohorts", text: "Compare failure incidence by component model and review batch recommendations.", href: "/console/fleet#fleet-components-heading", action: "Open cohorts" },
  { title: "Audit reports", text: "Check signed evidence manifests and their chain receipts.", href: "/console/audit-manifests", action: "Open reports" },
];

function Workflows() {
  return <div className="flex flex-col gap-4 py-4 md:gap-6 md:py-6">
    <div className="grid grid-cols-1 gap-4 px-4 lg:px-6 @xl/main:grid-cols-2 @5xl/main:grid-cols-4">
      {workflows.map(({ title, text, href, action }) => <Card key={title}>
        <CardHeader>
          <CardTitle><h2 className="text-base font-semibold">{title}</h2></CardTitle>
          <CardDescription>{text}</CardDescription>
        </CardHeader>
        <CardFooter className="mt-auto">
          <Button asChild variant="outline" size="sm"><Link href={href}>{action}</Link></Button>
        </CardFooter>
      </Card>)}
    </div>
  </div>;
}

type Binding = NonNullable<ConsolePage["Bindings"]>[number];
const bindingColumn = columnsFor<Binding>();
const bindingColumns = [
  bindingColumn.accessor("Subject", {
    header: "GitHub user ID", filterFn: "includesString", sortFn: "alphanumeric", enableHiding: false,
    cell: ({ row }) => <span className="font-mono text-[13px] font-medium">{row.original.Subject}</span>,
  }),
  bindingColumn.accessor("Role", { header: "Role", sortFn: "alphanumeric", cell: ({ row }) => <span className="capitalize">{row.original.Role}</span> }),
];

function AccessList({ bindings }: { bindings: NonNullable<ConsolePage["Bindings"]> }) {
  const [view, setView] = useState("all");
  const admins = bindings.filter(({ Role }) => Role === "admin").length;
  const data = view === "all" ? bindings : bindings.filter(({ Role }) => Role === view);
  return <div className="flex flex-col gap-4 py-4 md:gap-6 md:py-6">
    <SectionCards items={[
      { label: "Role bindings", value: formatCount(bindings.length) },
      { label: "Administrators", value: formatCount(admins) },
      { label: "Viewers", value: formatCount(bindings.length - admins) },
    ]} />
    <div className="binding-list px-4 lg:px-6">
      <DataTable label="Console role bindings" data={data} columns={bindingColumns} getRowId={(row) => row.Subject}
        search={{ column: "Subject", placeholder: "Search users" }}
        views={[{ value: "all", label: "All" }, { value: "admin", label: "Admin", count: admins }, { value: "viewer", label: "Viewer", count: bindings.length - admins }]}
        view={view} onViewChange={setView} empty="No role bindings" />
    </div>
    <p className="px-4 text-sm text-muted-foreground lg:px-6">Manage administrator access in the configured GitHub team.</p>
  </div>;
}

function PageBody({ page, screen, onSubmit, saving }: {
  page: ConsolePage; screen: ConsoleScreen; onSubmit: (event: FormEvent<HTMLFormElement>) => void; saving: boolean;
}) {
  if (page.Inventory) return <DeviceInventoryView inventory={page.Inventory} />;
  if (page.Devices) return <DeviceFixturesView devices={page.Devices} />;
  if (page.History) return <HistoryView history={page.History} />;
  if (page.Predictions) return <PredictionsView predictions={page.Predictions} />;
  if (page.Diagnostics) return <DiagnosticsView diagnostics={page.Diagnostics} onSubmit={onSubmit} />;
  if (page.Lifecycle) return <LifecycleView lifecycle={page.Lifecycle} onSubmit={onSubmit} pending={saving} />;
  if (page.Fleet) return <FleetView fleet={page.Fleet} />;
  if (page.Insights) return <InsightsView insights={page.Insights} />;
  if (page.AuditManifests) return <AuditView audit={page.AuditManifests} />;
  if (page.FederatedRounds || page.FederatedRound) return <FederatedView rounds={page.FederatedRounds} round={page.FederatedRound} />;
  if (screen === "access" && page.Section === "access") return <AccessList bindings={page.Bindings ?? []} />;
  if (screen === "workflows" && page.Section === "workflows") return <Workflows />;
  return <div className="px-4 py-4 lg:px-6 md:py-6"><Alert role="alert"><AlertTitle>{page.Title}</AlertTitle>{page.Message && <AlertDescription>{page.Message}</AlertDescription>}</Alert></div>;
}

function parentsFor(screen: ConsoleScreen, device?: string) {
  if (device) return [{ label: "Devices", href: "/console/devices" }];
  if (screen === "round") return [{ label: "Federated rounds", href: "/console/federated" }];
  if (screen === "manifest") return [{ label: "Audit reports", href: "/console/audit-manifests" }];
}

function parseDestination(value: unknown, origin: string) {
  if (!isRecord(value) || typeof value.location !== "string") return;
  const url = new URL(value.location, origin);
  if (url.origin !== origin || !url.pathname.startsWith("/console/") || !consoleScreen(url.pathname.split("/").slice(2))) return;
  return url.pathname + url.search + url.hash;
}

export function ConsoleRoute({ screen, device }: { screen: ConsoleScreen; device?: string }) {
  const pathname = usePathname();
  const router = useRouter();
  const query = useSearchParams().toString();
  const { session, requestRefresh, sessionExpired } = useConsoleWorkspace();
  const viewPath = device ? `/devices/${device}${screen === "device" ? "" : "/" + screen}` : pathname.slice("/console".length);
  const url = "/console/api/views" + viewPath + (query ? "?" + query : "");
  const { state, pending } = useConsoleData(url, readPage, screen === "fleet" || screen === "insights");
  const request = useRef<AbortController | null>(null);
  const [submission, setSubmission] = useState<{ url: string; page?: ConsolePage; error?: string }>();
  const [saving, setSaving] = useState(false);
  useEffect(() => () => request.current?.abort(), [url]);

  const applied = submission?.url === url ? submission : undefined;
  const page = applied?.page ?? (state.kind === "data" ? state.value : undefined);
  const admin = session.role === "admin";
  const csrf = session.csrf_token;
  const actions = useMemo(() => <PageActions data={page} screen={screen} device={device} admin={admin} csrf={csrf} />, [page, screen, device, admin, csrf]);
  const fleet = page?.Fleet;
  const navigation = useMemo(() => fleet?.State === "ready" ? <FleetScopeTabs fleet={fleet} /> : null, [fleet]);
  const inventory = page?.Inventory;
  // A named device's pages lead with the name, so keep the permanent ID in view.
  const deviceName = page?.DeviceName;
  const namedID = inventory?.Detail?.Name ? inventory.Detail.ID : deviceName ? device : undefined;
  const summary = useMemo(() => screen === "devices" && inventory?.State === "ready" && !inventory.IsDetail
    ? <InventorySummary inventory={inventory} />
    : namedID ? <p className="text-xs text-muted-foreground [overflow-wrap:anywhere]">
      Device ID <code className="select-all">{namedID}</code>
    </p> : null, [screen, inventory, namedID]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (saving || request.current) return;
    const form = event.currentTarget;
    const action = new URL(form.getAttribute("action") || pathname, location.origin);
    if (action.origin !== location.origin || !/^\/console\/devices\/[^/]+\/(?:lifecycle|diagnostics(?:\/[^/]+\/cancel)?)$/.test(action.pathname)) return;
    const native = event.nativeEvent;
    const params = new URLSearchParams();
    for (const [name, value] of new FormData(form, native instanceof SubmitEvent ? native.submitter : undefined)) {
      if (typeof value === "string") params.append(name, value);
    }

    const controller = new AbortController();
    const { signal } = controller;
    request.current = controller;
    setSaving(true);
    setSubmission(undefined);
    try {
      const response = await fetch(action, {
        method: "POST", body: params, cache: "no-store", credentials: "same-origin", signal,
        headers: { Accept: "application/json", "X-CSRF-Token": csrf },
      });
      if (response.status === 401) {
        sessionExpired();
        return;
      }
      const raw: unknown = await response.json().catch(() => undefined);
      if (signal.aborted) return;
      const destination = response.ok && parseDestination(raw, location.origin);
      if (destination) {
        router.replace(destination);
        requestRefresh();
      } else {
        // A rejected action's page carries no device name; keep the one shown.
        const rejected = readPage(raw);
        const named = rejected && !rejected.DeviceName && page?.DeviceName ? { ...rejected, DeviceName: page.DeviceName } : rejected;
        setSubmission(named ? { url, page: named } : { url, error: response.status === 403 ?
          "The request was refused. Sign in again to perform this action." : "The change could not be saved." });
      }
      window.scrollTo(0, 0);
    } catch {
      if (!signal.aborted) setSubmission({ url, error: "The controller could not confirm the change." });
    } finally {
      if (request.current === controller) {
        request.current = null;
        setSaving(false);
      }
    }
  }

  const assistantHref = device && !page?.Devices ? "/console/assistant?" + new URLSearchParams({ device }) : undefined;

  return <div className="relative z-10 flex min-w-0 flex-1 flex-col" aria-busy={state.kind === "loading" || pending || saving}>
    <ConsoleHeader title={inventory?.Detail?.Name || page?.DeviceName || device || page?.Title || screenTitles[screen]} parents={parentsFor(screen, device)} summary={summary} navigation={navigation} actions={actions} assistantHref={assistantHref} />
    {applied?.error && <div className="px-4 pt-4 lg:px-6"><Alert role="alert" variant="destructive"><AlertDescription>{applied.error}</AlertDescription></Alert></div>}
    {page ? <PageBody page={page} screen={screen} onSubmit={submit} saving={saving} /> : state.kind === "loading" ?
      <div className="flex flex-col gap-4 py-4 md:gap-5 md:py-5" role="status" aria-label="Loading view">
        <div className="px-4 lg:px-6"><Skeleton className="h-24 w-full rounded-xl" /></div>
        <div className="px-4 lg:px-6"><Skeleton className="h-64 w-full rounded-xl" /></div>
      </div> :
      <div className="px-4 py-4 md:py-6 lg:px-6">
        <Alert role="alert" variant="destructive">
          <AlertTitle>{state.kind === "error" && state.status === 403 ? "Access denied" : "This view could not be loaded"}</AlertTitle>
          <AlertDescription><Button variant="outline" size="sm" onClick={requestRefresh}>Try again</Button></AlertDescription>
        </Alert>
      </div>}
  </div>;
}
