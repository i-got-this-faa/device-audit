"use client";

import { useMemo, useState, type FormEvent } from "react";
import { ChevronLeftIcon, ChevronRightIcon } from "lucide-react";
import { ConsoleHeader, useConsoleWorkspace } from "@/components/console-workspace";
import { DeviceLink } from "@/components/device-name";
import { SectionCards, type Metric } from "@/components/section-cards";
import { StatusText, type Tone } from "@/components/status-text";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { adminRequest } from "@/lib/admin-request";
import {
  alertKindLabel,
  alertSeverityLabel,
  alertStateLabel,
  formatAlertAge,
  readAcknowledgeResponse,
  readAlertPage,
  type AlertItem,
  type AlertKind,
  type AlertSeverity,
  type AlertStateFilter,
} from "@/lib/alerts";
import { signInTarget } from "@/lib/console-routes";
import { formatCount } from "@/lib/format";
import { useConsoleData } from "@/lib/use-console-data";

const deviceKinds: readonly AlertKind[] = [
  "device_silent",
  "device_never_reported",
  "component_critical",
  "component_degraded",
  "hardware_changed",
];

function stateTone(state: AlertItem["state"]): Tone {
  switch (state) {
    case "resolved":
      return "good";
    case "acknowledged":
      return "idle";
    default:
      return "warn";
  }
}

export function AlertsView() {
  const { session, sessionExpired, requestRefresh } = useConsoleWorkspace();
  const isAdmin = session.role === "admin";

  const [stateFilter, setStateFilter] = useState<AlertStateFilter>("open");
  const [severityFilter, setSeverityFilter] = useState<"" | AlertSeverity>("");
  const [kindFilter, setKindFilter] = useState<"" | AlertKind>("");
  const [deviceDraft, setDeviceDraft] = useState("");
  const [deviceFilter, setDeviceFilter] = useState("");
  const [cursorStack, setCursorStack] = useState<string[]>([]);
  const [ackPendingId, setAckPendingId] = useState<number | null>(null);
  const [ackError, setAckError] = useState<{ message: string; status?: number }>();
  const [ackNotice, setAckNotice] = useState("");

  const activeCursor = cursorStack.length > 0 ? cursorStack[cursorStack.length - 1] : "";
  const availableKinds: readonly AlertKind[] = isAdmin ? [...deviceKinds, "controller_ops"] : deviceKinds;
  const effectiveKind = !isAdmin && kindFilter === "controller_ops" ? "" : kindFilter;

  const url = useMemo(() => {
    const params = new URLSearchParams();
    params.set("state", stateFilter);
    if (severityFilter) params.set("severity", severityFilter);
    if (effectiveKind) params.set("kind", effectiveKind);
    if (deviceFilter) params.set("device", deviceFilter);
    if (activeCursor) params.set("after", activeCursor);
    params.set("limit", "25");
    return `/console/api/alerts?${params.toString()}`;
  }, [stateFilter, severityFilter, effectiveKind, deviceFilter, activeCursor]);

  const { state, refresh, pending } = useConsoleData(url, readAlertPage, true);
  const page = state.kind === "data" ? state.value : undefined;

  const hasFilters = stateFilter !== "open" || severityFilter !== "" || effectiveKind !== "" || deviceFilter !== "";

  function resetPaging() {
    setCursorStack([]);
  }

  function clearFilters() {
    setStateFilter("open");
    setSeverityFilter("");
    setKindFilter("");
    setDeviceDraft("");
    setDeviceFilter("");
    setCursorStack([]);
  }

  function applyDeviceFilter(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setDeviceFilter(deviceDraft.trim());
    resetPaging();
  }

  async function acknowledge(alert: AlertItem) {
    if (!isAdmin || ackPendingId !== null) return;
    setAckPendingId(alert.id);
    setAckError(undefined);
    setAckNotice("");
    const result = await adminRequest(
      `/console/api/alerts/${encodeURIComponent(String(alert.id))}/acknowledge`,
      "POST",
      session.csrf_token,
      {},
      sessionExpired,
      {
        404: "This alert is no longer available. Refresh the list.",
        409: "This alert is already resolved.",
      },
    );
    setAckPendingId(null);
    if (!result.ok) {
      setAckError(result);
      return;
    }
    if (!readAcknowledgeResponse(result.raw)) {
      setAckError({ message: "Could not confirm acknowledgement. Refresh to check." });
      return;
    }
    setAckNotice(`Acknowledged alert #${alert.id}.`);
    requestRefresh();
    refresh();
  }

  const metrics: Metric[] = page
    ? [
        {
          label: "Open alerts",
          value: <StatusText tone={page.open_count > 0 ? (page.critical_count > 0 ? "bad" : "warn") : "good"}>{formatCount(page.open_count)}</StatusText>,
          summary: page.open_count === 0 ? "No active alerts" : "Unresolved across this deployment",
          onClick: () => {
            setStateFilter("open");
            setSeverityFilter("");
            resetPaging();
          },
          active: stateFilter === "open" && severityFilter === "",
        },
        {
          label: "Unacknowledged",
          value: <StatusText tone={page.unacknowledged_count > 0 ? "warn" : "good"}>{formatCount(page.unacknowledged_count)}</StatusText>,
          summary: "Waiting for review",
          onClick: () => {
            setStateFilter("unacknowledged");
            resetPaging();
          },
          active: stateFilter === "unacknowledged",
        },
        {
          label: "Critical",
          value: <StatusText tone={page.critical_count > 0 ? "bad" : "good"}>{formatCount(page.critical_count)}</StatusText>,
          summary: "Open critical alerts",
          onClick: () => {
            setStateFilter("open");
            setSeverityFilter(severityFilter === "critical" ? "" : "critical");
            resetPaging();
          },
          active: stateFilter === "open" && severityFilter === "critical",
        },
      ]
    : [];

  return (
    <div className="relative z-10 flex min-w-0 flex-1 flex-col" aria-busy={state.kind === "loading" || pending}>
      <ConsoleHeader title="Alerts" />
      <div className="flex min-w-0 flex-col gap-4 py-4 md:gap-5 md:py-5">
        {page && <SectionCards items={metrics} />}

        <div className="px-4 lg:px-6">
          <Card className="py-4">
            <CardContent className="flex flex-col gap-3">
              <form onSubmit={applyDeviceFilter} className="grid grid-cols-1 gap-3 sm:grid-cols-2 @4xl/main:grid-cols-5">
                <div className="grid gap-1.5">
                  <Label htmlFor="alerts-state">State</Label>
                  <NativeSelect
                    id="alerts-state"
                    value={stateFilter}
                    onChange={(event) => {
                      setStateFilter(event.target.value as AlertStateFilter);
                      resetPaging();
                    }}
                  >
                    <option value="open">Open</option>
                    <option value="unacknowledged">Unacknowledged</option>
                    <option value="acknowledged">Acknowledged</option>
                    <option value="resolved">Resolved</option>
                    <option value="all">All states</option>
                  </NativeSelect>
                </div>

                <div className="grid gap-1.5">
                  <Label htmlFor="alerts-severity">Severity</Label>
                  <NativeSelect
                    id="alerts-severity"
                    value={severityFilter}
                    onChange={(event) => {
                      setSeverityFilter(event.target.value as "" | AlertSeverity);
                      resetPaging();
                    }}
                  >
                    <option value="">All severities</option>
                    <option value="critical">Critical</option>
                    <option value="warning">Warning</option>
                  </NativeSelect>
                </div>

                <div className="grid gap-1.5">
                  <Label htmlFor="alerts-kind">Kind</Label>
                  <NativeSelect
                    id="alerts-kind"
                    value={effectiveKind}
                    onChange={(event) => {
                      setKindFilter(event.target.value as "" | AlertKind);
                      resetPaging();
                    }}
                  >
                    <option value="">All kinds</option>
                    {availableKinds.map((kind) => (
                      <option key={kind} value={kind}>{alertKindLabel(kind)}</option>
                    ))}
                  </NativeSelect>
                </div>

                <div className="grid gap-1.5">
                  <Label htmlFor="alerts-device">Device ID</Label>
                  <Input
                    id="alerts-device"
                    type="search"
                    value={deviceDraft}
                    onChange={(event) => {
                      setDeviceDraft(event.target.value);
                      if (event.target.value === "" && deviceFilter !== "") {
                        setDeviceFilter("");
                        resetPaging();
                      }
                    }}
                    placeholder="device:id"
                    className="font-mono text-[13px]"
                  />
                </div>

                <div className="flex items-end gap-2">
                  <Button type="submit" variant="outline">Apply</Button>
                  {hasFilters && (
                    <Button type="button" variant="ghost" onClick={clearFilters}>Clear</Button>
                  )}
                </div>
              </form>
              {!isAdmin && (
                <p className="text-xs text-muted-foreground">
                  Viewers can read device alerts. Administrators can acknowledge alerts and view controller operational alerts.
                </p>
              )}
            </CardContent>
          </Card>
        </div>

        {ackError && (
          <div className="px-4 lg:px-6">
            <Alert role="alert" variant="destructive">
              <AlertDescription className="flex flex-wrap items-center gap-2">
                <span>{ackError.message}</span>
                {ackError.status === 403 && (
                  <a href={signInTarget(location.pathname)} className="underline underline-offset-4">Sign in again</a>
                )}
              </AlertDescription>
            </Alert>
          </div>
        )}
        <span role="status" className="sr-only">{ackNotice}</span>

        {state.kind === "loading" ? (
          <div className="flex flex-col gap-4 px-4 lg:px-6" role="status" aria-label="Loading alerts">
            <Skeleton className="h-24 w-full rounded-xl" />
            <Skeleton className="h-64 w-full rounded-xl" />
          </div>
        ) : state.kind === "error" ? (
          <div className="px-4 lg:px-6">
            <Card className="max-w-lg" role="alert">
              <CardHeader>
                <CardTitle><h2>Alerts could not be loaded</h2></CardTitle>
                <CardDescription>
                  {state.status === 400
                    ? "Check the device ID filter and try again."
                    : state.status === 403
                      ? "You do not have permission to view this alert filter."
                      : "The controller could not return alerts right now."}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-wrap gap-2">
                <Button type="button" onClick={refresh}>Try again</Button>
                {hasFilters && <Button type="button" variant="outline" onClick={clearFilters}>Clear filters</Button>}
              </CardContent>
            </Card>
          </div>
        ) : page && page.alerts.length === 0 ? (
          <div className="px-4 lg:px-6">
            <Card className="max-w-lg">
              <CardHeader>
                <CardTitle><h2>{hasFilters ? "No matching alerts" : "No open alerts"}</h2></CardTitle>
                <CardDescription>
                  {hasFilters
                    ? "No alerts match the selected filters."
                    : "All enrolled devices and checked components are currently clear."}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-wrap gap-2">
                {hasFilters ? (
                  <Button type="button" variant="outline" onClick={clearFilters}>Clear filters</Button>
                ) : (
                  <Button type="button" variant="outline" onClick={() => { setStateFilter("all"); resetPaging(); }}>
                    Show alert history
                  </Button>
                )}
              </CardContent>
            </Card>
          </div>
        ) : page ? (
          <div className="flex flex-col gap-3 px-4 lg:px-6">
            <div className="overflow-hidden rounded-lg border bg-card/88 shadow-2xs backdrop-blur-[2px]">
              <Table aria-label="Alerts">
                <TableHeader className="bg-muted/60">
                  <TableRow>
                    <TableHead>Severity</TableHead>
                    <TableHead>Alert</TableHead>
                    <TableHead>Device</TableHead>
                    <TableHead>Component</TableHead>
                    <TableHead>State</TableHead>
                    <TableHead className="text-right">Opened</TableHead>
                    <TableHead className="text-right">Last seen</TableHead>
                    {isAdmin && <TableHead className="text-right">Action</TableHead>}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {page.alerts.map((alert) => (
                    <TableRow key={alert.id}>
                      <TableCell>
                        <StatusText state={alert.severity}>{alertSeverityLabel(alert.severity)}</StatusText>
                      </TableCell>
                      <TableCell className="min-w-52 max-w-sm whitespace-normal">
                        <div className="font-medium text-foreground">{alertKindLabel(alert.kind)}</div>
                        <div className="text-xs text-muted-foreground">{alert.summary}</div>
                      </TableCell>
                      <TableCell className="min-w-40 whitespace-nowrap">
                        {alert.device_id ? (
                          <DeviceLink
                            id={alert.device_id}
                            name={alert.device_name ?? undefined}
                            href={`/console/devices/${encodeURIComponent(alert.device_id)}`}
                          />
                        ) : (
                          <span className="text-xs text-muted-foreground">Controller</span>
                        )}
                      </TableCell>
                      <TableCell>
                        {alert.component ? (
                          <span className="font-mono text-[13px]">{alert.component}</span>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell>
                        <div className="grid gap-0.5">
                          <StatusText tone={stateTone(alert.state)}>{alertStateLabel(alert.state)}</StatusText>
                          {alert.acknowledged_by && (
                            <span className="text-xs text-muted-foreground">by {alert.acknowledged_by}</span>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="text-right font-mono text-xs text-muted-foreground tabular-nums" title={alert.opened_at}>
                        {formatAlertAge(alert.opened_at)}
                      </TableCell>
                      <TableCell className="text-right font-mono text-xs text-muted-foreground tabular-nums" title={alert.last_seen_at}>
                        {formatAlertAge(alert.last_seen_at)}
                      </TableCell>
                      {isAdmin && (
                        <TableCell className="text-right">
                          {alert.state === "open" ? (
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              disabled={ackPendingId !== null}
                              onClick={() => void acknowledge(alert)}
                            >
                              {ackPendingId === alert.id ? "Saving…" : "Acknowledge"}
                            </Button>
                          ) : (
                            <span className="text-xs text-muted-foreground">—</span>
                          )}
                        </TableCell>
                      )}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>

            {(cursorStack.length > 0 || page.next_after !== null) && (
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs text-muted-foreground tabular-nums">
                  Page {cursorStack.length + 1}
                </span>
                <div className="flex items-center gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={cursorStack.length === 0 || pending}
                    onClick={() => setCursorStack((stack) => stack.slice(0, -1))}
                  >
                    <ChevronLeftIcon aria-hidden="true" />
                    Previous
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={page.next_after === null || pending}
                    onClick={() => {
                      if (page.next_after) setCursorStack((stack) => [...stack, page.next_after!]);
                    }}
                  >
                    Next
                    <ChevronRightIcon aria-hidden="true" />
                  </Button>
                </div>
              </div>
            )}
          </div>
        ) : null}
      </div>
    </div>
  );
}
