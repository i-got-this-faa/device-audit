"use client";

import { useState } from "react";
import Link from "next/link";
import { ArrowRightIcon } from "lucide-react";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { DeviceLink } from "@/components/device-name";
import { StatusText } from "@/components/status-text";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
} from "@/lib/alerts";
import { signInTarget } from "@/lib/console-routes";
import { formatCount } from "@/lib/format";
import { useConsoleData } from "@/lib/use-console-data";

export function NeedsAttentionAlerts() {
  const { session, sessionExpired, requestRefresh } = useConsoleWorkspace();
  const { state, refresh } = useConsoleData("/console/api/alerts?state=open&limit=5", readAlertPage, true);
  const [ackPendingId, setAckPendingId] = useState<number | null>(null);
  const [ackError, setAckError] = useState<{ message: string; status?: number }>();
  const [ackNotice, setAckNotice] = useState("");
  const isAdmin = session.role === "admin";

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
        404: "This alert is no longer available. Refresh to update.",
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
    setAckNotice(`Acknowledged ${alertKindLabel(alert.kind).toLowerCase()} alert.`);
    requestRefresh();
    refresh();
  }

  if (state.kind === "loading") {
    return (
      <div className="px-4 lg:px-6" role="status" aria-label="Loading alerts">
        <Skeleton className="h-28 w-full rounded-xl" />
      </div>
    );
  }

  if (state.kind === "error") {
    if (state.status === 404) return null;
    return (
      <div className="px-4 lg:px-6">
        <Card data-dashboard-alerts="true" role="alert">
          <CardHeader className="items-center">
            <CardTitle><h2 className="text-sm font-semibold">Needs attention</h2></CardTitle>
            <CardAction>
              <Button type="button" variant="outline" size="sm" onClick={refresh}>Try again</Button>
            </CardAction>
          </CardHeader>
          <CardContent className="text-sm text-muted-foreground">
            Open alerts could not be loaded right now.
          </CardContent>
        </Card>
      </div>
    );
  }

  const page = state.value;

  return (
    <div className="px-4 lg:px-6">
      <Card data-dashboard-alerts="true" className="gap-3 py-4">
        <CardHeader className="items-center">
          <CardTitle><h2 className="text-sm font-semibold">Needs attention</h2></CardTitle>
          <CardDescription>
            {page.open_count === 0
              ? "No open alerts."
              : `${formatCount(page.open_count)} open${page.critical_count > 0 ? ` · ${formatCount(page.critical_count)} critical` : ""}${page.unacknowledged_count > 0 ? ` · ${formatCount(page.unacknowledged_count)} unacknowledged` : ""}`}
          </CardDescription>
          <CardAction>
            <Link href="/console/alerts" className="inline-flex items-center gap-1 text-xs font-medium text-chart-1 hover:underline">
              {page.open_count > 0 ? "View all alerts" : "Open alerts"}
              <ArrowRightIcon className="size-3.5" aria-hidden="true" />
            </Link>
          </CardAction>
        </CardHeader>
        {ackError && (
          <CardContent className="pt-0">
            <p role="alert" className="text-sm text-destructive">
              {ackError.message}
              {ackError.status === 403 && (
                <>
                  {" "}
                  <a href={signInTarget(location.pathname)} className="underline underline-offset-4">Sign in again</a>
                </>
              )}
            </p>
          </CardContent>
        )}
        <span role="status" className="sr-only">{ackNotice}</span>
        {page.alerts.length > 0 && (
          <CardContent className="pt-0">
            <Table aria-label="Needs attention alerts">
              <TableHeader>
                <TableRow>
                  <TableHead>Severity</TableHead>
                  <TableHead>Alert</TableHead>
                  <TableHead>Device</TableHead>
                  <TableHead>State</TableHead>
                  <TableHead className="text-right">Opened</TableHead>
                  {isAdmin && <TableHead className="text-right">Action</TableHead>}
                </TableRow>
              </TableHeader>
              <TableBody>
                {page.alerts.map((alert) => (
                  <TableRow key={alert.id}>
                    <TableCell>
                      <StatusText state={alert.severity}>{alertSeverityLabel(alert.severity)}</StatusText>
                    </TableCell>
                    <TableCell className="min-w-52 max-w-xs whitespace-normal">
                      <div className="font-medium text-foreground">{alertKindLabel(alert.kind)}</div>
                      <div className="truncate text-xs text-muted-foreground" title={alert.summary}>
                        {alert.component ? <span className="font-mono">{alert.component} · </span> : null}
                        {alert.summary}
                      </div>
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
                      <StatusText tone={alert.state === "acknowledged" ? "idle" : "warn"}>
                        {alertStateLabel(alert.state)}
                      </StatusText>
                    </TableCell>
                    <TableCell className="text-right font-mono text-xs text-muted-foreground tabular-nums" title={alert.opened_at}>
                      {formatAlertAge(alert.opened_at)}
                    </TableCell>
                    {isAdmin && (
                      <TableCell className="text-right">
                        {alert.state === "open" ? (
                          <Button
                            type="button"
                            variant="outline"
                            size="xs"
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
          </CardContent>
        )}
      </Card>
    </div>
  );
}
