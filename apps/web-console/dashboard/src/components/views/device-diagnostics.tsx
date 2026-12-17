"use client";

import { useMemo, type FormEvent } from "react";
import { columnsFor, DataTable } from "@/components/data-table";
import { SectionCards } from "@/components/section-cards";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { StatusText } from "@/components/status-text";
import { formatCount } from "@/lib/format";
import { DeviceEmpty, DeviceNotFound, DeviceStatus, Fact, FactGrid, NextPage, Page, Warning, utc } from "./device-ui";

// DiagnosticsView and its rows mirror the Go view models in
// apps/web-console/diagnostics.go: PascalCase names, no JSON tags, and nil
// slices encoded as null.
export type DiagnosticProbeOption = { ID: string; Label: string; Description: string };
export type DiagnosticChoice = { Value: string; Label: string };
export type DiagnosticEvidenceRow = { ReferenceID: string; SHA256: string; SizeBytes: number };
export type DiagnosticEventRow = { At: string; From: string; To: string; Reason: string; By: string };

export type DiagnosticRow = {
  ID: string;
  ProbeID: string;
  ProbeLabel: string;
  Arguments: string;
  Status: string;
  StatusLabel: string;
  IssuedAt: string;
  ExpiresAt: string;
  RequestedBy: string;
  DeliveryCount: number;
  LastDispatchedAt: string;
  CancelRequested: boolean;
  Cancellable: boolean;
  CancelURL: string;
  TerminalReason: string;
  TerminalAt: string;
  HasResult: boolean;
  ResultState: string;
  ResultReason: string;
  ResultFinishedAt: string;
  ResultAcceptedAt: string;
  ReportedLate: boolean;
  Evidence: DiagnosticEvidenceRow[] | null;
  Events: DiagnosticEventRow[] | null;
};

export type DeviceDiagnostics = {
  State: "ready" | "empty" | "not-configured" | "not-found" | "invalid" | "error";
  DeviceID: string;
  DeviceURL: string;
  ActionURL: string;
  CanRequest: boolean;
  CSRFToken: string;
  NewAssignmentID: string;
  Probes: DiagnosticProbeOption[] | null;
  Lookbacks: DiagnosticChoice[] | null;
  Entries: DiagnosticChoice[] | null;
  Notice: string;
  NoticeKind: string;
  Rows: DiagnosticRow[] | null;
  NextURL: string;
  Paged: boolean;
};

// The forms are real posts to the console action URLs; the host takes the
// submit event and drives navigation itself.
export type DiagnosticSubmit = (event: FormEvent<HTMLFormElement>) => void | Promise<void>;

function RequestForm({ diagnostics, onSubmit }: { diagnostics: DeviceDiagnostics; onSubmit: DiagnosticSubmit }) {
  const probes = diagnostics.Probes ?? [];
  return <Card className="min-w-0">
    <form method="post" action={diagnostics.ActionURL} className="flex flex-1 flex-col gap-(--card-spacing)" onSubmit={onSubmit}>
      <input type="hidden" name="_csrf" value={diagnostics.CSRFToken} />
      <input type="hidden" name="assignment_id" value={diagnostics.NewAssignmentID} />
      <CardHeader className="items-center">
        <CardTitle className="text-sm font-semibold"><h2 id="request-diagnostic">Request a diagnostic</h2></CardTitle>
        <CardAction className="text-xs text-muted-foreground">1h expiry</CardAction>
      </CardHeader>
      <CardContent className="grid gap-4">
        <fieldset className="grid gap-2">
          <legend className="mb-1 text-sm font-medium">Probe</legend>
          {probes.map((probe, index) => <label key={probe.ID} className="flex items-baseline gap-2 text-sm">
            <input type="radio" name="probe_id" value={probe.ID} defaultChecked={index === 0} required className="size-4 translate-y-0.5 accent-primary" />
            <span><strong className="font-medium">{probe.Label}</strong> <small className="text-muted-foreground">{probe.Description}</small></span>
          </label>)}
        </fieldset>
        <div className="grid gap-4 sm:grid-cols-3">
          <div className="grid content-start gap-1.5">
            <Label htmlFor="diagnostic-component">Disk component ID (storage health)</Label>
            <Input id="diagnostic-component" name="component_id" defaultValue="storage:disk-0" pattern="storage:disk-([0-9]|[1-5][0-9]|6[0-3])" title="storage:disk-N, where N is the Windows disk number from 0 to 63" autoComplete="off" spellCheck={false} className="font-mono text-[13px]" />
          </div>
          <div className="grid content-start gap-1.5">
            <Label htmlFor="diagnostic-lookback">Error window (system errors)</Label>
            <NativeSelect id="diagnostic-lookback" name="lookback_seconds" className="w-full">
              {(diagnostics.Lookbacks ?? []).map((choice) => <NativeSelectOption key={choice.Value} value={choice.Value}>{choice.Label}</NativeSelectOption>)}
            </NativeSelect>
          </div>
          <div className="grid content-start gap-1.5">
            <Label htmlFor="diagnostic-entries">Event limit (system errors)</Label>
            <NativeSelect id="diagnostic-entries" name="max_entries" className="w-full">
              {(diagnostics.Entries ?? []).map((choice) => <NativeSelectOption key={choice.Value} value={choice.Value}>{choice.Label}</NativeSelectOption>)}
            </NativeSelect>
          </div>
        </div>
      </CardContent>
      <CardFooter className="pb-(--card-spacing)!"><Button type="submit">Request diagnostic</Button></CardFooter>
    </form>
  </Card>;
}

function CancelForm({ row, csrf, onSubmit }: { row: DiagnosticRow; csrf: string; onSubmit: DiagnosticSubmit }) {
  return <form method="post" action={row.CancelURL} className="diagnostic-cancel" onSubmit={onSubmit}>
    <input type="hidden" name="_csrf" value={csrf} />
    <Button type="submit" variant="outline" size="sm">Cancel diagnostic</Button>
  </form>;
}

function DiagnosticSheet({ row }: { row: DiagnosticRow }) {
  const evidence = row.Evidence ?? [];
  const events = row.Events ?? [];
  return <Sheet>
    <SheetTrigger asChild><Button type="button" variant="ghost" size="sm" aria-label={`Details for ${row.ProbeLabel} ${row.ID}`}>Details</Button></SheetTrigger>
    <SheetContent side="right" className="overflow-y-auto sm:max-w-xl">
      <SheetHeader>
        <SheetTitle>{row.ProbeLabel}</SheetTitle>
        <SheetDescription className="flex flex-wrap items-baseline gap-x-3">
          <DeviceStatus state={row.Status}>{row.StatusLabel}</DeviceStatus>
          {row.ReportedLate && <StatusText tone="warn">Reported after deadline</StatusText>}
        </SheetDescription>
      </SheetHeader>
      <div className="grid gap-5 px-4 pb-6">
        <FactGrid className="@xl/main:grid-cols-2">
          <Fact label="Assignment" className="col-span-2" valueClass="font-mono text-[13px] break-all">{row.ID}</Fact>
          <Fact label="Probe">{row.ProbeID}{row.Arguments && ` (${row.Arguments})`}</Fact>
          <Fact label="Requested by">{row.RequestedBy}</Fact>
          <Fact label="Issued at"><time>{row.IssuedAt}</time></Fact>
          <Fact label="Expires at"><time>{row.ExpiresAt}</time></Fact>
          <Fact label="Deliveries">{row.DeliveryCount}{row.LastDispatchedAt && <>, last <time>{row.LastDispatchedAt}</time></>}</Fact>
          {row.TerminalAt && <Fact label="Finished"><time>{row.TerminalAt}</time>{row.TerminalReason && ` (${row.TerminalReason})`}</Fact>}
        </FactGrid>
        {row.Status === "expired" && <Warning>Expired: the device did not finish before the deadline. No result is used from it.</Warning>}
        {row.Status === "failed" && <Warning>The probe ran and failed{row.ResultReason && ` (${row.ResultReason})`}. A failed probe is not a device fault finding.</Warning>}
        {row.ReportedLate && <Warning>
          The device finished at <time>{row.ResultFinishedAt}</time> and reported at <time>{row.ResultAcceptedAt}</time>, after the deadline, for example after reconnecting. The result is signed by the device and kept.
        </Warning>}
        {row.HasResult ? <div className="grid gap-2">
          <h3 className="text-sm font-medium">Device-signed result</h3>
          <FactGrid className="diagnostic-result @xl/main:grid-cols-2">
            <Fact label="Result">{row.ResultState}{row.ResultReason && ` (${row.ResultReason})`}</Fact>
            <Fact label="Finished at"><time>{row.ResultFinishedAt}</time></Fact>
            {row.ResultAcceptedAt && <Fact label="Received at"><time>{row.ResultAcceptedAt}</time></Fact>}
          </FactGrid>
          {evidence.length ? <ul className="diagnostic-evidence grid gap-1 text-xs">
            {evidence.map((item) => <li key={item.ReferenceID} className="break-all">{item.ReferenceID}, {item.SizeBytes} bytes, SHA-256 <span className="font-mono">{item.SHA256}</span></li>)}
          </ul> : <p className="text-sm text-muted-foreground">The result carries no evidence references.</p>}
        </div> : !row.TerminalAt && <p className="text-sm text-muted-foreground">No result yet. This page shows the stored status; reload to follow it.</p>}
        {events.length > 0 && <div className="grid gap-2">
          <h3 className="text-sm font-medium">Status history</h3>
          <ol className="diagnostic-events grid gap-1 text-xs">
            {events.map((event, index) => <li key={index}>
              <time>{event.At}</time>: {event.From && `${event.From} → `}{event.To} ({event.Reason}){event.By && ` by ${event.By}`}
            </li>)}
          </ol>
        </div>}
      </div>
    </SheetContent>
  </Sheet>;
}

const rowColumn = columnsFor<DiagnosticRow>();

function DiagnosticsTable({ rows, csrf, onSubmit }: { rows: DiagnosticRow[]; csrf: string; onSubmit: DiagnosticSubmit }) {
  const columns = useMemo(() => [
    rowColumn.accessor((row) => row.ProbeLabel, {
      id: "probe", header: "Diagnostic", filterFn: "includesString", sortFn: "alphanumeric", sortDescFirst: false, enableHiding: false,
      cell: ({ row }) => <span className="flex items-baseline gap-2 whitespace-nowrap">
        <span className="font-medium">{row.original.ProbeLabel}</span>
        <span className="font-mono text-[13px] text-muted-foreground">{row.original.ProbeID}{row.original.Arguments && ` (${row.original.Arguments})`}</span>
      </span>,
    }),
    rowColumn.display({
      id: "status", header: "Status", enableHiding: false,
      cell: ({ row }) => <span className="flex items-baseline gap-2 whitespace-nowrap">
        <DeviceStatus state={row.original.Status}>{row.original.StatusLabel}</DeviceStatus>
        {row.original.ReportedLate && <StatusText tone="warn" className="text-xs">Reported after deadline</StatusText>}
      </span>,
    }),
    rowColumn.accessor((row) => row.RequestedBy, { id: "requestedBy", header: "Requested by", sortFn: "alphanumeric", sortDescFirst: false, cell: ({ row }) => <span className="whitespace-nowrap">{row.original.RequestedBy}</span> }),
    rowColumn.accessor((row) => Date.parse(row.IssuedAt), {
      id: "issued", header: "Issued (UTC)", sortFn: "basic", sortDescFirst: true,
      cell: ({ row }) => <time className="font-mono text-[13px] whitespace-nowrap" dateTime={row.original.IssuedAt}>{utc(row.original.IssuedAt)}</time>,
    }),
    rowColumn.display({ id: "deliveries", header: "Deliveries", cell: ({ row }) => row.original.DeliveryCount }),
    rowColumn.display({
      id: "actions", header: () => <span className="sr-only">Actions</span>, enableHiding: false,
      cell: ({ row }) => <span className="flex items-center justify-end gap-1">
        {row.original.Cancellable && <CancelForm row={row.original} csrf={csrf} onSubmit={onSubmit} />}
        <DiagnosticSheet row={row.original} />
      </span>,
    }),
  ], [csrf, onSubmit]);
  return <DataTable label="Diagnostics" className="diagnostic-list" data={rows} columns={columns} getRowId={(row) => row.ID}
    search={{ column: "probe", placeholder: "Search diagnostics" }}
    align={{ deliveries: "right", actions: "right" }}
    columnLabels={{ requestedBy: "Requested by", issued: "Issued", deliveries: "Deliveries" }} empty="No diagnostics." />;
}

function statusGroup(status: string) {
  if (status === "succeeded") return "succeeded";
  if (status === "failed" || status === "expired") return "problem";
  if (status === "cancelled") return "stopped";
  return "open";
}

export function DiagnosticsView({ diagnostics, onSubmit }: { diagnostics: DeviceDiagnostics; onSubmit: DiagnosticSubmit }) {
  const notice = diagnostics.Notice && <Alert role={diagnostics.NoticeKind === "error" ? "alert" : "status"} variant={diagnostics.NoticeKind === "error" ? "destructive" : "default"}
    className="diagnostic-notice" data-kind={diagnostics.NoticeKind}><AlertDescription>{diagnostics.Notice}</AlertDescription></Alert>;
  switch (diagnostics.State) {
    case "error": return <Page>{notice}<DeviceEmpty title="Diagnostics could not be loaded" role="alert" href={diagnostics.ActionURL} link="Try again">
      The diagnostic store could not be read. This is not an empty list. No status is shown and no action is offered.
    </DeviceEmpty></Page>;
    case "not-configured": return <Page>{notice}<DeviceEmpty title="Diagnostics are not configured">
      This controller has no diagnostic signing key or deployment, so diagnostics cannot be requested or read.
    </DeviceEmpty></Page>;
    case "not-found": return <Page>{notice}<DeviceNotFound /></Page>;
    case "invalid": return <Page>{notice}<DeviceEmpty title="Diagnostic selection is not valid" href={diagnostics.ActionURL} link="Open diagnostics">
      The page cursor and query parameters must come from this page.
    </DeviceEmpty></Page>;
  }
  const rows = diagnostics.Rows ?? [];
  const count = (group: string) => rows.filter((row) => statusGroup(row.Status) === group).length;
  return <Page>
    {notice}
    {rows.length > 0 && <SectionCards items={[
      { label: "Diagnostics", value: formatCount(rows.length), summary: `${formatCount(rows.filter((row) => row.HasResult).length)} signed` },
      { label: "Succeeded", value: formatCount(count("succeeded")) },
      { label: "Failed or expired", value: formatCount(count("problem")) },
      { label: "In progress", value: formatCount(count("open")), summary: count("stopped") > 0 ? `${formatCount(count("stopped"))} cancelled` : undefined },
    ]} />}
    {diagnostics.CanRequest && <RequestForm diagnostics={diagnostics} onSubmit={onSubmit} />}
    {diagnostics.State === "empty" ? <DeviceEmpty title={`No diagnostics ${diagnostics.Paged ? "after this point" : "for this device"}`}>
      No diagnostic has been requested for this device. This is not evidence of health.
    </DeviceEmpty> : <>
      <DiagnosticsTable rows={rows} csrf={diagnostics.CSRFToken} onSubmit={onSubmit} />
      <NextPage href={diagnostics.NextURL} />
    </>}
  </Page>;
}
