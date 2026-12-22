"use client";

import { useEffect, useState } from "react";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { dashboardRequest } from "@/lib/dashboard";
import { Fact, FactGrid, utc } from "./device-ui";

type Serial = { value: string | null; reason: string };
type Hardware = { manufacturer: string; model: string; serial?: Serial };
type Snapshot = {
  received_at: string;
  serials_withheld: boolean;
  system: Hardware & { board_serial?: Serial; chassis_serial?: Serial };
  components: (Hardware & { id: string; part_number: string })[];
  incomplete_types: string[];
  changes: { component_id: string; kind: string; seen_at: string }[];
};

function serialText(serial?: Serial) {
  if (serial?.value) return serial.value;
  if (serial?.reason === "placeholder") return "Firmware placeholder";
  if (serial?.reason === "not_collected") return "Not collected";
  return "Not reported";
}

function IdentityDetails({ data }: { data: Snapshot }) {
  const { session } = useConsoleWorkspace();
  const showSerials = !data.serials_withheld && session.role === "admin";
  const { system } = data;
  return <>
    <p className="text-muted-foreground">
      Last updated <time dateTime={data.received_at}>{utc(data.received_at)} UTC</time>.
      {!showSerials && " Only administrators can see serial numbers."}
    </p>
    <FactGrid>
      <Fact label="System">{[system.manufacturer, system.model].filter(Boolean).join(" ") || "Not reported"}</Fact>
      {showSerials && <>
        <Fact label="System serial">{serialText(system.serial)}</Fact>
        <Fact label="Board serial">{serialText(system.board_serial)}</Fact>
        <Fact label="Chassis serial">{serialText(system.chassis_serial)}</Fact>
      </>}
    </FactGrid>
    {data.incomplete_types.length > 0 && <p>Some {data.incomplete_types.join(", ")} details could not be collected.</p>}
    {data.components.length > 0 && <Table aria-label="Reported hardware">
      <TableHeader><TableRow>
        <TableHead>Component</TableHead><TableHead>Manufacturer</TableHead><TableHead>Model</TableHead>
        <TableHead>Part number</TableHead>{showSerials && <TableHead>Serial number</TableHead>}
      </TableRow></TableHeader>
      <TableBody>{data.components.map(part => <TableRow key={part.id}>
        <TableCell className="font-mono text-[13px]">{part.id}</TableCell>
        <TableCell>{part.manufacturer || "—"}</TableCell><TableCell>{part.model || "—"}</TableCell>
        <TableCell>{part.part_number || "—"}</TableCell>
        {showSerials && <TableCell className="font-mono text-[13px]">{serialText(part.serial)}</TableCell>}
      </TableRow>)}</TableBody>
    </Table>}
    {data.changes.length > 0 && <details>
      <summary className="cursor-pointer font-medium">Recent hardware changes ({data.changes.length})</summary>
      <ol className="mt-2 divide-y">{data.changes.map((change, i) =>
        <li key={i} className="flex flex-wrap justify-between gap-x-4 py-1.5">
          <span className="break-all">{change.component_id} {change.kind}</span>
          <time className="text-muted-foreground tabular-nums" dateTime={change.seen_at}>{utc(change.seen_at)} UTC</time>
        </li>)}</ol>
    </details>}
  </>;
}

export function HardwareIdentity({ deviceId }: { deviceId: string }) {
  const { revision, sessionExpired, session } = useConsoleWorkspace();
  const [data, setData] = useState<Snapshot | string>("Loading hardware details…");
  useEffect(() => {
    const controller = new AbortController();
    const path = "/console/api/hardware-identity?" + new URLSearchParams({ device_id: deviceId });
    dashboardRequest(path, controller.signal).then(async response => {
      if (response.status === 401) return sessionExpired();
      const result = response.ok ? await response.json() : response.status === 404
        ? "No hardware identity reported yet." : "Hardware details are unavailable.";
      if (!controller.signal.aborted) setData(result);
    }).catch(() => {
      if (!controller.signal.aborted) setData("Hardware details are unavailable.");
    });
    return () => controller.abort();
  }, [deviceId, revision, session.role, sessionExpired]);

  return <Card className="min-w-0 gap-2 py-3.5">
    <CardHeader className="pb-0">
      <CardTitle className="text-sm font-semibold"><h2>Serial numbers and hardware changes</h2></CardTitle>
    </CardHeader>
    <CardContent className="min-w-0 space-y-3 text-sm">
      {typeof data === "string" ? <p className="text-muted-foreground">{data}</p> : <IdentityDetails data={data} />}
    </CardContent>
  </Card>;
}
