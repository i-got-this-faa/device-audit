"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { ConsoleHeader, useConsoleWorkspace } from "@/components/console-workspace";
import { FleetOverview } from "@/components/fleet-overview";
import { isRecord, useConsoleData } from "@/lib/use-console-data";
import type { Snapshot } from "@/lib/dashboard";

function readSnapshot(value: unknown) {
  if (!isRecord(value) || !("condition" in value) || typeof value.evaluatedAt !== "string" ||
      !Array.isArray(value.counts) || !Array.isArray(value.rows) ||
      (value.state !== "ready" && value.state !== "empty" && value.state !== "not-configured")) return;
  return value as Snapshot;
}

export function ConsoleDashboard() {
  const { requestRefresh, session } = useConsoleWorkspace();
  const [view, setView] = useState("all");
  const [activeSignal, setActiveSignal] = useState("");
  const [activeSubsystem, setActiveSubsystem] = useState("");
  const [search, setSearch] = useState("");
  const [rosterTruncated, setRosterTruncated] = useState(false);
  const trimmedSearch = search.trim();
  const overviewURL = useMemo(() => {
    const params = new URLSearchParams();
    if (activeSignal) params.set("signal", activeSignal);
    if (activeSubsystem) params.set("subsystem", activeSubsystem);
    if (view !== "all") params.set("freshness", view);
    if (trimmedSearch && rosterTruncated) params.set("search", trimmedSearch);
    const qs = params.toString();
    return qs ? `/console/api/dashboard/overview?${qs}` : "/console/api/dashboard/overview";
  }, [activeSignal, activeSubsystem, view, trimmedSearch, rosterTruncated]);
  const { state, pending } = useConsoleData(overviewURL, readSnapshot, true);
  const snapshot = state.kind === "data" ? state.value : undefined;

  useEffect(() => {
    if (!snapshot || snapshot.state !== "ready") return;
    if (snapshot.moreRows > 0 || snapshot.total > snapshot.rows.length || snapshot.filter?.search) {
      setRosterTruncated(true);
    } else if (!snapshot.filter && snapshot.moreRows === 0) {
      setRosterTruncated(false);
    }
  }, [snapshot]);

  return <div className="relative z-10 flex min-w-0 flex-1 flex-col" aria-busy={state.kind === "loading" || pending}>
    <ConsoleHeader title="Needs action" />
    {snapshot?.state === "ready" ? (
      <FleetOverview
        snapshot={snapshot}
        view={view}
        onViewChange={setView}
        activeSignal={activeSignal}
        onSelectSignal={(sig) => {
          setActiveSignal(sig);
          if (sig) setActiveSubsystem("");
        }}
        activeSubsystem={activeSubsystem}
        onSelectSubsystem={(sub) => {
          setActiveSubsystem(sub);
          if (sub) setActiveSignal("");
        }}
        search={search}
        onSearchChange={setSearch}
        serverSearchEnabled={rosterTruncated}
        onClearFilter={() => {
          setActiveSignal("");
          setActiveSubsystem("");
          setSearch("");
          setView("all");
        }}
      />
    ) : state.kind === "loading" ?
      <div className="flex flex-col gap-4 py-4 md:gap-5 md:py-5" role="status" aria-label="Loading fleet status">
        <div className="px-4 lg:px-6"><Skeleton className="h-24 w-full rounded-xl" /></div>
        <div className="grid grid-cols-1 gap-4 px-4 lg:px-6 @3xl/main:grid-cols-2">
          <Skeleton className="h-[236px] rounded-xl" /><Skeleton className="h-[236px] rounded-xl" />
        </div>
        <div className="px-4 lg:px-6"><Skeleton className="h-64 w-full rounded-xl" /></div>
      </div> :
      <div className="px-4 py-4 md:py-6 lg:px-6">
        <Card className="max-w-lg" role={state.kind === "error" ? "alert" : undefined}>
          <CardHeader>
            <CardTitle><h2>{state.kind === "error" ? "Fleet status could not be loaded" : snapshot?.state === "empty" ? "No devices enrolled" : "No deployment configured"}</h2></CardTitle>
            {snapshot?.state === "not-configured" && <CardDescription>Configure a deployment to see its enrolled devices.</CardDescription>}
          </CardHeader>
          <CardContent className="flex flex-wrap gap-2">
            {snapshot?.state === "empty" && session.role === "admin" &&
              <Button asChild><Link href="/console/onboarding">Open Onboarding</Link></Button>}
            {state.kind === "error" ? <Button onClick={requestRefresh}>Try again</Button> :
              <Button asChild variant="outline"><Link href={snapshot?.state === "empty" ? "/console/devices" : "/console/devices?fixture=live"}>
                {snapshot?.state === "empty" ? "Open devices" : "Fixture examples"}
              </Link></Button>}
          </CardContent>
        </Card>
      </div>}
  </div>;
}
