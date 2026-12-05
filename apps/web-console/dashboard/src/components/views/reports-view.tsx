"use client";

import { utc } from "@/components/views/device-ui";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import Link from "next/link";
import { Bar, BarChart, CartesianGrid, Cell, ErrorBar, LabelList, XAxis, YAxis } from "recharts";
import { columnsFor, DataTable } from "@/components/data-table";
import { SectionCards } from "@/components/section-cards";
import { StatusText, toneOf, type Tone } from "@/components/status-text";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartLegend, ChartLegendContent, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import type { AuditManifestReferenceRow, LifecycleManifestRow } from "@/components/views/lifecycle-view";
import {
  chartRowClass, colors, dash, FactList, FactsCard, linkClass, monoClass, Padded, Page, ReasonList, ReportState, TableSection,
} from "@/components/views/reports-kit";
import { Notice, formatCount, humanize, list, parseDecimal, type List } from "@/components/views/view-kit";
import { percent } from "@/lib/format";

const toneFill: Record<Tone, string> = { good: colors.good, warn: colors.warn, bad: colors.bad, idle: colors.idle, revoked: "var(--status-revoked)" };

// ---------- Audit manifests ----------

export type AuditManifestDetailViewData = {
  Row: LifecycleManifestRow; CommitmentSHA: string; ManifestSHA: string; ControllerKeyID: string;
  CreatedBy: string; CheckedAt: string; SignatureValid: boolean; References: List<AuditManifestReferenceRow>;
};

export type AuditData = {
  AccessDenied: boolean; DeniedTitle: string; DeniedMessage: string; ErrorBanner: string;
  Manifests: List<LifecycleManifestRow>; Detail: AuditManifestDetailViewData | null;
};

const verdicts: Record<string, [label: string, state: string, explanation: string]> = {
  verified: ["Finalized and verified", "current", "The evidence was recomputed, the commitment matches and two nodes agree it is finalized on chain. This shows integrity and finality only, not that an endpoint reported truthfully."],
  pending: ["Pending finality", "blocked", "The anchor is not final yet. It may still finalize; refresh later. Nothing is verified."],
  reverted: ["Reverted", "denied", "The anchoring transaction failed, was reorganized away or can no longer land. The manifest is not anchored."],
  wrong_digest: ["Digest mismatch", "denied", "A recomputed digest differs from the recorded or on-chain commitment. Do not rely on this anchor."],
  wrong_chain: ["Wrong chain or contract", "denied", "The anchor request or node does not match the pinned chain and registry contract."],
  evidence_missing: ["Evidence missing", "denied", "The manifest or a referenced record is absent, so the commitment cannot be recomputed."],
  evidence_expired: ["Evidence expired", "denied", "The manifest or a record is past retention, so its bytes cannot be recomputed. The receipt is not shown as verified."],
  evidence_invalid: ["Evidence invalid", "denied", "A manifest or device signature does not verify, or its signer is unknown."],
  unverified: ["Not verified", "blocked", "The chain could not be checked or nodes disagree, or no anchor was requested. No verdict is implied."],
};
const httpStates: Record<number, [label: string, explanation: string]> = {
  401: ["Session ended", "Sign in again to run verification."],
  403: ["Not permitted", "Administrator access is required to run chain verification."],
  404: ["Manifest or verifier not found", "The manifest does not exist, or this controller does not serve chain verification. No result is shown."],
  503: ["Verification not configured", "This controller has no chain receipt verifier configured, so no chain result is available."],
};

export type ChainVerification = {
  verdict: string; reason?: string; evidence_status?: string; anchor_state?: string; adapter_id?: string;
  commitment_id?: string; chain_commitment_sha256?: string; transaction_reference?: string;
  finality_verified_at?: string; checked_at?: string; scope?: string; endpoint_truthfulness?: string;
  references?: { reference_id: string; status: string; reason?: string }[];
};

type ChainResult =
  | { kind: "checking" }
  | { kind: "http"; status: number }
  | { kind: "network" }
  | { kind: "result"; data: ChainVerification };

function ChainVerificationPanel({ manifestID }: { manifestID: string }) {
  const [result, setResult] = useState<ChainResult>({ kind: "checking" });
  const run = useRef<AbortController | null>(null);

  const verify = useCallback(async () => {
    run.current?.abort();
    const controller = new AbortController();
    run.current = controller;
    setResult({ kind: "checking" });
    try {
      const response = await fetch(`/console/api/audit-manifests/${encodeURIComponent(manifestID)}/anchor/verification`, {
        credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" }, signal: controller.signal,
      });
      const next: ChainResult = response.ok ? { kind: "result", data: await response.json() as ChainVerification } : { kind: "http", status: response.status };
      if (!controller.signal.aborted) setResult(next);
    } catch {
      if (!controller.signal.aborted) setResult({ kind: "network" });
    }
  }, [manifestID]);

  useEffect(() => {
    void verify();
    return () => run.current?.abort();
  }, [verify]);

  let badge: [label: string, state: string, verdict: string];
  let explanation: string;
  let details: ReactNode = null;
  if (result.kind === "checking") {
    badge = ["Checking…", "checking", "checking"];
    explanation = "Contacting the verification service. Chain nodes are read live, so this can take a moment.";
  } else if (result.kind === "network") {
    badge = ["Verification unreachable", "denied", "network-error"];
    explanation = "The verification request failed. No result is shown; try again.";
  } else if (result.kind === "http") {
    const [label, text] = httpStates[result.status] ?? [`Verification failed (HTTP ${result.status})`, "The verification service returned an error. No result is shown."];
    badge = [label, result.status === 503 ? "blocked" : "denied", `http-${result.status}`];
    explanation = text;
  } else {
    const data = result.data;
    const [label, state, text] = verdicts[data.verdict] ?? ["Unrecognized result", "blocked", "The service returned a verdict this console does not recognise, so nothing is verified."];
    badge = [label, state, data.verdict];
    explanation = text;
    const references = Array.isArray(data.references) ? data.references : [];
    details = <>
      <FactList className="@xl/main:grid-cols-3" items={[
        ["Verdict", `${data.verdict}${data.reason ? ` (${data.reason})` : ""}`, true],
        ["Off-chain evidence", data.evidence_status || "unknown", true],
        ["Anchor state", data.anchor_state || "unverified", true],
        ["Chain adapter", data.adapter_id || "none", true],
        ["Commitment ID", data.commitment_id || "none", true],
        ["Chain commitment", data.chain_commitment_sha256 || "not computed", true],
        ["Transaction", data.transaction_reference || "none", true],
        ["Finality verified at", data.finality_verified_at ? new Date(data.finality_verified_at).toISOString() : "not finalized", true],
        ["Checked at", data.checked_at || "unknown", true],
        ["Scope", `${data.scope || "integrity_only"} · endpoint truthfulness ${data.endpoint_truthfulness || "not_established"}`, true],
      ]} />
      {references.length > 0 && <ul className="grid gap-1 text-xs">
        {references.map((reference) => <li key={reference.reference_id}><span className={monoClass}>{reference.reference_id}</span>: {reference.status}{reference.reason ? ` (${reference.reason})` : ""}</li>)}
      </ul>}
    </>;
  }

  return <Card data-chain-verification="true" data-manifest-id={manifestID} aria-labelledby="chain-verification-heading" role="region">
    <CardHeader>
      <CardTitle><h3 id="chain-verification-heading" className="text-base font-semibold">Chain receipt and finality</h3></CardTitle>
      <CardDescription>Recompute the commitment and verify the receipt against two chain nodes.</CardDescription>
      <CardAction>
        <Button type="button" size="sm" variant="outline" disabled={result.kind === "checking"} onClick={() => void verify()} data-chain-verify-button>Verify now</Button>
      </CardAction>
    </CardHeader>
    <CardContent className="grid gap-3" data-chain-verify-result data-state={badge[1]} aria-live="polite">
      <p className="text-sm"><span data-verdict={badge[2]}><StatusText state={badge[1]}>{badge[0]}</StatusText></span> <span className="text-muted-foreground">{explanation}</span></p>
      {details}
    </CardContent>
  </Card>;
}

const refColumn = columnsFor<AuditManifestReferenceRow>();
const refColumns = [
  refColumn.accessor("ReferenceID", {
    header: "Reference", filterFn: "includesString", sortFn: "alphanumeric", enableHiding: false,
    cell: ({ row }) => <span className="grid">
      <span className={`${monoClass} font-medium`}>{row.original.ReferenceID}</span>
      <span className="max-w-48 truncate font-mono text-xs text-muted-foreground" title={row.original.SHA256}>{row.original.SHA256}</span>
    </span>,
  }),
  refColumn.accessor("Kind", { header: "Kind", sortFn: "alphanumeric" }),
  refColumn.accessor("DeviceID", {
    header: "Device", enableSorting: false,
    cell: ({ row }) => <Link className={`${monoClass} ${linkClass}`} href={row.original.DeviceLifecycleURL}>{row.original.DeviceID}</Link>,
  }),
  refColumn.accessor("MethodologyVersion", {
    id: "methodology", header: "Methodology", enableSorting: false,
    cell: ({ row }) => <span className="grid font-mono text-xs"><span>{row.original.MethodologyVersion}</span><span className="text-muted-foreground">{row.original.SchemaVersion}</span></span>,
  }),
  refColumn.accessor("ModelVersion", { id: "model", header: "Model", enableSorting: false }),
  refColumn.accessor("CheckStatus", {
    id: "verification", header: "Verification", enableSorting: false,
    cell: ({ row }) => <StatusText state={row.original.CheckClass}>{row.original.CheckStatus}</StatusText>,
  }),
  refColumn.accessor("CheckReason", {
    id: "reason", header: "Reason", enableSorting: false,
    cell: ({ row }) => row.original.CheckReason ? <span className={monoClass}>{row.original.CheckReason}</span> : dash,
  }),
];

const refConfig = {
  passed: { label: "Check passed", color: colors.good },
  failed: { label: "Check failed", color: colors.bad },
} satisfies ChartConfig;

function ReferenceChart({ references }: { references: AuditManifestReferenceRow[] }) {
  const byKind = new Map<string, { kind: string; passed: number; failed: number }>();
  for (const reference of references) {
    const entry = byKind.get(reference.Kind) ?? { kind: reference.Kind, passed: 0, failed: 0 };
    if (reference.CheckClass === "current") entry.passed += 1; else entry.failed += 1;
    byKind.set(reference.Kind, entry);
  }
  const data = [...byKind.values()];
  if (!data.length) return null;
  return <Card className="flex flex-col">
    <CardHeader>
      <CardTitle>Reference checks by kind</CardTitle>
      <CardDescription>Live off-chain checks of the signed evidence basis</CardDescription>
    </CardHeader>
    <CardContent className="flex-1">
      <ChartContainer config={refConfig} className="aspect-auto w-full" style={{ height: 70 + data.length * 36 }} aria-label="Reference checks by kind">
        <BarChart accessibilityLayer data={data} layout="vertical" margin={{ left: 0, right: 16 }}>
          <CartesianGrid horizontal={false} />
          <YAxis dataKey="kind" type="category" tickLine={false} axisLine={false} width={110} tickMargin={8} />
          <XAxis type="number" allowDecimals={false} hide />
          <ChartTooltip cursor={false} content={<ChartTooltipContent />} />
          <ChartLegend content={<ChartLegendContent />} />
          <Bar dataKey="passed" stackId="checks" fill="var(--color-passed)" radius={[5, 0, 0, 5]} isAnimationActive={false}>
            <LabelList dataKey="passed" position="insideLeft" offset={8} className="fill-white" fontSize={12} />
          </Bar>
          <Bar dataKey="failed" stackId="checks" fill="var(--color-failed)" radius={[0, 5, 5, 0]} isAnimationActive={false} />
        </BarChart>
      </ChartContainer>
    </CardContent>
  </Card>;
}

function ManifestDetail({ detail }: { detail: AuditManifestDetailViewData }) {
  const row = detail.Row;
  const references = list(detail.References);
  const passed = references.filter((reference) => reference.CheckClass === "current").length;
  const devices = new Set(references.map((reference) => reference.DeviceID)).size;
  return <Page>
    <Padded className="grid grid-cols-1 gap-4">
      <Card>
        <CardHeader>
          <CardTitle><h2 className="text-lg font-semibold">Manifest <span className="font-mono">{row.ManifestID}</span></h2></CardTitle>
          <CardDescription>
            Verification recomputes signature, manifest digest, evidence digests and retention on every load. It shows stored off-chain integrity (<span className={monoClass}>{row.Scope}</span>), not endpoint truthfulness (<span className={monoClass}>{row.EndpointTruthfulness}</span>).
          </CardDescription>
          <CardAction><StatusText state={row.StatusClass}>{row.EvidenceStatus}</StatusText></CardAction>
        </CardHeader>
      </Card>
      {row.VerifyError ? <Notice error><strong>Audit manifest verification refused:</strong> {row.VerifyError}</Notice>
        : row.EvidenceStatus !== "verified" && <Notice error><strong>Verification failed ({row.EvidenceStatus}):</strong> One or more signed evidence checks failed verification and cannot be relied upon.</Notice>}
    </Padded>

    <SectionCards items={[
      { label: "Reference checks passed", value: `${percent(passed, references.length)}%`, summary: `${formatCount(passed)} of ${formatCount(references.length)} references`, detail: "Live off-chain checks on this load" },
      { label: "Evidence references", value: formatCount(row.EvidenceCount), summary: `${formatCount(devices)} device(s)`, detail: "Signed evidence in the basis" },
      { label: "Anchor", value: row.AnchorState, summary: row.AnchorSummary || "No anchor summary", detail: "Finality is checked below" },
      { label: "Valid until", value: row.ExpiresAt.slice(0, 10), summary: `Created ${row.CreatedAt}`, detail: `By ${detail.CreatedBy}` },
    ]} />

    <Padded>
      <FactsCard title="Commitment" description={`Policy ${row.PolicyVersion}, checked ${detail.CheckedAt}`} items={[
        ["Commitment ID", row.CommitmentID, true], ["Commitment SHA-256", detail.CommitmentSHA, true],
        ["Manifest SHA-256", detail.ManifestSHA, true], ["Controller key ID", detail.ControllerKeyID, true],
      ]} className="@xl/main:grid-cols-2" />
    </Padded>

    <Padded><ChainVerificationPanel key={row.ManifestID} manifestID={row.ManifestID} /></Padded>

    <div className={chartRowClass}><ReferenceChart references={references} /></div>

    <Padded>
      <TableSection id="manifest-references" title="Basis and reference verification">
        <DataTable label="Signed evidence basis" data={references} columns={refColumns} getRowId={(item) => item.ReferenceID}
          search={{ column: "ReferenceID", placeholder: "Search references" }} empty="No references recorded." />
      </TableSection>
    </Padded>
  </Page>;
}

const manifestColumn = columnsFor<LifecycleManifestRow>();
const manifestColumns = [
  manifestColumn.accessor("ManifestID", {
    header: "Manifest", filterFn: "includesString", sortFn: "alphanumeric", enableHiding: false,
    cell: ({ row }) => <span className="grid">
      <Link className={`${monoClass} font-medium ${linkClass}`} href={row.original.URL}>{row.original.ManifestID}</Link>
      <span className="max-w-48 truncate font-mono text-xs text-muted-foreground" title={`Commitment ${row.original.CommitmentID}`}>{row.original.CommitmentID}</span>
    </span>,
  }),
  manifestColumn.accessor("EvidenceStatus", {
    id: "verification", header: "Verification", enableSorting: false,
    cell: ({ row }) => <span className="grid">
      <StatusText state={row.original.StatusClass}>{row.original.EvidenceStatus}</StatusText>
      {row.original.VerifyError && <span className="text-xs text-status-bad" role="alert">Verification denied or failed: {row.original.VerifyError}</span>}
    </span>,
  }),
  manifestColumn.accessor("Scope", { id: "scope", header: "Scope", enableSorting: false, cell: ({ row }) => <span className={monoClass}>{row.original.Scope}</span> }),
  manifestColumn.accessor("EndpointTruthfulness", { id: "truthfulness", header: "Endpoint truthfulness", enableSorting: false, cell: ({ row }) => <span className={monoClass}>{row.original.EndpointTruthfulness}</span> }),
  manifestColumn.accessor("AnchorState", {
    id: "anchor", header: "Anchor", enableSorting: false,
    cell: ({ row }) => <span className="grid"><span className={monoClass}>{row.original.AnchorState}</span>{row.original.AnchorSummary && <span className="text-xs text-muted-foreground">{row.original.AnchorSummary}</span>}</span>,
  }),
  manifestColumn.accessor("EvidenceCount", { id: "evidence", header: "Evidence", sortFn: "basic", sortDescFirst: true }),
  manifestColumn.accessor("CreatedAt", {
    id: "created", header: "Valid (UTC)", sortFn: "alphanumeric", sortDescFirst: true,
    cell: ({ row }) => <span className="grid tabular-nums"><span>{row.original.CreatedAt} → {row.original.ExpiresAt}</span><span className="text-xs text-muted-foreground">Policy {row.original.PolicyVersion}</span></span>,
  }),
];

const stateConfig = { count: { label: "Manifests", color: colors.primary } } satisfies ChartConfig;
const evidenceConfig = { evidence: { label: "Evidence references", color: colors.primary } } satisfies ChartConfig;

function ManifestCharts({ manifests }: { manifests: LifecycleManifestRow[] }) {
  const states = new Map<string, { status: string; label: string; count: number; fill: string }>();
  for (const row of manifests) {
    const entry = states.get(row.EvidenceStatus) ?? { status: row.EvidenceStatus, label: humanize(row.EvidenceStatus), count: 0, fill: toneFill[toneOf(row.StatusClass)] };
    entry.count += 1;
    states.set(row.EvidenceStatus, entry);
  }
  const byState = [...states.values()].sort((a, b) => b.count - a.count);
  const byEvidence = manifests.slice(0, 10).map((row) => ({ name: row.ManifestID, evidence: row.EvidenceCount }));
  return <div className={chartRowClass}>
    <Card className="flex flex-col">
      <CardHeader>
        <CardTitle>Reports by verification state</CardTitle>
        <CardDescription>Result of the live off-chain check on this load</CardDescription>
      </CardHeader>
      <CardContent className="flex-1">
        <ChartContainer config={stateConfig} className="aspect-auto w-full" style={{ height: 40 + byState.length * 40 }} aria-label="Audit reports by verification state">
          <BarChart accessibilityLayer data={byState} layout="vertical" margin={{ left: 0, right: 32 }}>
            <CartesianGrid horizontal={false} />
            <YAxis dataKey="label" type="category" tickLine={false} axisLine={false} width={120} tickMargin={8} />
            <XAxis type="number" allowDecimals={false} hide />
            <ChartTooltip cursor={false} content={<ChartTooltipContent hideLabel nameKey="label" />} />
            <Bar dataKey="count" radius={5} barSize={20} isAnimationActive={false}>
              {byState.map((row) => <Cell key={row.status} fill={row.fill} />)}
              <LabelList dataKey="count" position="right" offset={8} className="fill-foreground" fontSize={12} />
            </Bar>
          </BarChart>
        </ChartContainer>
      </CardContent>
      <CardFooter className="text-sm text-muted-foreground tabular-nums">{formatCount(manifests.length)} reports listed</CardFooter>
    </Card>
    <Card className="flex flex-col">
      <CardHeader>
        <CardTitle>Evidence references per report</CardTitle>
        <CardDescription>A record can appear in several reports</CardDescription>
      </CardHeader>
      <CardContent className="flex-1">
        <ChartContainer config={evidenceConfig} className="aspect-auto w-full" style={{ height: 40 + byEvidence.length * 36 }} aria-label="Evidence references per audit report">
          <BarChart accessibilityLayer data={byEvidence} layout="vertical" margin={{ left: 0, right: 32 }}>
            <CartesianGrid horizontal={false} />
            <YAxis dataKey="name" type="category" tickLine={false} axisLine={false} width={130} tick={{ fontSize: 11 }} tickMargin={8} />
            <XAxis type="number" allowDecimals={false} hide />
            <ChartTooltip cursor={false} content={<ChartTooltipContent hideLabel />} />
            <Bar dataKey="evidence" fill="var(--color-evidence)" radius={5} barSize={18} isAnimationActive={false}>
              <LabelList dataKey="evidence" position="right" offset={8} className="fill-foreground" fontSize={12} />
            </Bar>
          </BarChart>
        </ChartContainer>
      </CardContent>
      {manifests.length > byEvidence.length && <CardFooter className="text-sm text-muted-foreground">First {byEvidence.length} of {manifests.length} reports</CardFooter>}
    </Card>
  </div>;
}

export function AuditView({ audit: data }: { audit: AuditData }) {
  if (data.AccessDenied) {
    return <ReportState title={data.DeniedTitle} label="Access denied" action={{ href: "/console/devices", label: "Return to enrolled devices" }}>{data.DeniedMessage}</ReportState>;
  }
  if (data.ErrorBanner) {
    return <ReportState title={data.ErrorBanner} label="Read error" alert action={{ href: "/console/audit-manifests", label: "Back to audit manifests" }} />;
  }
  if (data.Detail) return <ManifestDetail detail={data.Detail} />;
  const manifests = list(data.Manifests);
  if (!manifests.length) {
    return <ReportState title="No audit manifests recorded">
      Create signed manifests from stored device evidence to inspect commitment provenance and verification checks here.
    </ReportState>;
  }
  const verified = manifests.filter((row) => row.EvidenceStatus === "verified").length;
  const anchored = manifests.filter((row) => row.AnchorSummary.trim() !== "").length;
  const evidence = manifests.reduce((sum, row) => sum + row.EvidenceCount, 0);
  const devices = new Set(manifests.flatMap((row) => list(row.DeviceLinks).map((link) => link.Label))).size;
  return <Page>
    <SectionCards items={[
      { label: "Reports verified", value: `${formatCount(verified)} of ${formatCount(manifests.length)}`, summary: `${percent(verified, manifests.length)}% passed off-chain checks`, detail: "Signature, digests and retention on this load" },
      { label: "Failed verification", value: formatCount(manifests.length - verified), summary: "Do not rely on these reports", detail: "Any status other than verified" },
      { label: "Evidence references", value: formatCount(evidence), summary: `${formatCount(devices)} device(s) covered`, detail: "Across listed reports; one record may repeat" },
      { label: "Anchor requests", value: `${formatCount(anchored)} of ${formatCount(manifests.length)}`, summary: "Recorded with an anchor summary", detail: "Finality is checked per report" },
    ]} />
    <ManifestCharts manifests={manifests} />
    <Padded>
      <DataTable label="Audit manifests" data={manifests} columns={manifestColumns} getRowId={(row) => row.ManifestID}
        search={{ column: "ManifestID", placeholder: "Search reports" }} align={{ evidence: "right" }} empty="No audit manifests." />
    </Padded>
  </Page>;
}

// ---------- Federated rounds ----------

export type FederatedRoundRow = {
  RoundID: string; URL: string; Status: string; StatusLabel: string; BaseModelVersion: string;
  CandidateID: string; OpenedAt: string; Deadline: string; Participants: string;
};
export type FederatedListData = {
  State: "ready" | "error" | "not-configured" | "invalid" | "empty" | string;
  Rounds: List<FederatedRoundRow>; NextURL: string; Paged: boolean;
};

// The server formats participation as "3 admitted of 4 listed".
function participation(round: FederatedRoundRow) {
  const match = round.Participants.match(/^(\d+) admitted of (\d+)/);
  return match ? { admitted: Number(match[1]), listed: Number(match[2]) } : undefined;
}

const roundColumn = columnsFor<FederatedRoundRow>();
const roundColumns = [
  roundColumn.accessor("RoundID", {
    header: "Round", filterFn: "includesString", sortFn: "alphanumeric", enableHiding: false,
    cell: ({ row }) => <span data-round={row.original.RoundID}><Link className={`${monoClass} font-medium ${linkClass}`} href={row.original.URL}>{row.original.RoundID}</Link></span>,
  }),
  roundColumn.accessor("Status", {
    header: "Status", enableSorting: false,
    cell: ({ row }) => <StatusText state={row.original.Status}>{row.original.StatusLabel}</StatusText>,
  }),
  roundColumn.accessor("BaseModelVersion", { id: "model", header: "Base model", enableSorting: false, cell: ({ row }) => <span className={monoClass}>{row.original.BaseModelVersion}</span> }),
  roundColumn.accessor("Participants", { id: "participants", header: "Participants", enableSorting: false }),
  roundColumn.accessor("OpenedAt", { id: "opened", header: "Opened (UTC)", sortFn: "alphanumeric", sortDescFirst: true, cell: ({ row }) => <time className="tabular-nums" dateTime={row.original.OpenedAt}>{utc(row.original.OpenedAt)}</time> }),
  roundColumn.accessor("Deadline", { id: "deadline", header: "Deadline (UTC)", sortFn: "alphanumeric", sortDescFirst: true, cell: ({ row }) => <time className="tabular-nums" dateTime={row.original.Deadline}>{utc(row.original.Deadline)}</time> }),
];

const roundConfig = {
  admitted: { label: "Admitted", color: colors.primary },
  other: { label: "Listed, not admitted", color: colors.muted },
} satisfies ChartConfig;

function RoundParticipationChart({ rounds }: { rounds: FederatedRoundRow[] }) {
  const data = rounds.flatMap((round) => {
    const counts = participation(round);
    return counts ? [{ name: round.RoundID, admitted: counts.admitted, other: Math.max(0, counts.listed - counts.admitted) }] : [];
  }).slice(0, 10);
  if (!data.length) return null;
  return <Card className="flex flex-col">
    <CardHeader>
      <CardTitle>Participation by round</CardTitle>
      <CardDescription>Devices admitted against devices listed for the round</CardDescription>
    </CardHeader>
    <CardContent className="flex-1">
      <ChartContainer config={roundConfig} className="aspect-auto w-full" style={{ height: 70 + data.length * 36 }} aria-label="Participation by federated round">
        <BarChart accessibilityLayer data={data} layout="vertical" margin={{ left: 0, right: 16 }}>
          <CartesianGrid horizontal={false} />
          <YAxis dataKey="name" type="category" tickLine={false} axisLine={false} width={140} tick={{ fontSize: 11 }} tickMargin={8} />
          <XAxis type="number" allowDecimals={false} hide />
          <ChartTooltip cursor={false} content={<ChartTooltipContent />} />
          <ChartLegend content={<ChartLegendContent />} />
          <Bar dataKey="admitted" stackId="devices" fill="var(--color-admitted)" radius={[5, 0, 0, 5]} isAnimationActive={false}>
            <LabelList dataKey="admitted" position="insideLeft" offset={8} className="fill-white" fontSize={12} />
          </Bar>
          <Bar dataKey="other" stackId="devices" fill="var(--color-other)" radius={[0, 5, 5, 0]} isAnimationActive={false} />
        </BarChart>
      </ChartContainer>
    </CardContent>
  </Card>;
}

const statusCountConfig = { count: { label: "Rounds", color: colors.primary } } satisfies ChartConfig;

function RoundStatusChart({ rounds }: { rounds: FederatedRoundRow[] }) {
  const counts = new Map<string, { status: string; label: string; count: number; fill: string }>();
  for (const round of rounds) {
    const entry = counts.get(round.Status) ?? { status: round.Status, label: round.StatusLabel, count: 0, fill: toneFill[toneOf(round.Status)] };
    entry.count += 1;
    counts.set(round.Status, entry);
  }
  const data = [...counts.values()].sort((a, b) => b.count - a.count);
  return <Card className="flex flex-col">
    <CardHeader>
      <CardTitle>Rounds by status</CardTitle>
      <CardDescription>Rounds on this page</CardDescription>
    </CardHeader>
    <CardContent className="flex-1">
      <ChartContainer config={statusCountConfig} className="aspect-auto w-full" style={{ height: 70 + data.length * 36 }} aria-label="Federated rounds by status">
        <BarChart accessibilityLayer data={data} layout="vertical" margin={{ left: 0, right: 32 }}>
          <CartesianGrid horizontal={false} />
          <YAxis dataKey="label" type="category" tickLine={false} axisLine={false} width={96} tickMargin={8} />
          <XAxis type="number" allowDecimals={false} hide />
          <ChartTooltip cursor={false} content={<ChartTooltipContent hideLabel nameKey="label" />} />
          <Bar dataKey="count" radius={5} barSize={20} isAnimationActive={false}>
            {data.map((row) => <Cell key={row.status} fill={row.fill} />)}
            <LabelList dataKey="count" position="right" offset={8} className="fill-foreground" fontSize={12} />
          </Bar>
        </BarChart>
      </ChartContainer>
    </CardContent>
  </Card>;
}

function FederatedRoundsList({ data }: { data: FederatedListData }) {
  const [view, setView] = useState("all");
  const rounds = list(data.Rounds);
  const statuses = useMemo(() => {
    const seen = new Map<string, { label: string; count: number }>();
    for (const round of rounds) seen.set(round.Status, { label: round.StatusLabel, count: (seen.get(round.Status)?.count ?? 0) + 1 });
    return [...seen.entries()];
  }, [rounds]);
  switch (data.State) {
    case "error": return <ReportState title="Rounds could not be loaded" label="Read error" alert action={{ href: "/console/federated", label: "Try again" }}>
      The durable round store could not be read. This is not an empty list.
    </ReportState>;
    case "not-configured": return <ReportState title="Federated rounds are not configured" label="Not configured" state="idle">
      This controller has no deployment configured, so no rounds can be read.
    </ReportState>;
    case "invalid": return <ReportState title="Page selection is not valid" action={{ href: "/console/federated", label: "Open the newest rounds" }}>
      The page cursor must come from this page.
    </ReportState>;
    case "empty": return <ReportState title={`No rounds ${data.Paged ? "after this point" : "recorded"}`}>
      No federated round has been opened in this deployment.
    </ReportState>;
  }
  const counted = rounds.flatMap((round) => participation(round) ?? []);
  const admitted = counted.reduce((sum, item) => sum + item.admitted, 0);
  const listed = counted.reduce((sum, item) => sum + item.listed, 0);
  const open = rounds.filter((round) => round.Status === "open").length;
  const models = new Set(rounds.map((round) => round.BaseModelVersion)).size;
  const shown = view === "all" ? rounds : rounds.filter((round) => round.Status === view);
  return <Page>
    <SectionCards items={[
      { label: "Rounds", value: formatCount(rounds.length), summary: data.Paged ? "On this page" : "Newest first", detail: data.NextURL ? "Older rounds are on the next page" : "All rounds in this deployment" },
      { label: "Open rounds", value: formatCount(open), summary: `${formatCount(rounds.length - open)} not open`, detail: "Still accepting or aggregating updates" },
      { label: "Participants admitted", value: formatCount(admitted), summary: `${percent(admitted, listed)}% of ${formatCount(listed)} listed`, detail: "Summed over rounds on this page" },
      { label: "Base models", value: formatCount(models), summary: "Distinct versions", detail: "Models rounds were trained from" },
    ]} />
    <div className={chartRowClass}>
      <RoundParticipationChart rounds={rounds} />
      <RoundStatusChart rounds={rounds} />
    </div>
    <Padded className="grid grid-cols-1 gap-3">
      <DataTable label="Federated rounds" className="federated-rounds" data={shown} columns={roundColumns} getRowId={(row) => row.RoundID}
        search={{ column: "RoundID", placeholder: "Search rounds" }}
        views={statuses.length > 1 ? [{ value: "all", label: "All" }, ...statuses.map(([value, item]) => ({ value, label: item.label, count: item.count }))] : undefined}
        view={view} onViewChange={setView} empty="No rounds in this view." />
      {data.NextURL && <div><Button asChild size="sm" variant="outline"><Link href={data.NextURL}>Older rounds</Link></Button></div>}
    </Padded>
  </Page>;
}

export type FederatedParticipantRow = {
  DeviceID: string; Eligibility: string; Reason: string; State: string; StateLabel: string;
  AdmittedAt: string; Sequence: number; SampleCount: number; HasUpdate: boolean;
};
export type FederatedTransitionRow = { From: string; To: string; Reason: string; At: string; By: string };
export type FederatedMetricRow = { Name: string; Point: string; Lower: string; Upper: string };
export type FederatedStage = { State: string; Label: string; Explanation: string };
export type FederatedCheckRow = { Gate: string; Metric: string; Candidate: string; Active: string; Status: string };

export type FederatedRoundData = {
  State: "ready" | "not-configured" | "not-found" | "invalid" | "denied" | "error" | string;
  RoundID: string; Status: string; StatusLabel: string; BaseModelVersion: string; BaseModelSHA256: string;
  CandidateID: string; FeatureVersion: string; OpenedAt: string; Deadline: string; MinParticipants: number;
  Participants: List<FederatedParticipantRow>; Dropped: number; Transitions: List<FederatedTransitionRow>;
  Outcome: FederatedStage; Aggregation: FederatedStage; CandidateModelVersion: string; CandidateModelSHA256: string;
  TotalSamples: number; WeightingPolicy: string; Evaluation: FederatedStage; EvaluationSHA256: string;
  EvaluationPolicy: string; EvaluationReasons: List<string>; Metrics: List<FederatedMetricRow>;
  Promotion: FederatedStage; PromotionReasons: List<string>; PromotionChecks: List<FederatedCheckRow>;
  Baseline: string; DecidedAt: string; DecidedBy: string; Artifact: FederatedStage; ArtifactURL: string;
};

const participantColumn = columnsFor<FederatedParticipantRow>();
const participantColumns = [
  participantColumn.accessor("DeviceID", {
    header: "Device", filterFn: "includesString", sortFn: "alphanumeric", enableHiding: false,
    cell: ({ row }) => <span className={`${monoClass} font-medium`} data-device={row.original.DeviceID} data-state={row.original.State}>{row.original.DeviceID}</span>,
  }),
  participantColumn.accessor("State", {
    header: "State", enableSorting: false,
    cell: ({ row }) => <StatusText state={row.original.State}>{row.original.StateLabel}</StatusText>,
  }),
  participantColumn.accessor("Eligibility", {
    header: "Eligibility", enableSorting: false,
    cell: ({ row }) => `${row.original.Eligibility}${row.original.Reason ? ` (${row.original.Reason})` : ""}`,
  }),
  participantColumn.accessor("AdmittedAt", {
    id: "admitted", header: "Admitted", enableSorting: false,
    cell: ({ row }) => row.original.AdmittedAt ? <time className="tabular-nums" dateTime={row.original.AdmittedAt}>{utc(row.original.AdmittedAt)}</time> : <span className="text-muted-foreground">Not admitted</span>,
  }),
  participantColumn.accessor("Sequence", {
    id: "sequence", header: "Sequence", enableSorting: false,
    cell: ({ row }) => row.original.HasUpdate ? row.original.Sequence : dash,
  }),
  participantColumn.accessor("SampleCount", {
    id: "samples", header: "Samples", sortFn: "basic", sortDescFirst: true, sortUndefined: "last",
    cell: ({ row }) => row.original.HasUpdate ? formatCount(row.original.SampleCount) : dash,
  }),
];

const transitionColumn = columnsFor<FederatedTransitionRow & { key: string }>();
const transitionColumns = [
  transitionColumn.accessor("At", { header: "Time (UTC)", enableSorting: false, cell: ({ row }) => <time className="tabular-nums" dateTime={row.original.At}>{utc(row.original.At)}</time> }),
  transitionColumn.accessor("From", { header: "From", enableSorting: false }),
  transitionColumn.accessor("To", { header: "To", enableSorting: false }),
  transitionColumn.accessor("Reason", { header: "Reason", enableSorting: false }),
  transitionColumn.accessor("By", { header: "By", enableSorting: false }),
];

const participantConfig = { count: { label: "Participants", color: colors.primary } } satisfies ChartConfig;

function ParticipantStateChart({ participants }: { participants: FederatedParticipantRow[] }) {
  const counts = new Map<string, { state: string; label: string; count: number; fill: string }>();
  for (const participant of participants) {
    const entry = counts.get(participant.State) ?? { state: participant.State, label: participant.StateLabel, count: 0, fill: toneFill[toneOf(participant.State)] };
    entry.count += 1;
    counts.set(participant.State, entry);
  }
  const data = [...counts.values()].sort((a, b) => b.count - a.count);
  if (!data.length) return null;
  return <Card className="flex flex-col">
    <CardHeader>
      <CardTitle>Participants by state</CardTitle>
      <CardDescription>Where each listed device ended up in this round</CardDescription>
    </CardHeader>
    <CardContent className="flex-1">
      <ChartContainer config={participantConfig} className="aspect-auto w-full" style={{ height: 50 + data.length * 36 }} aria-label="Round participants by state">
        <BarChart accessibilityLayer data={data} layout="vertical" margin={{ left: 0, right: 32 }}>
          <CartesianGrid horizontal={false} />
          <YAxis dataKey="label" type="category" tickLine={false} axisLine={false} width={96} tickMargin={8} />
          <XAxis type="number" allowDecimals={false} hide />
          <ChartTooltip cursor={false} content={<ChartTooltipContent hideLabel nameKey="label" />} />
          <Bar dataKey="count" radius={5} barSize={20} isAnimationActive={false}>
            {data.map((row) => <Cell key={row.state} fill={row.fill} />)}
            <LabelList dataKey="count" position="right" offset={8} className="fill-foreground" fontSize={12} />
          </Bar>
        </BarChart>
      </ChartContainer>
    </CardContent>
    <CardFooter className="text-sm text-muted-foreground tabular-nums">{formatCount(participants.length)} participants listed</CardFooter>
  </Card>;
}

const sampleConfig = { samples: { label: "Samples", color: colors.primary } } satisfies ChartConfig;

// Sample counts declared with accepted updates. Participants without an
// accepted update have no count and are not drawn.
function SampleChart({ participants, total }: { participants: FederatedParticipantRow[]; total: number }) {
  const rows = participants.filter((participant) => participant.HasUpdate).map((participant) => ({ device: participant.DeviceID, samples: participant.SampleCount }));
  if (rows.length < 2) return null;
  return <Card className="flex flex-col">
    <CardHeader>
      <CardTitle>Samples per accepted update</CardTitle>
      <CardDescription>Training samples each device declared with its update</CardDescription>
    </CardHeader>
    <CardContent className="flex-1">
      <ChartContainer config={sampleConfig} className="aspect-auto w-full" style={{ height: 50 + rows.length * 36 }} aria-label="Sample counts per accepted update">
        <BarChart accessibilityLayer data={rows} layout="vertical" margin={{ left: 0, right: 40 }}>
          <CartesianGrid horizontal={false} />
          <YAxis dataKey="device" type="category" tickLine={false} axisLine={false} width={150} tick={{ fontSize: 11 }} tickMargin={8} />
          <XAxis type="number" allowDecimals={false} hide />
          <ChartTooltip cursor={false} content={<ChartTooltipContent />} />
          <Bar dataKey="samples" fill="var(--color-samples)" radius={5} barSize={18} isAnimationActive={false}>
            <LabelList dataKey="samples" position="right" offset={8} formatter={(value) => typeof value === "number" ? formatCount(value) : value} className="fill-foreground" fontSize={12} />
          </Bar>
        </BarChart>
      </ChartContainer>
    </CardContent>
    <CardFooter className="text-sm text-muted-foreground tabular-nums">
      {formatCount(rows.length)} accepted of {formatCount(participants.length)}{total > 0 && `, ${formatCount(total)} samples aggregated`}
    </CardFooter>
  </Card>;
}

const unitInterval = (value: number) => value >= 0 && value <= 1;
const metricConfig = { point: { label: "Point estimate", color: colors.primary } } satisfies ChartConfig;

// Point estimate with its 95% interval as whiskers. Drawn only when every
// plotted metric parses and shares the 0–1 scale, so bars are comparable.
function MetricChart({ metrics }: { metrics: FederatedMetricRow[] }) {
  const rows = metrics.flatMap((metric) => {
    const point = parseDecimal(metric.Point), lower = parseDecimal(metric.Lower), upper = parseDecimal(metric.Upper);
    if (point === undefined || lower === undefined || upper === undefined || lower > point || point > upper) return [];
    return [{ name: metric.Name, point, lower, upper, interval: [point - lower, upper - point] as [number, number] }];
  });
  if (!rows.length || !rows.every((row) => unitInterval(row.lower) && unitInterval(row.upper))) return null;
  return <Card className="flex flex-col">
    <CardHeader>
      <CardTitle>Held-out metrics</CardTitle>
      <CardDescription>Point estimate with 95% interval whiskers, 0–1 scale</CardDescription>
    </CardHeader>
    <CardContent className="flex-1">
      <ChartContainer config={metricConfig} className="aspect-auto w-full" style={{ height: 50 + rows.length * 40 }} aria-label="Held-out metrics with 95% intervals">
        <BarChart accessibilityLayer data={rows} layout="vertical" margin={{ left: 0, right: 24 }}>
          <CartesianGrid horizontal={false} />
          <YAxis dataKey="name" type="category" tickLine={false} axisLine={false} width={120} tick={{ fontSize: 11 }} tickMargin={8} />
          <XAxis type="number" domain={[0, 1]} tickLine={false} axisLine={false} height={20} />
          <ChartTooltip content={<ChartTooltipContent hideLabel formatter={(_value, _name, item) => <span>{item.payload.name}: {item.payload.point} ({item.payload.lower}–{item.payload.upper})</span>} />} />
          <Bar dataKey="point" fill="var(--color-point)" fillOpacity={0.75} radius={3} barSize={16} isAnimationActive={false}>
            <ErrorBar dataKey="interval" direction="x" width={6} stroke="var(--foreground)" strokeWidth={1.5} />
          </Bar>
        </BarChart>
      </ChartContainer>
    </CardContent>
    {rows.length < metrics.length && <CardFooter className="text-sm text-muted-foreground">{metrics.length - rows.length} metric(s) without a numeric interval are in the table only.</CardFooter>}
  </Card>;
}

const checkConfig = {
  candidate: { label: "Candidate", color: colors.primary },
  active: { label: "Active model", color: colors.muted },
} satisfies ChartConfig;

function CheckChart({ checks }: { checks: FederatedCheckRow[] }) {
  const rows = checks.flatMap((check) => {
    const candidate = parseDecimal(check.Candidate), active = parseDecimal(check.Active);
    return candidate === undefined || active === undefined ? [] : [{ name: `${check.Gate} · ${check.Metric}`, candidate, active }];
  });
  if (!rows.length || !rows.every((row) => unitInterval(row.candidate) && unitInterval(row.active))) return null;
  return <Card className="flex flex-col">
    <CardHeader>
      <CardTitle>Candidate against active model</CardTitle>
      <CardDescription>Regression gate values on the 0–1 scale</CardDescription>
    </CardHeader>
    <CardContent className="flex-1">
      <ChartContainer config={checkConfig} className="aspect-auto w-full" style={{ height: 80 + rows.length * 44 }} aria-label="Candidate and active model values per regression gate">
        <BarChart accessibilityLayer data={rows} layout="vertical" margin={{ left: 0, right: 24 }} barGap={2}>
          <CartesianGrid horizontal={false} />
          <YAxis dataKey="name" type="category" tickLine={false} axisLine={false} width={150} tick={{ fontSize: 11 }} tickMargin={8} />
          <XAxis type="number" domain={[0, 1]} tickLine={false} axisLine={false} height={20} />
          <ChartTooltip content={<ChartTooltipContent />} />
          <ChartLegend content={<ChartLegendContent />} />
          <Bar dataKey="candidate" fill="var(--color-candidate)" radius={3} barSize={12} isAnimationActive={false} />
          <Bar dataKey="active" fill="var(--color-active)" radius={3} barSize={12} isAnimationActive={false} />
        </BarChart>
      </ChartContainer>
    </CardContent>
  </Card>;
}

const metricColumn = columnsFor<FederatedMetricRow>();
const metricColumns = [
  metricColumn.accessor("Name", { header: "Metric", enableSorting: false, enableHiding: false }),
  metricColumn.accessor("Point", { id: "point", header: "Point", enableSorting: false }),
  metricColumn.accessor("Lower", { id: "lower", header: "Lower", enableSorting: false }),
  metricColumn.accessor("Upper", { id: "upper", header: "Upper", enableSorting: false }),
];
const checkTone = (status: string): Tone => /^(pass|ok|met)/i.test(status) ? "good" : /^(fail|reject|block)/i.test(status) ? "bad" : "idle";
const checkColumn = columnsFor<FederatedCheckRow & { key: string }>();
const checkColumns = [
  checkColumn.accessor("Gate", { header: "Gate", enableSorting: false, enableHiding: false }),
  checkColumn.accessor("Metric", { id: "metric", header: "Metric", enableSorting: false }),
  checkColumn.accessor("Candidate", { id: "candidate", header: "Candidate", enableSorting: false }),
  checkColumn.accessor("Active", { id: "active", header: "Active", enableSorting: false }),
  checkColumn.accessor("Status", {
    id: "result", header: "Result", enableSorting: false,
    cell: ({ row }) => <StatusText tone={checkTone(row.original.Status)}>{row.original.Status}</StatusText>,
  }),
];

function StageCard({ id, title, stage, className, children }: { id: string; title: string; stage: FederatedStage; className?: string; children?: ReactNode }) {
  return <Card aria-labelledby={id} role="region" className={className}>
    <CardHeader>
      <CardTitle><h2 id={id} className="text-base font-semibold">{title}</h2></CardTitle>
      {stage.Explanation && <CardDescription>{stage.Explanation}</CardDescription>}
      <CardAction><StatusText state={stage.State}>{stage.Label}</StatusText></CardAction>
    </CardHeader>
    {children && <CardContent className="grid gap-3">{children}</CardContent>}
  </Card>;
}

function FederatedRoundDetail({ data }: { data: FederatedRoundData }) {
  switch (data.State) {
    case "error": return <ReportState title="The round could not be loaded" label="Read error" alert action={{ href: `/console/federated/${encodeURIComponent(data.RoundID)}`, label: "Try again" }}>
      The durable round store could not be read. No stage of this round is shown.
    </ReportState>;
    case "denied": return <ReportState title="Round records failed verification" label="Evidence denied" alert>
      A stored aggregation, evaluation or promotion record for this round does not match its recorded digest. No candidate, metric or decision from this round is shown.
    </ReportState>;
    case "not-configured": return <ReportState title="Federated rounds are not configured" label="Not configured" state="idle">This controller has no deployment configured.</ReportState>;
    case "not-found": return <ReportState title="Round not found" action={{ href: "/console/federated", label: "Open all rounds" }}>No round has this ID in the configured deployment.</ReportState>;
    case "invalid": return <ReportState title="Round selection is not valid" action={{ href: "/console/federated", label: "Open all rounds" }}>Round pages take no query parameters.</ReportState>;
  }

  const participants = list(data.Participants);
  const transitions = list(data.Transitions).map((transition, index) => ({ ...transition, key: String(index) }));
  const metrics = list(data.Metrics);
  const checks = list(data.PromotionChecks).map((check, index) => ({ ...check, key: String(index) }));
  const accepted = participants.filter((participant) => participant.HasUpdate).length;
  const aggregated = data.Aggregation.State === "succeeded";

  return <Page>
    <Padded>
      <Card>
        <CardHeader>
          <CardTitle><h2 id="round-outcome" className="font-mono text-lg font-semibold">{data.RoundID}</h2></CardTitle>
          {data.Outcome.Explanation && <CardDescription>{data.Outcome.Explanation}</CardDescription>}
          <CardAction className="flex items-baseline gap-3 text-sm">
            <StatusText state={data.Status}>{data.StatusLabel}</StatusText>
            <span className="federated-outcome-state" data-state={data.Outcome.State}><StatusText state={data.Outcome.State}>{data.Outcome.Label}</StatusText></span>
          </CardAction>
        </CardHeader>
        <CardContent>
          <FactList items={[
            ["Base model", data.BaseModelVersion], ["Base SHA-256", data.BaseModelSHA256, true],
            ["Candidate ID", data.CandidateID, true], ["Feature version", data.FeatureVersion],
            ["Opened", <time key="o">{data.OpenedAt}</time>], ["Deadline", <time key="d">{data.Deadline}</time>],
            ["Minimum participants", formatCount(data.MinParticipants)],
          ]} />
        </CardContent>
      </Card>
    </Padded>

    <SectionCards items={[
      { label: "Accepted updates", value: `${formatCount(accepted)} of ${formatCount(participants.length)}`, summary: `${percent(accepted, participants.length)}% of listed devices`, detail: `Minimum ${formatCount(data.MinParticipants)} participant(s)` },
      { label: "Dropped", value: formatCount(data.Dropped), summary: "Left without an accepted update", detail: "Excluded from aggregation" },
      { label: "Samples aggregated", value: aggregated ? formatCount(data.TotalSamples) : "None", summary: aggregated ? data.WeightingPolicy : "Aggregation did not succeed", detail: "Weighted by declared sample count" },
      { label: "Metrics reported", value: formatCount(metrics.length), summary: `${formatCount(checks.length)} regression gate rows`, detail: "From held-out evaluation" },
    ]} />

    <div className={chartRowClass}>
      <ParticipantStateChart participants={participants} />
      <SampleChart participants={participants} total={aggregated ? data.TotalSamples : 0} />
    </div>

    <Padded className="grid gap-4">
      <TableSection id="round-participants" title="Participants">
        <DataTable label="Round participants" data={participants} columns={participantColumns} getRowId={(row) => row.DeviceID}
          search={{ column: "DeviceID", placeholder: "Search participants" }} align={{ samples: "right", sequence: "right" }} empty="No participants listed." />
      </TableSection>
      {transitions.length > 0 && <TableSection id="round-transitions" title="Transitions">
        <DataTable label="Round transitions" data={transitions} columns={transitionColumns} getRowId={(row) => row.key} empty="No transitions." />
      </TableSection>}
    </Padded>

    <div className="grid grid-cols-1 gap-4 px-4 lg:px-6 @3xl/main:grid-cols-3">
      <StageCard id="round-aggregation" title="Aggregation" stage={data.Aggregation} className="federated-artifact">
        {aggregated && <>
          <FactList className="grid-cols-1" items={[
            ["Candidate model", data.CandidateModelVersion], ["Candidate SHA-256", data.CandidateModelSHA256, true],
            ["Artifact", <><StatusText state={data.Artifact.State}>{data.Artifact.Label}</StatusText>{data.Artifact.Explanation && <span className="block text-xs font-normal text-muted-foreground">{data.Artifact.Explanation}</span>}</>],
          ]} />
          {data.ArtifactURL && <Button asChild size="sm" variant="outline" className="w-fit"><a href={data.ArtifactURL} download>Download candidate artifact</a></Button>}
        </>}
      </StageCard>
      <StageCard id="round-evaluation" title="Held-out evaluation" stage={data.Evaluation}>
        {(data.EvaluationSHA256 || list(data.EvaluationReasons).length > 0) && <>
          {data.EvaluationSHA256 && <FactList className="grid-cols-1" items={[["Policy", data.EvaluationPolicy], ["Report SHA-256", data.EvaluationSHA256, true]]} />}
          <ReasonList reasons={list(data.EvaluationReasons)} />
        </>}
      </StageCard>
      <StageCard id="round-promotion" title="Promotion decision" stage={data.Promotion}>
        {(data.DecidedAt || list(data.PromotionReasons).length > 0) && <>
          {data.DecidedAt && <FactList className="grid-cols-1" items={[
            ["Decided", <><time>{data.DecidedAt}</time> by {data.DecidedBy}</>], ["Compared with", data.Baseline || "No active model"],
          ]} />}
          <ReasonList reasons={list(data.PromotionReasons)} />
        </>}
      </StageCard>
    </div>

    {(metrics.length > 0 || checks.length > 0) && <div className="federated-metrics flex flex-col gap-4 md:gap-6">
      <div className={chartRowClass}>
        <MetricChart metrics={metrics} />
        <CheckChart checks={checks} />
      </div>
      <div className="grid grid-cols-1 gap-4 px-4 lg:px-6 @3xl/main:grid-cols-2">
        {metrics.length > 0 && <TableSection id="round-metrics" title="Held-out metrics" description="Point estimate and 95% interval">
          <DataTable label="Held-out metrics" data={metrics} columns={metricColumns} getRowId={(row) => row.Name} align={{ point: "right", lower: "right", upper: "right" }} />
        </TableSection>}
        {checks.length > 0 && <TableSection id="round-checks" title="Regression checks" description="Candidate against the active model">
          <DataTable label="Regression checks" data={checks} columns={checkColumns} getRowId={(row) => row.key} align={{ candidate: "right", active: "right" }} />
        </TableSection>}
      </div>
    </div>}
  </Page>;
}

export function FederatedView({ rounds, round }: { rounds?: FederatedListData; round?: FederatedRoundData }) {
  if (round) return <FederatedRoundDetail data={round} />;
  if (rounds) return <FederatedRoundsList data={rounds} />;
  return null;
}
