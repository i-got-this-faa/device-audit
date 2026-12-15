"use client";

import { useMemo, useState } from "react";
import { ArrowRightIcon, ChevronLeftIcon, ChevronRightIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { type Breakdown, categoryLabels, causeLabel, formatMonths, type Wear } from "@/components/views/insights-hardware";
import { Padded } from "@/components/views/reports-kit";
import { formatCount, humanize, list, type List } from "@/components/views/view-kit";

export type InsightCohort = {
  key: { manufacturer: string; model: string; manufacture_year: number };
  summary: {
    status: "complete" | "insufficient_evidence";
    enrolled_devices: number;
    any_issue: {
      observed_devices: number;
      observed_device_days: number;
      issue_device_days: number;
      affected_devices: number;
      rate_per_1000_observed_device_days: number | null;
      affected_device_share: number | null;
    };
  };
  lowest_issue_rank: number | null;
  highest_issue_rank: number | null;
  fleet_baseline: { rate_ratio: number | null; direction: string } | null;
  breakdown: Breakdown;
};

export type InsightTip = {
  id: string;
  headline: string;
  body: string;
  action?: { label: string; onClick: () => void };
};

const per1000 = (issueDays: number, observedDays: number) => (observedDays > 0 ? (1000 * issueDays) / observedDays : 0);

function findPartOutlier(
  cohorts: InsightCohort[],
  category: string,
  nameOf: (cohort: InsightCohort) => string,
  peerNoun: string,
) {
  const ranked = cohorts.filter((c) => c.summary.status === "complete" && c.summary.any_issue.observed_device_days > 0);
  if (ranked.length < 2) return null;

  let best: {
    cohort: InsightCohort;
    ratio: number;
    rate: number;
    otherRate: number;
    affected: number;
    topCause?: string;
  } | null = null;

  for (const cohort of ranked) {
    const part = list(cohort.breakdown.hardware).find((h) => h.category === category);
    if (!part || part.affected_devices < 1 || part.issue_device_days <= 0) continue;
    const cohortDays = cohort.summary.any_issue.observed_device_days;
    const cohortRate = per1000(part.issue_device_days, cohortDays);

    let otherIssueDays = 0;
    let otherObservedDays = 0;
    for (const peer of ranked) {
      if (peer === cohort) continue;
      otherObservedDays += peer.summary.any_issue.observed_device_days;
      const peerPart = list(peer.breakdown.hardware).find((h) => h.category === category);
      if (peerPart) otherIssueDays += peerPart.issue_device_days;
    }
    const otherRate = per1000(otherIssueDays, otherObservedDays);
    if (otherRate <= 0) continue;

    const ratio = cohortRate / otherRate;
    if (ratio >= 1.35 && (!best || ratio > best.ratio)) {
      best = {
        cohort,
        ratio,
        rate: cohortRate,
        otherRate,
        affected: part.affected_devices,
        topCause: list(part.causes)[0]?.cause,
      };
    }
  }

  if (!best) return null;
  const label = nameOf(best.cohort);
  const partName = (categoryLabels[category] ?? humanize(category)).toLowerCase();
  const pluralPart = category === "battery" ? "batteries" : category === "memory" ? "memory" : partName;
  const verb = category === "battery" ? "fail" : "fails";
  return {
    ...best,
    headline: `${label} ${pluralPart} ${verb} ${best.ratio.toFixed(1)}× more than other ${peerNoun}`,
    body: `${best.rate.toFixed(1)} vs. ${best.otherRate.toFixed(1)} per 1k device-days across ${formatCount(best.affected)} of ${formatCount(best.cohort.summary.any_issue.observed_devices)} devices${best.topCause ? `. Top trigger: ${causeLabel(best.topCause)}.` : "."}`,
  };
}

function wearOf(cohort: InsightCohort, gauge: Wear["gauge"]) {
  return list(cohort.breakdown.wear).find((w) => w.gauge === gauge);
}

export function InsightsNextSteps({
  fleetBreakdown,
  cohorts,
  groupBy,
  omitManufacturer,
  nameOf,
  onInspectCohort,
  onSelectPart,
  onShowDueNow,
}: {
  fleetBreakdown: Breakdown;
  cohorts: InsightCohort[];
  groupBy: "maker" | "model" | "model_year" | "component";
  omitManufacturer: boolean;
  nameOf: (cohort: InsightCohort, omitMaker?: boolean) => string;
  onInspectCohort: (cohort: InsightCohort) => void;
  onSelectPart: (part: string) => void;
  onShowDueNow: () => void;
}) {
  const [page, setPage] = useState(0);
  const peerNoun = groupBy === "maker" ? "makers" : groupBy === "component" ? "component models" : "models";

  const tips = useMemo<InsightTip[]>(() => {
    const items: InsightTip[] = [];
    const wear = list(fleetBreakdown.wear);
    const batteryWear = wear.find((w) => w.gauge === "battery_health");
    const ssdWear = wear.find((w) => w.gauge === "storage_endurance_used");
    const dueBatteries = batteryWear?.past_threshold_devices ?? 0;
    const dueSSDs = ssdWear?.past_threshold_devices ?? 0;
    const totalDue = dueBatteries + dueSSDs;

    // 1. Immediate replacements due now
    if (totalDue > 0) {
      const dueByCohort = cohorts
        .map((c) => ({
          name: nameOf(c, omitManufacturer),
          due: list(c.breakdown.wear).reduce((sum, w) => sum + w.past_threshold_devices, 0),
        }))
        .filter((entry) => entry.due > 0)
        .sort((a, b) => b.due - a.due)
        .slice(0, 3);
      // Thresholds come from the server's wear gauges (condition-rules.v1 critical bounds).
      const partsText = [
        dueBatteries > 0
          ? `${formatCount(dueBatteries)} ${dueBatteries === 1 ? "battery" : "batteries"} under ${batteryWear!.replacement_threshold}% capacity`
          : null,
        dueSSDs > 0
          ? `${formatCount(dueSSDs)} ${dueSSDs === 1 ? "SSD" : "SSDs"} at ${ssdWear!.replacement_threshold}% endurance used`
          : null,
      ]
        .filter(Boolean)
        .join(" and ");
      const breakdownText = dueByCohort.length > 0 ? ` (${dueByCohort.map((e) => `${e.name}: ${e.due}`).join(", ")})` : "";
      items.push({
        id: "due-now",
        headline: `Replace ${formatCount(totalDue)} ${totalDue === 1 ? "part" : "parts"} already past threshold`,
        body: `${partsText}${breakdownText}. Schedule swaps before unplanned downtime.`,
        action: { label: "View due now", onClick: onShowDueNow },
      });
    }

    // 2. Battery failure outlier across cohorts
    const batteryOutlier = findPartOutlier(cohorts, "battery", (c) => nameOf(c, omitManufacturer), peerNoun);
    if (batteryOutlier) {
      items.push({
        id: "battery-outlier",
        headline: batteryOutlier.headline,
        body: batteryOutlier.body,
        action:
          groupBy !== "model_year"
            ? { label: `Inspect ${nameOf(batteryOutlier.cohort, omitManufacturer)}`, onClick: () => onInspectCohort(batteryOutlier.cohort) }
            : undefined,
      });
    }

    // 3. Top preventable quick win (e.g. Disk almost full)
    const storagePart = list(fleetBreakdown.hardware).find((h) => h.category === "storage");
    const diskFull = storagePart ? list(storagePart.causes).find((c) => c.cause === "disk_used_percent") : undefined;
    if (storagePart && diskFull && storagePart.issue_device_days > 0) {
      const sharePct = Math.round((diskFull.issue_device_days / storagePart.issue_device_days) * 100);
      if (sharePct >= 15) {
        items.push({
          id: "disk-quick-win",
          headline: `Free disk space to cut ${sharePct}% of storage alerts`,
          body: `Disk almost full (85%+ used) drives ${formatCount(diskFull.issue_device_days)} of ${formatCount(storagePart.issue_device_days)} storage issue days. Cleanups fix this without hardware swaps.`,
          action: { label: "Filter Storage causes", onClick: () => onSelectPart("storage") },
        });
      }
    }

    // 4. Storage failure outlier across cohorts
    const storageOutlier = findPartOutlier(cohorts, "storage", (c) => nameOf(c, omitManufacturer), peerNoun);
    if (storageOutlier) {
      items.push({
        id: "storage-outlier",
        headline: storageOutlier.headline,
        body: storageOutlier.body,
        action:
          groupBy !== "model_year"
            ? { label: `Inspect ${nameOf(storageOutlier.cohort, omitManufacturer)}`, onClick: () => onInspectCohort(storageOutlier.cohort) }
            : undefined,
      });
    }

    // 5. Overall worst vs. best cohort comparison
    const worst = cohorts.find((c) => c.highest_issue_rank === 1);
    const best = cohorts.find((c) => c.lowest_issue_rank === 1);
    if (worst && best && worst !== best) {
      const worstRate = worst.summary.any_issue.rate_per_1000_observed_device_days ?? 0;
      const bestRate = best.summary.any_issue.rate_per_1000_observed_device_days ?? 0;
      const worstName = nameOf(worst, omitManufacturer);
      const bestName = nameOf(best, omitManufacturer);
      const worstShare = Math.round((worst.summary.any_issue.affected_device_share ?? 0) * 100);
      const bestShare = Math.round((best.summary.any_issue.affected_device_share ?? 0) * 100);
      const headline =
        bestRate > 0 && worstRate / bestRate >= 1.25
          ? `${worstName} has ${(worstRate / bestRate).toFixed(1)}× the issue rate of ${bestName}`
          : `${worstName} leads fleet issues while ${bestName} stays lowest`;
      items.push({
        id: "worst-vs-best",
        headline,
        body: `${worstRate.toFixed(1)} vs. ${bestRate.toFixed(1)} per 1k device-days (${worstShare}% vs. ${bestShare}% of devices affected).`,
        action: groupBy !== "model_year" ? { label: `Inspect ${worstName}`, onClick: () => onInspectCohort(worst) } : undefined,
      });
    }

    // 6. Fastest battery wear-out cohort (refresh planning)
    const batteryWearCohorts = cohorts
      .map((c) => ({ cohort: c, wear: wearOf(c, "battery_health") }))
      .filter((entry): entry is { cohort: InsightCohort; wear: Wear & { median_months_to_threshold: number } } =>
        Boolean(entry.wear && entry.wear.status === "complete" && entry.wear.median_months_to_threshold != null),
      )
      .sort((a, b) => a.wear.median_months_to_threshold - b.wear.median_months_to_threshold);

    if (batteryWearCohorts.length >= 2) {
      const soonest = batteryWearCohorts[0]!;
      const longest = batteryWearCohorts[batteryWearCohorts.length - 1]!;
      const soonestName = nameOf(soonest.cohort, omitManufacturer);
      const longestName = nameOf(longest.cohort, omitManufacturer);
      if (longest.wear.median_months_to_threshold > soonest.wear.median_months_to_threshold * 1.15) {
        items.push({
          id: "battery-refresh",
          headline: `Plan ${soonestName} battery refreshes first (${formatMonths(soonest.wear.median_months_to_threshold)})`,
          body: `${soonestName} batteries reach ${soonest.wear.replacement_threshold}% capacity fastest compared to ${formatMonths(longest.wear.median_months_to_threshold)} for ${longestName}. ${batteryWear ? `${formatCount(batteryWear.projected_devices)} fleet batteries are projected within ${formatMonths(batteryWear.horizon_months)}.` : ""}`,
          action: groupBy !== "model_year" ? { label: `Inspect ${soonestName}`, onClick: () => onInspectCohort(soonest.cohort) } : undefined,
        });
      }
    }

    // 7. Isolated single-group part alert (e.g. only Dell hits memory pressure)
    const ranked = cohorts.filter((c) => c.summary.status === "complete");
    if (ranked.length >= 3) {
      for (const category of ["memory", "gpu", "cpu", "thermal"] as const) {
        const affectedCohorts = ranked.filter((c) => list(c.breakdown.hardware).some((h) => h.category === category && h.affected_devices > 0));
        if (affectedCohorts.length === 1) {
          const only = affectedCohorts[0]!;
          const part = list(only.breakdown.hardware).find((h) => h.category === category)!;
          const label = nameOf(only, omitManufacturer);
          const partName = (categoryLabels[category] ?? humanize(category)).toLowerCase();
          items.push({
            id: `isolated-${category}`,
            headline: `Only ${label} devices are reporting ${partName} issues`,
            body: `${formatCount(part.affected_devices)} of ${formatCount(only.summary.any_issue.observed_devices)} ${label} devices logged ${formatCount(part.issue_device_days)} issue days; no other ${groupBy === "maker" ? "maker" : "model"} hit this check.`,
            action: { label: `Filter ${category === "memory" ? "RAM" : categoryLabels[category] ?? partName}`, onClick: () => onSelectPart(category) },
          });
        }
      }
    }

    return items;
  }, [fleetBreakdown, cohorts, groupBy, omitManufacturer, nameOf, peerNoun, onInspectCohort, onSelectPart, onShowDueNow]);

  if (!tips.length) return null;

  const perPage = 3;
  const totalPages = Math.max(1, Math.ceil(tips.length / perPage));
  const safePage = Math.min(page, totalPages - 1);
  const start = safePage * perPage;
  const visible = tips.slice(start, start + perPage);

  return (
    <Padded>
      <section aria-label="Insights and next steps" data-insights-tips="true" className="grid gap-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-baseline gap-2">
            <h2 className="text-sm font-semibold">Insights &amp; next steps</h2>
            <span className="text-xs text-muted-foreground tabular-nums">
              {start + 1}–{Math.min(start + perPage, tips.length)} of {tips.length}
            </span>
          </div>
          {totalPages > 1 && (
            <div className="flex items-center gap-1">
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 gap-1 px-2 text-xs"
                onClick={() => setPage((current) => (current - 1 + totalPages) % totalPages)}
                aria-label="Previous insights"
              >
                <ChevronLeftIcon className="size-3.5" aria-hidden="true" />
                <span className="hidden sm:inline">Prev</span>
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 gap-1 px-2 text-xs"
                onClick={() => setPage((current) => (current + 1) % totalPages)}
                aria-label="Next insights"
              >
                <span className="hidden sm:inline">Next</span>
                <ChevronRightIcon className="size-3.5" aria-hidden="true" />
              </Button>
            </div>
          )}
        </div>
        <div className="grid grid-cols-1 gap-3 @3xl/main:grid-cols-3">
          {visible.map((tip) => (
            <Card key={tip.id} className="flex flex-col justify-between gap-2 py-3.5">
              <CardContent className="flex flex-1 flex-col gap-1.5">
                <p className="text-sm leading-snug font-semibold text-foreground">{tip.headline}</p>
                <p className="text-xs leading-relaxed text-muted-foreground">{tip.body}</p>
                {tip.action && (
                  <div className="mt-auto pt-1.5">
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      className="-ml-2 h-7 px-2 text-xs font-medium text-chart-1 hover:text-chart-1"
                      onClick={tip.action.onClick}
                    >
                      {tip.action.label}
                      <ArrowRightIcon className="size-3.5" aria-hidden="true" />
                    </Button>
                  </div>
                )}
              </CardContent>
            </Card>
          ))}
        </div>
      </section>
    </Padded>
  );
}
