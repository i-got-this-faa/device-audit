export const dashboardPath = "/console/dashboard";

export type Freshness = "current" | "stale" | "offline" | "no-sample" | "revoked";

export type Session = {
  subject: string;
  role: "admin" | "viewer";
  csrf_token: string;
};

export type Reading = {
  name: string;
  short: string;
  value: string | null;
  unit: string;
};

export type DeviceRow = {
  name?: string;
  id: string;
  url: string;
  freshness: Freshness;
  freshnessLabel: string;
  fixtureSource: boolean;
  hasSample: boolean;
  sequence: string;
  ageLabel: string;
  ageSeconds: number;
  marker: string;
  condition: "critical" | "degraded" | "healthy" | "unknown" | "not-reported";
  batteryHealth?: string;
  ssdWear?: string;
  topSignal?: string;
  topSignalId?: string;
  topSignalTier?: "S" | "A" | "B";
  // Server-graded signal IDs and subsystem keys; the browser never re-applies thresholds.
  activeSignals: string[];
  flaggedSubsystems: string[];
  reportingSubsystems: string[];
  readings: Reading[];
};

export type ReadingAverage = {
  short: string;
  avg: number;
  count: number;
};

export type SignalSummary = {
  signal: string;
  label: string;
  tier: "S" | "A" | "B";
  critical: number;
  degraded: number;
  devices: number;
};

// Fleet-wide, counted over every scanned device, not the roster rows.
export type SubsystemSummary = {
  key: string;
  label: string;
  // Devices with any reading for this subsystem.
  reporting: number;
  // Devices whose sample carries the reading the subsystem's signals are graded from
  // (thermal throttle for CPU, a memory error counter for RAM).
  checked: number;
  flagged: number;
  critical: number;
  degraded: number;
  average?: string;
};

export type DashboardFilter = {
  signal?: string;
  subsystem?: string;
  freshness?: Freshness;
  search?: string;
};

export type DashboardPredictionsSummary = {
  state: "ready" | "empty" | "unavailable" | "unconfigured";
  open: number;
  critical: number;
  degraded: number;
  assessed: number;
  modelUnavailable: number | null;
  insufficientEvidence: number | null;
  otherUnknown: number | null;
  fullyScored: boolean;
  stale: number;
  partial?: boolean;
  href?: string;
  actionLabel?: string;
  message?: string;
  fix?: string;
};

export type DashboardBudgetSummary = {
  state: "ready" | "empty" | "unavailable" | "unconfigured";
  currency?: string;
  lowMinor?: number;
  highMinor?: number;
  complete?: boolean;
  replace?: number;
  repair?: number;
  upgrade?: number;
  keep?: number;
  unknown?: number;
  unpricedCount?: number;
  href?: string;
  actionLabel?: string;
  message?: string;
  fix?: string;
};

export type Snapshot = {
  state: "ready" | "empty" | "not-configured";
  evaluatedAt: string;
  total: number;
  reporting?: number;
  partial: boolean;
  fixtureCount: number;
  latestSampleAt?: string;
  latestSampleAgeSeconds?: number;
  latestSampleClockAhead?: boolean;
  attentionCount?: number;
  operationalCount?: number;
  averages?: ReadingAverage[];
  signals?: SignalSummary[];
  subsystems?: SubsystemSummary[];
  predictions?: DashboardPredictionsSummary;
  budget?: DashboardBudgetSummary;
  staleSeconds: number;
  offlineSeconds: number;
  counts: { state: Freshness; label: string; count: number }[];
  condition: { critical: number; degraded: number; healthy: number; unknown: number; notReported: number };
  rows: DeviceRow[];
  moreRows: number;
  filter?: DashboardFilter;
};

export async function dashboardRequest(path: string, signal: AbortSignal, csrf?: string) {
  const headers = new Headers({ Accept: "application/json" });
  if (csrf) headers.set("X-CSRF-Token", csrf);

  return fetch(path, {
    cache: "no-store",
    credentials: "same-origin",
    method: csrf ? "POST" : "GET",
    headers,
    signal,
  });
}
