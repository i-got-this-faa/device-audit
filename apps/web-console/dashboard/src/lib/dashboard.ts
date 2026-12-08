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
  topSignalTier?: "S" | "A";
  activeSignals?: string[];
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

export type SubsystemSummary = {
  key: string;
  label: string;
  reporting: number;
  flagged: number;
  critical: number;
  degraded: number;
  average?: string;
};

export type Snapshot = {
  state: "ready" | "empty" | "not-configured";
  evaluatedAt: string;
  total: number;
  partial: boolean;
  fixtureCount: number;
  attentionCount?: number;
  averages?: ReadingAverage[];
  signals?: SignalSummary[];
  subsystems?: SubsystemSummary[];
  staleSeconds: number;
  offlineSeconds: number;
  counts: { state: Freshness; label: string; count: number }[];
  condition: { critical: number; degraded: number; healthy: number; unknown: number; notReported: number };
  rows: DeviceRow[];
  moreRows: number;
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
