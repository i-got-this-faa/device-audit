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
  readings: Reading[];
};

export type ReadingAverage = {
  short: string;
  avg: number;
  count: number;
};

export type Snapshot = {
  state: "ready" | "empty" | "not-configured";
  evaluatedAt: string;
  total: number;
  partial: boolean;
  fixtureCount: number;
  attentionCount?: number;
  averages?: ReadingAverage[];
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
