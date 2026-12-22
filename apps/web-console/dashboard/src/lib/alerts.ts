import { formatAge } from "@/lib/format";
import { isRecord } from "@/lib/record";

export type AlertKind =
  | "device_silent"
  | "device_never_reported"
  | "component_critical"
  | "component_degraded"
  | "hardware_changed"
  | "controller_ops";

export type AlertSeverity = "warning" | "critical";
export type AlertState = "open" | "acknowledged" | "resolved";
export type AlertStateFilter = "open" | "unacknowledged" | "acknowledged" | "resolved" | "all";

export type AlertItem = {
  id: number;
  kind: AlertKind | string;
  severity: AlertSeverity;
  state: AlertState;
  device_id: string | null;
  device_name: string | null;
  component: string | null;
  summary: string;
  opened_at: string;
  last_seen_at: string;
  acknowledged_by: string | null;
  acknowledged_at: string | null;
  resolved_at: string | null;
};

export type AlertPage = {
  schema_version: string;
  deployment_id: string;
  open_count: number;
  unacknowledged_count: number;
  critical_count: number;
  limit: number;
  next_after: string | null;
  alerts: AlertItem[];
};

const kindLabels: Record<string, string> = {
  device_silent: "Silent device",
  device_never_reported: "Never reported",
  component_critical: "Component critical",
  component_degraded: "Component degraded",
  hardware_changed: "Hardware changed",
  controller_ops: "Controller ops",
};

export function alertKindLabel(kind: string): string {
  return kindLabels[kind] ?? kind.replaceAll("_", " ");
}

export function alertSeverityLabel(severity: AlertSeverity): string {
  return severity === "critical" ? "Critical" : "Warning";
}

export function alertStateLabel(state: AlertState): string {
  switch (state) {
    case "acknowledged":
      return "Acknowledged";
    case "resolved":
      return "Resolved";
    default:
      return "Open";
  }
}

export function formatAlertAge(iso: string): string {
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  const seconds = Math.max(0, Math.floor((Date.now() - parsed) / 1000));
  return formatAge(seconds);
}

function isAlertItem(value: unknown): value is AlertItem {
  return (
    isRecord(value) &&
    typeof value.id === "number" &&
    typeof value.kind === "string" &&
    (value.severity === "warning" || value.severity === "critical") &&
    (value.state === "open" || value.state === "acknowledged" || value.state === "resolved") &&
    (value.device_id === null || typeof value.device_id === "string") &&
    (value.device_name === null || typeof value.device_name === "string") &&
    (value.component === null || typeof value.component === "string") &&
    typeof value.summary === "string" &&
    typeof value.opened_at === "string" &&
    typeof value.last_seen_at === "string" &&
    (value.acknowledged_by === null || typeof value.acknowledged_by === "string") &&
    (value.acknowledged_at === null || typeof value.acknowledged_at === "string") &&
    (value.resolved_at === null || typeof value.resolved_at === "string")
  );
}

export function readAlertPage(raw: unknown): AlertPage | undefined {
  if (
    !isRecord(raw) ||
    raw.schema_version !== "device-audit.alerts.v1" ||
    typeof raw.open_count !== "number" ||
    typeof raw.unacknowledged_count !== "number" ||
    typeof raw.critical_count !== "number" ||
    typeof raw.limit !== "number" ||
    (raw.next_after !== null && typeof raw.next_after !== "string") ||
    !Array.isArray(raw.alerts) ||
    !raw.alerts.every(isAlertItem)
  ) {
    return undefined;
  }
  return raw as AlertPage;
}

export function readAcknowledgeResponse(raw: unknown): AlertItem | undefined {
  if (!isRecord(raw) || raw.schema_version !== "device-audit.alert-acknowledge.v1" || !isAlertItem(raw.alert)) {
    return undefined;
  }
  return raw.alert;
}
