export const deviceViews = [
  { segment: "", label: "Overview" },
  { segment: "history", label: "History" },
  { segment: "predictions", label: "Predictions" },
  { segment: "diagnostics", label: "Diagnostics" },
  { segment: "lifecycle", label: "Lifecycle" },
] as const;

export type ConsoleScreen = "devices" | "device" | "history" | "predictions" | "diagnostics" | "lifecycle" |
  "fleet" | "insights" | "federated" | "round" | "audit" | "manifest" | "access" | "workflows" | "onboarding" | "part-prices" | "replacement-budget" | "assistant" | "peripheral-surveys";

export const screenTitles: Record<ConsoleScreen, string> = {
  devices: "Devices", device: "Device detail", history: "Device history", predictions: "Device predictions",
  diagnostics: "Device diagnostics", lifecycle: "Device lifecycle", fleet: "Fleet hierarchy", insights: "Hardware insights",
  federated: "Federated rounds", round: "Federated round", audit: "Audit reports",
  manifest: "Audit report", access: "Console access", workflows: "Workflows", onboarding: "Onboarding", "part-prices": "Part prices", "replacement-budget": "Replacement budget", assistant: "Fleet assistant", "peripheral-surveys": "Peripheral surveys",
};

export function consoleIdentifier(segment: string): string | undefined {
  try {
    const id = decodeURIComponent(segment);
    if (/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(id)) return id;
  } catch {
    return undefined;
  }
}

export function consoleScreen(path: readonly string[]): ConsoleScreen | undefined {
  const [section, id, tab] = path;
  if (section === "devices") {
    if (path.length === 1) return "devices";
    if (path.length === 2) return "device";
    if (path.length === 3 && (tab === "history" || tab === "predictions" || tab === "diagnostics" || tab === "lifecycle")) return tab;
  }
  if (path.length === 1 && (section === "fleet" || section === "insights" || section === "access" || section === "workflows" || section === "onboarding" || section === "part-prices" || section === "replacement-budget" || section === "assistant" || section === "peripheral-surveys")) return section;
  if (section === "federated" && path.length <= 2) return id ? "round" : "federated";
  if (section === "audit-manifests" && path.length <= 2) return id ? "manifest" : "audit";
}

export function signInTarget(pathname: string) {
  const canonical = pathname.replace(/%3a/gi, ":").replace(/\/$/, "");
  const parts = canonical.split("/").filter(Boolean);
  const requested = canonical.startsWith("/console") && parts[0] === "console" &&
    (parts.length === 1 || canonical === "/console/dashboard" || consoleScreen(parts.slice(1)));
  return "/auth/login?return_to=" + encodeURIComponent(requested ? canonical : "/console/dashboard");
}
