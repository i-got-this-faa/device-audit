export const deviceViews = [
  { segment: "", label: "Overview" },
  { segment: "history", label: "History" },
  { segment: "predictions", label: "Predictions" },
  { segment: "diagnostics", label: "Diagnostics" },
  { segment: "lifecycle", label: "Lifecycle" },
] as const;

export type ConsoleScreen = "alerts" | "devices" | "device" | "history" | "predictions" | "diagnostics" | "lifecycle" |
  "fleet" | "components" | "insights" | "federated" | "round" | "audit" | "manifest" | "access" | "workflows" | "onboarding" | "part-prices" | "replacement-budget" | "recommendations" | "assistant" | "peripheral-surveys" | "feedback" | "agent-updates";

export const screenTitles: Record<ConsoleScreen, string> = {
  alerts: "Alerts", devices: "Devices", device: "Device detail", history: "Device history", predictions: "Device predictions",
  diagnostics: "Device diagnostics", lifecycle: "Device lifecycle", fleet: "Fleet hierarchy", components: "Components", insights: "Hardware insights",
  federated: "Federated rounds", round: "Federated round", audit: "Audit reports",
  manifest: "Audit report", access: "Console access", workflows: "Workflows", onboarding: "Onboarding", "part-prices": "Part prices", "replacement-budget": "Replacement budget", recommendations: "Recommendations", assistant: "Fleet assistant", "peripheral-surveys": "Peripheral surveys", feedback: "User feedback", "agent-updates": "Agent updates",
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
  if (path.length === 1 && (section === "alerts" || section === "fleet" || section === "components" || section === "insights" || section === "access" || section === "workflows" || section === "onboarding" || section === "part-prices" || section === "replacement-budget" || section === "recommendations" || section === "assistant" || section === "peripheral-surveys" || section === "feedback" || section === "agent-updates")) return section;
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

type NavTab = { section: string; title: string; url: string; adminOnly?: true };
type NavGroup = { id: string; title: string; tabs: readonly NavTab[] };

// The console's five task groups. Each tab keeps its own route, so links and
// bookmarks still work; the sidebar shows groups and a group with more than
// one visible tab shows them above the page. adminOnly hides a tab from
// viewers; the controller still refuses those routes on its own.
export const navGroups = [
  { id: "attention", title: "Needs action", tabs: [
    { section: "overview", title: "Needs action", url: "/console/dashboard" },
    { section: "alerts", title: "Alerts", url: "/console/alerts" },
    { section: "recommendations", title: "Recommendations", url: "/console/recommendations" },
  ] },
  { id: "devices", title: "Devices", tabs: [
    { section: "devices", title: "Inventory", url: "/console/devices" },
    { section: "agent-updates", title: "Agent updates", url: "/console/agent-updates", adminOnly: true },
  ] },
  { id: "costs", title: "Costs", tabs: [
    { section: "part-prices", title: "Part prices", url: "/console/part-prices" },
    { section: "replacement-budget", title: "Replacement budget", url: "/console/replacement-budget", adminOnly: true },
  ] },
  { id: "insights", title: "Insights", tabs: [
    { section: "insights", title: "Hardware", url: "/console/insights" },
    { section: "components", title: "Components", url: "/console/components" },
    { section: "fleet", title: "Cohorts", url: "/console/fleet" },
    { section: "feedback", title: "User feedback", url: "/console/feedback", adminOnly: true },
    { section: "peripheral-surveys", title: "Surveys", url: "/console/peripheral-surveys", adminOnly: true },
    { section: "federated", title: "Model rounds", url: "/console/federated" },
  ] },
  { id: "admin", title: "Admin", tabs: [
    { section: "onboarding", title: "Onboarding", url: "/console/onboarding", adminOnly: true },
    { section: "audit_manifests", title: "Audit reports", url: "/console/audit-manifests", adminOnly: true },
    { section: "access", title: "Access", url: "/console/access", adminOnly: true },
  ] },
] as const satisfies readonly NavGroup[];

export type NavGroupId = (typeof navGroups)[number]["id"];

// The groups a role can open, each with only the tabs that role may see.
// A group's link goes to its first visible tab, so a viewer never lands on
// an admin page.
export function visibleNavGroups(role: "admin" | "viewer") {
  return navGroups
    .map((group) => ({ id: group.id as NavGroupId, title: group.title, tabs: group.tabs.filter((tab: NavTab) => role === "admin" || !tab.adminOnly) }))
    .filter((group) => group.tabs.length > 0);
}
