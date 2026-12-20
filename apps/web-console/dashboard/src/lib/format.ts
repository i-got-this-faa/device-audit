export const formatCount = new Intl.NumberFormat("en-US").format;

// Compact age for a sample: "Just now", "42s ago", "3 min ago", "5 h ago", "2 d ago".
export function formatAge(seconds: number) {
  if (seconds < 5) return "Just now";
  if (seconds < 60) return `${Math.floor(seconds)}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`;
  return `${Math.floor(seconds / 86400)} d ago`;
}

export function formatDuration(seconds: number) {
  if (seconds % 3600 === 0) return `${seconds / 3600} h`;
  if (seconds % 60 === 0) return `${seconds / 60} min`;
  return `${seconds}s`;
}

export function percent(part: number, whole: number) {
  return whole > 0 ? Math.round((part / whole) * 100) : 0;
}

const knownHardwareTokens: Record<string, string> = {
  hp: "HP",
  asus: "ASUS",
  ibm: "IBM",
  msi: "MSI",
  lg: "LG",
  sff: "SFF",
  aio: "AIO",
  tuf: "TUF",
  xps: "XPS",
  optiplex: "OptiPlex",
  poweredge: "PowerEdge",
  thinkpad: "ThinkPad",
  thinkcentre: "ThinkCentre",
  thinkstation: "ThinkStation",
  thinksystem: "ThinkSystem",
  elitebook: "EliteBook",
  elitedesk: "EliteDesk",
  probook: "ProBook",
  proliant: "ProLiant",
  expertbook: "ExpertBook",
  expertcenter: "ExpertCenter",
  ideapad: "IdeaPad",
};

function formatHardwareToken(token: string) {
  const lower = token.toLowerCase();
  if (knownHardwareTokens[lower]) return knownHardwareTokens[lower];
  if (/^gen\d+$/.test(lower)) return `Gen${lower.slice(3)}`;
  if (/[0-9]/.test(token) && /[a-z]/i.test(token)) return token.toUpperCase();
  return token ? token[0]!.toUpperCase() + token.slice(1) : "";
}

// Display formatter for canonical lowercase manufacturer or model labels.
export function formatHardwareLabel(value?: string | null) {
  if (!value) return "";
  return value.trim().split(/\s+/).filter(Boolean).map(formatHardwareToken).join(" ");
}

// Formats a hardware maker, optional model, and optional manufacture year for display.
export function formatHardwareName(manufacturer?: string | null, model?: string | null, manufactureYear?: number | null) {
  const maker = formatHardwareLabel(manufacturer);
  const modelLabel = formatHardwareLabel(model);
  const year = manufactureYear ? `(${manufactureYear})` : "";
  return [maker, modelLabel, year].filter(Boolean).join(" ");
}

// packages/contracts OpaqueIDPattern for a group (lab or area) ID, as an HTML
// pattern attribute.
export const groupIDPattern = "[A-Za-z0-9][A-Za-z0-9._:\\-]{0,127}";
