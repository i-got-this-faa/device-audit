import { isRecord } from "./record";

export const partPriceReadinessFixes: Record<string, string> = {
  bad_key: "Provider rejected the key. On the controller host, run sh infra/deploy/setup.sh --part-prices and enter a new key.",
  quota: "Provider quota exceeded. Retry after the quota resets.",
  network: "Provider unreachable. Check outbound HTTPS connectivity from the controller.",
  response_shape: "Unexpected provider response. Check the provider API for format changes.",
};

export function readPartPriceStatus(value: unknown) {
  if (!isRecord(value) || typeof value.enabled !== "boolean") return undefined;
  const reason = typeof value.reason === "string" ? value.reason.trim() : "";
  const message = reason
    ? (Object.hasOwn(partPriceReadinessFixes, reason)
      ? partPriceReadinessFixes[reason]
      : `Price provider reported an unrecognized error (${reason}). Check controller logs and run controller --check-config.`)
    : typeof value.last_success === "string" && Number.isFinite(Date.parse(value.last_success))
      ? "Last successful price lookup " + new Date(value.last_success).toLocaleString()
      : "Price provider configured. No lookup since controller startup.";
  return { enabled: value.enabled, message };
}

export const conditions: Record<string, string> = { new: "New", refurbished: "Refurbished", unknown: "Condition not stated" };

/** A low/typical/high bracket the controller derived from public listings of one condition. */
export type Bracket = {
  confidence: string; currency: string; condition: string; listings_used: number;
  low_minor: number | null; typical_minor: number | null; high_minor: number | null;
};

function isMinor(value: unknown) {
  return value === null || (typeof value === "number" && Number.isSafeInteger(value) && value > 0);
}

export function isBracket(value: unknown): value is Bracket {
  return isRecord(value) && typeof value.confidence === "string" && typeof value.currency === "string" &&
    isMinor(value.low_minor) && isMinor(value.typical_minor) && isMinor(value.high_minor) &&
    typeof value.condition === "string" && typeof value.listings_used === "number";
}

export function money(minor: number, currency: string) {
  return new Intl.NumberFormat(undefined, { style: "currency", currency }).format(minor / 100);
}

/** The headline price: "Typical" needs three or more listings; fewer is only what was listed. */
export function estimate(bracket: Bracket) {
  if (bracket.typical_minor === null) return "";
  const range = bracket.low_minor !== null && bracket.high_minor !== null && bracket.low_minor !== bracket.high_minor ?
    ` (most listings ${money(bracket.low_minor, bracket.currency)}–${money(bracket.high_minor, bracket.currency)})` : "";
  return `${bracket.confidence === "high" ? "Typical" : "Listed"} price ${money(bracket.typical_minor, bracket.currency)}${range}`;
}

/** One line an admin can budget from; the listings are the evidence. */
export function bracketSummary(bracket: Bracket | undefined) {
  if (!bracket || bracket.typical_minor === null) return "";
  const condition = bracket.condition === "unknown" ? "" : (conditions[bracket.condition] ?? "").toLowerCase();
  return `${estimate(bracket)} · from ${bracket.listings_used} ${condition ? condition + " " : ""}listing${bracket.listings_used === 1 ? "" : "s"}`;
}
