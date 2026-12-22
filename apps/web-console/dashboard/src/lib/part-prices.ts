import { isRecord } from "./record";

export const partPriceMarkets: ReadonlyArray<readonly [string, string]> = [
  ["IN", "India"],
  ["US", "United States"],
  ["GB", "United Kingdom"],
  ["DE", "Germany"],
];

const validMarketCodes = new Set(partPriceMarkets.map(([code]) => code));
const marketLabels: Record<string, string> = Object.fromEntries(partPriceMarkets);

export function readSupportedMarkets(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const out = value.filter((item): item is string => typeof item === "string" && validMarketCodes.has(item));
  return out.length > 0 ? out : undefined;
}

export function defaultMarketFor(supportedMarkets?: readonly string[]): string {
  if (!supportedMarkets || supportedMarkets.length === 0 || supportedMarkets.includes("IN")) return "IN";
  return supportedMarkets[0];
}

export function formatMarketList(codes: readonly string[]): string {
  return codes.map((code) => (marketLabels[code] ? `${marketLabels[code]} (${code})` : code)).join(", ");
}

export const partPriceReadinessFixes: Record<string, string> = {
  bad_key: "Provider rejected the key. On the controller host, run sh infra/deploy/setup.sh --part-prices and enter a new key.",
  quota: "Provider quota exceeded. Retry after the quota resets.",
  network: "Provider unreachable. Check outbound HTTPS connectivity from the controller.",
  response_shape: "Unexpected provider response. Check the provider API for format changes.",
};

export const partPriceErrorFixes: Record<string, { admin: string; viewer: string }> = {
  unsupported_market: {
    admin: "This price provider doesn’t cover the selected market. Choose a supported market.",
    viewer: "This price provider doesn’t cover the selected market. Choose a supported market.",
  },
  invalid_part: {
    admin: "Check the manufacturer, public part number, and confirmation before retrying.",
    viewer: "Check the manufacturer, public part number, and confirmation before retrying.",
  },
  busy: {
    admin: "Too many price lookups right now. Wait a minute and try again.",
    viewer: "Too many price lookups right now. Wait a minute and try again.",
  },
  disabled: {
    admin: "Online price lookup is turned off. On the controller host, run sh infra/deploy/setup.sh --part-prices.",
    viewer: "Online price lookup is turned off. Ask your Device Audit admin to enable it.",
  },
  unavailable: {
    admin: "Price lookup is temporarily unavailable. Check controller logs and retry.",
    viewer: "Ask your Device Audit admin to check the part-price provider.",
  },
};

export const viewerProviderErrorFix = "Ask your Device Audit admin to check the part-price provider.";

export type PartPriceError = {
  reason: string;
  supportedMarkets?: string[];
};

export function readPartPriceError(value: unknown): PartPriceError | undefined {
  if (!isRecord(value) || typeof value.reason !== "string") return undefined;
  const reason = value.reason.trim();
  if (!reason) return undefined;
  return { reason, supportedMarkets: readSupportedMarkets(value.supported_markets) };
}

export function formatPartPriceError(
  error: PartPriceError | undefined,
  status: number,
  role: string,
): string {
  const isAdmin = role === "admin";
  if (error) {
    if (error.reason === "unsupported_market") {
      if (error.supportedMarkets && error.supportedMarkets.length > 0) {
        return `This price provider covers ${formatMarketList(error.supportedMarkets)}. Choose one of those markets.`;
      }
      return partPriceErrorFixes.unsupported_market[isAdmin ? "admin" : "viewer"];
    }
    if (Object.hasOwn(partPriceReadinessFixes, error.reason)) {
      return isAdmin ? partPriceReadinessFixes[error.reason] : viewerProviderErrorFix;
    }
    if (Object.hasOwn(partPriceErrorFixes, error.reason)) {
      return partPriceErrorFixes[error.reason][isAdmin ? "admin" : "viewer"];
    }
  }
  if (status === 400) return partPriceErrorFixes.invalid_part[isAdmin ? "admin" : "viewer"];
  if (status === 429) return partPriceErrorFixes.busy[isAdmin ? "admin" : "viewer"];
  if (status === 503) return partPriceErrorFixes.disabled[isAdmin ? "admin" : "viewer"];
  return partPriceErrorFixes.unavailable[isAdmin ? "admin" : "viewer"];
}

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
  return {
    enabled: value.enabled,
    message,
    supportedMarkets: readSupportedMarkets(value.supported_markets),
  };
}

export const conditions: Record<string, string> = { new: "New", refurbished: "Refurbished", unknown: "Condition not stated" };

/** A low/typical/high bracket the controller derived from public listings of one condition. */
export type Bracket = {
  provider?: string; checked_at?: string;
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
  if (bracket.provider === "manual" && bracket.checked_at) {
    return "Manual price " + money(bracket.typical_minor, bracket.currency) + " · " + new Date(bracket.checked_at).toLocaleDateString();
  }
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
