import type { ReactNode } from "react";
import { cn } from "cn";

export type Tone = "good" | "warn" | "bad" | "idle" | "revoked";

const toneClass: Record<Tone, string> = {
  good: "text-status-good",
  warn: "text-status-warn",
  bad: "text-status-bad",
  idle: "text-status-idle",
  revoked: "text-status-revoked",
};

// Maps server state codes onto the five status tones.
const stateTone: Record<string, Tone> = {
  current: "good", verified: "good", succeeded: "good", complete: "good", completed: "good", healthy: "good",
  promoted: "good", accepted: "good", update_accepted: "good", admitted: "good", ready: "good",
  stale: "warn", blocked: "warn", pending: "warn", open: "warn", running: "warn", issued: "warn",
  degraded: "warn", warning: "warn", assigned: "warn",
  offline: "bad", failed: "bad", denied: "bad", rejected: "bad", critical: "bad", expired: "bad", dropped: "bad",
  revoked: "revoked",
};

export function toneOf(state: string): Tone {
  return stateTone[state] ?? "idle";
}

// Status is shown as its label in the status colour: no dots, pills or icons.
export function StatusText({ state, tone, children, className }: { state?: string; tone?: Tone; children: ReactNode; className?: string }) {
  return <span className={cn("font-medium", toneClass[tone ?? toneOf(state ?? "")], className)} data-state={state}>{children}</span>;
}
