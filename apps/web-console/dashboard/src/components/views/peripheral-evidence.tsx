"use client";

import { useState } from "react";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { Button } from "@/components/ui/button";
import { humanize } from "@/components/views/view-kit";
import { signInTarget } from "@/lib/console-routes";

export type PeripheralSnapshot = { SurveyID?: string; ReceivedAt: string; Monitor: string; Keyboard: string; Mouse: string };
export type PeripheralRecommendation = {
  peripheral: string; status: string; basis: string; survey_id?: string; reported_condition?: string;
  observed?: string; reported_at: string | null; reviewed_at: string | null;
};
export type PeripheralRecommendations = { schema_version: string; device_id: string; peripherals: PeripheralRecommendation[] };

const observedText: Record<string, string> = { today: "noticed today", past_week: "noticed in the past week", longer: "noticed more than a week ago" };
const statusText: Record<string, string> = {
  replace: "Replace (reviewed)", repair: "Repair (reviewed)", no_fault_found: "No fault found (reviewed)",
  review_required: "Reported problem — needs review", reported_working: "Reported working (not verified)",
  reported_not_present: "Reported not connected", unknown: "Unknown — no usable report",
};

// Self-reported peripheral evidence for one device. It is kept apart from the
// sensor-based recommendation: nothing here changes that decision, and a
// missing report is shown as unknown rather than healthy.
export function PeripheralEvidence({ deviceID, admin, csrf, latest, unavailable, history, recommendations }: {
  deviceID: string; admin: boolean; csrf: string; latest?: PeripheralSnapshot | null; unavailable?: boolean;
  history?: PeripheralSnapshot[] | null; recommendations?: PeripheralRecommendations | null;
}) {
  const { sessionExpired, requestRefresh } = useConsoleWorkspace();
  const [pending, setPending] = useState("");
  const [message, setMessage] = useState("");
  const [stepUp, setStepUp] = useState(false);
  if (!latest && !unavailable && !recommendations) return null;

  async function review(row: PeripheralRecommendation, decision: string) {
    if (pending || !row.survey_id) return;
    setPending(row.peripheral); setMessage(""); setStepUp(false);
    try {
      const r = await fetch("/console/api/peripheral-surveys/reviews", {
        method: "POST", cache: "no-store", credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf, Accept: "application/json" },
        body: JSON.stringify({ schema_version: "device-audit.peripheral-review.v1", device_id: deviceID, survey_id: row.survey_id, peripheral: row.peripheral, decision }),
      });
      if (r.status === 401) { sessionExpired(); return; }
      if (r.status === 403) { setStepUp(true); setMessage("A recent administrator sign-in is required to record a review."); return; }
      if (r.status === 409) { setMessage("A different decision is already recorded for this report."); return; }
      if (!r.ok) { setMessage("The review couldn’t be recorded. Refresh and retry."); return; }
      setMessage(`Recorded ${humanize(decision).toLowerCase()} for the ${row.peripheral}.`);
      requestRefresh();
    } catch {
      setMessage("The review request didn’t complete. Refresh to check whether it was recorded.");
    } finally { setPending(""); }
  }

  const rows = recommendations?.peripherals ?? [];
  const past = (history ?? []).slice(1);
  return <section aria-labelledby="peripheral-heading" className="space-y-3 rounded-lg border bg-card p-4 text-sm">
    <h2 id="peripheral-heading" className="font-semibold">Peripheral condition reported by the device user</h2>
    {unavailable ? <p role="status">Couldn’t read peripheral survey history.</p> : <>
      <p className="text-muted-foreground">
        {latest ? <>Latest answer received {new Date(latest.ReceivedAt).toLocaleString()}. </> : <>No survey answer from this device. </>}
        Self-reports are not sensor measurements and do not change the recommendation above. Review a reported problem before repairing or replacing the accessory.
      </p>
      <ul className="grid gap-2 sm:grid-cols-3">
        {rows.map(row => <li key={row.peripheral} className="space-y-1 rounded-md border p-3">
          <p className="font-medium">{humanize(row.peripheral)}</p>
          <p>{statusText[row.status] ?? humanize(row.status)}</p>
          {row.reported_condition && <p className="text-muted-foreground">Reported: {humanize(row.reported_condition)}{row.observed && <>, {observedText[row.observed] ?? row.observed}</>}</p>}
          {row.reviewed_at && <p className="text-muted-foreground">Reviewed {new Date(row.reviewed_at).toLocaleString()}</p>}
          {admin && row.status === "review_required" && <div className="flex flex-wrap gap-1 pt-1">
            {(["repair", "replace", "no_fault_found"] as const).map(decision =>
              <Button key={decision} size="sm" variant="outline" disabled={!!pending}
                aria-label={`${humanize(decision)} ${row.peripheral}`} onClick={() => void review(row, decision)}>{humanize(decision)}</Button>)}
          </div>}
        </li>)}
      </ul>
      {message && <p role="status">{message}{stepUp && <> <a className="underline" href={signInTarget(`/console/devices/${encodeURIComponent(deviceID)}/lifecycle`)}>Sign in again</a></>}</p>}
      {past.length > 0 && <details>
        <summary className="cursor-pointer">Earlier answers ({past.length})</summary>
        <ul className="mt-2 space-y-1">{past.map(row => <li key={`${row.SurveyID}-${row.ReceivedAt}`} className="tabular-nums">
          {new Date(row.ReceivedAt).toLocaleDateString()}: monitor {humanize(row.Monitor).toLowerCase()}, keyboard {humanize(row.Keyboard).toLowerCase()}, mouse {humanize(row.Mouse).toLowerCase()}
        </li>)}</ul>
      </details>}
    </>}
  </section>;
}
