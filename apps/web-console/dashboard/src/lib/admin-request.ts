import { isRecord } from "@/lib/use-console-data";

export type Outcome = { ok: true; raw: unknown } | { ok: false; message: string };

// adminRequest sends one administrator change and maps refusals to guidance.
// statusMessages overrides the guidance for statuses the caller can explain.
export async function adminRequest(url: string, method: string, csrf: string, body: unknown, sessionExpired: () => void,
  statusMessages: Partial<Record<number, string>> = {}): Promise<Outcome> {
  try {
    const response = await fetch(url, {
      method, credentials: "same-origin", cache: "no-store",
      headers: { Accept: "application/json", "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const raw: unknown = await response.json().catch(() => undefined);
    if (response.ok) return { ok: true, raw };
    if (response.status === 401) sessionExpired();
    const reason = isRecord(raw) ? raw.reason : undefined;
    return {
      ok: false, message:
        response.status === 401 ? "Your session has ended. Sign in again." :
        reason === "tls_required" ? "Onboarding needs HTTPS." :
        reason === "enrollment_settings_required" ? "Save the controller addresses first." :
        statusMessages[response.status] ??
        (response.status === 403 ? "Administrator changes need a sign-in from the last five minutes. Sign in again, then retry." :
        response.status === 400 ? "The controller rejected these values. Check each field." :
        `The change could not be saved (HTTP ${response.status}).`),
    };
  } catch {
    return { ok: false, message: "The controller could not confirm the change. Reload to check its current state." };
  }
}
