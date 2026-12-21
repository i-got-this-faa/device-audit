import { isRecord } from "./record";

// Fixes for every EnrollmentErrorV1 reason emitted by /admin/* routes.
export const adminRejectionFixes: Record<string, string> = {
  tls_required: "Use the controller’s HTTPS address; onboarding and enrollment require TLS.",
  enrollment_settings_required: "Save the controller addresses in Onboarding first.",
  ca_pem_too_large: "Keep the combined controller and additional CA certificates within 16 KiB (PEM), then save again.",
  bootstrap_invalid: "Sign in again as an administrator and retry.",
  storage_unavailable: "Run controller --check-config and restore PostgreSQL access, then retry.",
  invalid_payload: "Check the submitted fields and reload Onboarding if the controller was updated.",
};

export function adminRejectionFix(reason: unknown) {
  return typeof reason === "string" && Object.hasOwn(adminRejectionFixes, reason) ? adminRejectionFixes[reason] : undefined;
}

export type Outcome = { ok: true; raw: unknown } | { ok: false; message: string; status?: number };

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
      ok: false, status: response.status, message:
        response.status === 401 ? "Your session has ended. Sign in again." :
        statusMessages[response.status] ?? adminRejectionFix(reason) ??
        (response.status === 403 ? "Administrator changes need a sign-in from the last five minutes. Sign in again, then retry." :
        response.status === 400 ? "The controller rejected these values. Check each field." :
        `The change could not be saved (HTTP ${response.status}).`),
    };
  } catch {
    return { ok: false, message: "The controller could not confirm the change. Reload to check its current state." };
  }
}
