// Builds the endpoint files and command for a new installer. The config holds
// the installer key, which the controller returns once; these are the only copies.

export type EnrollmentConfig = {
  schema_version: "device-audit.enrollment-config.v1";
  deployment_id: string;
  installer_id: string;
  origins: string[];
  ca_pem: string | null;
  device_prefix: string;
  installer_key: string;
  expires_at: string;
};

export const windowsConfigName = "device-audit-enrollment.json";

// acceptsInstallers reports whether a discovery response's
// X-Device-Audit-Capabilities value lets current agents redeem an installer.
// A proxy that drops the header makes every new agent refuse to enroll.
export function acceptsInstallers(capabilities: string | null) {
  return (capabilities ?? "").split(",").some((token) => token.trim() === "installer_token_request_v2");
}

export function linuxScriptName(prefix: string) {
  return `device-audit-onboard-${prefix}.sh`;
}

export function windowsConfig(config: EnrollmentConfig) {
  return JSON.stringify(config, null, 2) + "\n";
}

// installScriptPath serves the Linux and macOS onboarding script, rendered by
// the controller for the installer key sent as the bearer credential.
export const installScriptPath = "/v1/enrollment/install.sh";

// installCommand is the one line an administrator runs on each Linux or macOS
// machine, as any user: the script asks sudo for root itself. curl cannot use
// a private deployment CA before it has the script, so it pins the
// controller's public key instead (tlsPin, base64 SHA-256). curl reads the
// key header from standard input (-H @-) and the shell's builtin echo writes
// it, so no process argument list, which other local users can read, holds it.
export function installCommand(config: EnrollmentConfig, tlsPin?: string) {
  const trust = tlsPin ? ` -k --pinnedpubkey 'sha256//${tlsPin}'` : "";
  return `echo 'Authorization: Bearer ${config.installer_key}' | curl -fsSL${trust} -H @- ${config.origins[0]}${installScriptPath} | sh`;
}

export function download(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.rel = "noopener";
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}
