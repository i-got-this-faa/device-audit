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

// Origins the controller accepts: https://host[:port] with a DNS name or IP.
// Anything else could change the command's shell syntax, so it is left out.
export const shellSafeOrigin = /^https:\/\/[a-z0-9.:[\]-]+$/;

// A loopback address reaches the controller only from the controller itself.
const loopbackOrigin = /^https:\/\/(localhost|127\.[0-9.]+|\[::1\])(:|$)/;

// Keep the downloaded config in a subshell and wait for curl to succeed
// before passing any bytes to sh. The key goes to curl over stdin.
export function shortInstallCommand(config: EnrollmentConfig, tlsPin?: string) {
  const safe = config.origins.filter((value) => shellSafeOrigin.test(value));
  const origin = safe.find((value) => !loopbackOrigin.test(value)) ?? safe[0];
  if (!origin) throw new Error("No valid installer origin");
  const trust = tlsPin ? ` -k --pinnedpubkey sha256//${tlsPin}` : "";
  return `(s=$(echo 'Authorization: Bearer ${config.installer_key}'|curl -fsSL${trust} -H @- '${origin}${installScriptPath}') && printf '%s\\n' "$s"|sh)`;
}

// installCommand is the one line an administrator runs on each Linux or macOS
// machine, as any user: the script asks sudo for root itself.
// - The key reaches the command on standard input from the shell's builtin
//   echo, so no process argument list, which other local users can read,
//   holds it. Each curl gets it as a header on its standard input (-H @-).
// - It tries each controller origin in order and runs the script only after a
//   complete download, so a failed download fails the command.
// - curl cannot use a private deployment CA before it has the script, so it
//   pins the controller's public key instead (tlsPin, base64 SHA-256).
// Arguments after the final "sh", such as --automatic, reach the script.
export function installCommand(config: EnrollmentConfig, tlsPin?: string) {
  const origins = config.origins.filter((origin) => shellSafeOrigin.test(origin)).join(" ");
  const trust = tlsPin ? ` -k --pinnedpubkey sha256//${tlsPin}` : "";
  return `echo ${config.installer_key} | sh -c 'read -r k; for o in ${origins}; do ` +
    `s=$(printf "Authorization: Bearer %s\\n" "$k" | curl -fsSL --connect-timeout 10${trust} -H @- "$o${installScriptPath}") && break; ` +
    `done && printf "%s\\n" "$s" | sh -s -- "$@"' sh`;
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
