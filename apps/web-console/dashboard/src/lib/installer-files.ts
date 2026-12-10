// Builds the endpoint files for a new installer. The config holds the installer
// key, which the controller returns once; these files are the only copies.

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

export function linuxScriptName(prefix: string) {
  return `device-audit-onboard-${prefix}.sh`;
}

export function windowsConfig(config: EnrollmentConfig) {
  return JSON.stringify(config, null, 2) + "\n";
}

// linuxScript embeds the config in a quoted heredoc, so the shell expands
// nothing inside it. JSON.stringify output is one line and cannot contain the
// terminator line.
export function linuxScript(config: EnrollmentConfig, label: string) {
  return `#!/bin/sh
# Device Audit onboarding (Linux / macOS): ${label.replace(/[\r\n]/g, " ")}
# Expires ${config.expires_at}. Tries, in order: ${config.origins.join(", ")}
# This file contains a reusable installer key. Keep it private, and revoke the
# installer in the console when you no longer need it.
#
# Usage: sudo sh ${linuxScriptName(config.device_prefix)} [path/to/endpoint-agent]
set -eu
umask 077

agent="\${1:-\${DEVICE_AUDIT_AGENT:-}}"
if [ -z "$agent" ]; then
  if resolved="$(command -v endpoint-agent 2>/dev/null || true)" && [ -n "$resolved" ] && [ -x "$resolved" ]; then
    agent="$resolved"
  fi
fi
if [ -z "$agent" ]; then
  for candidate in "$(dirname "$0")/endpoint-agent" /usr/local/bin/endpoint-agent /usr/bin/endpoint-agent; do
    if [ -x "$candidate" ]; then agent="$candidate"; break; fi
  done
fi
if [ -z "$agent" ] || [ ! -x "$agent" ]; then
  echo "endpoint-agent was not found in PATH or standard locations. Pass its path as the first argument." >&2
  exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "Run this script as root, for example with sudo." >&2
  exit 1
fi

state_root="\${DEVICE_AUDIT_STATE_ROOT:-/var/lib/device-audit}"
install -d -m 0700 "$state_root"
config="$(mktemp "\${TMPDIR:-/tmp}/device-audit-enroll.XXXXXX")"
trap 'rm -f "$config"' EXIT
trap 'exit 130' INT TERM
cat > "$config" <<'DEVICE_AUDIT_ENROLLMENT_CONFIG'
${JSON.stringify(config)}
DEVICE_AUDIT_ENROLLMENT_CONFIG

"$agent" --enroll --state-dir "$state_root/identity" --enrollment-config "$config"
echo "Enrolled. The identity is in $state_root/identity." >&2

if [ "\${DEVICE_AUDIT_NO_SERVICE:-0}" != "1" ] && [ "$state_root" = "/var/lib/device-audit" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  if [ "$agent" != "/usr/local/bin/endpoint-agent" ]; then
    install -d -m 0755 /usr/local/bin
    install -m 0755 "$agent" /usr/local/bin/endpoint-agent
    agent="/usr/local/bin/endpoint-agent"
  fi
  cat > /etc/systemd/system/device-audit-endpoint.service <<UNIT
[Unit]
Description=Device Audit endpoint telemetry agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$agent --daemon --state-dir $state_root/identity
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT
  chmod 0644 /etc/systemd/system/device-audit-endpoint.service
  systemctl daemon-reload
  systemctl enable --now device-audit-endpoint.service
  echo "Service device-audit-endpoint.service enabled and started." >&2
fi
`;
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
  setTimeout(() => URL.revokeObjectURL(url), 0);
}
