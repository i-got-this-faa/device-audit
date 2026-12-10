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

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this script as root, for example with sudo." >&2
  exit 1
fi

tmpdir="$(mktemp -d "\${TMPDIR:-/tmp}/device-audit-enroll.XXXXXX")"
chmod 700 "$tmpdir"
trap 'rm -rf "$tmpdir"' EXIT
trap 'exit 130' INT TERM

fetch_file() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$2" "$1"
  else
    echo "Neither curl nor wget is installed; cannot download endpoint-agent." >&2
    return 1
  fi
}

resolve_latest_tag() {
  latest_url="https://github.com/$1/releases/latest"
  if command -v curl >/dev/null 2>&1; then
    final_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$latest_url")"
  elif command -v wget >/dev/null 2>&1; then
    final_url="$(wget --spider -S "$latest_url" 2>&1 | awk '/^[[:space:]]*[Ll]ocation:/ {loc=$2} END {gsub(/\\r/, "", loc); print loc}')"
  else
    echo "Neither curl nor wget is installed; cannot resolve latest release." >&2
    return 1
  fi
  case "$final_url" in
    */releases/tag/*) printf '%s\\n' "\${final_url##*/}" ;;
    *)
      echo "Could not resolve latest release tag from $latest_url." >&2
      return 1
      ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "Neither sha256sum nor shasum is installed; cannot verify download." >&2
    return 1
  fi
}

download_agent() {
  case "$(uname -s)" in
    Linux) os="linux" ;;
    Darwin) os="darwin" ;;
    *)
      echo "Unsupported OS: $(uname -s). Pass a local endpoint-agent path as the first argument." >&2
      return 1
      ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    *)
      echo "Unsupported architecture: $(uname -m). Pass a local endpoint-agent path as the first argument." >&2
      return 1
      ;;
  esac
  if [ "$os" = "darwin" ] && [ "$arch" != "arm64" ]; then
    echo "Prebuilt macOS endpoint-agent releases are only published for arm64. Pass a local binary path instead." >&2
    return 1
  fi

  repo="\${DEVICE_AUDIT_RELEASE_REPO:-i-got-this-faa/device-audit}"
  tag="\${DEVICE_AUDIT_RELEASE_TAG:-}"
  if [ -z "$tag" ]; then
    tag="$(resolve_latest_tag "$repo")"
  fi
  case "$tag" in
    ""|*[!A-Za-z0-9._-]*)
      echo "Invalid release tag: $tag" >&2
      return 1
      ;;
  esac

  asset="device-audit-endpoint-agent-\${tag}-\${os}-\${arch}.tar.gz"
  base_url="\${DEVICE_AUDIT_RELEASE_BASE_URL:-https://github.com/\${repo}/releases/download/\${tag}}"
  echo "Downloading endpoint-agent \${tag} (\${os}/\${arch})..." >&2
  fetch_file "\${base_url}/\${asset}" "$tmpdir/$asset"
  fetch_file "\${base_url}/SHA256SUMS" "$tmpdir/SHA256SUMS"

  expected="$(awk -v target="$asset" '$2 == target || $2 == ("*" target) {print $1; exit}' "$tmpdir/SHA256SUMS")"
  if [ -z "$expected" ]; then
    echo "Checksum entry for $asset not found in SHA256SUMS." >&2
    return 1
  fi
  actual="$(sha256_file "$tmpdir/$asset")"
  if [ "$actual" != "$expected" ]; then
    echo "Checksum mismatch for $asset (expected $expected, got $actual)." >&2
    return 1
  fi

  mkdir -p "$tmpdir/bin"
  tar -xzf "$tmpdir/$asset" -C "$tmpdir/bin" endpoint-agent
  install -d -m 0755 /usr/local/bin
  install -m 0755 "$tmpdir/bin/endpoint-agent" /usr/local/bin/endpoint-agent
  agent="/usr/local/bin/endpoint-agent"
}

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
if [ -z "$agent" ] && [ "\${DEVICE_AUDIT_NO_DOWNLOAD:-0}" != "1" ]; then
  download_agent
fi
if [ -z "$agent" ] || [ ! -x "$agent" ]; then
  echo "endpoint-agent was not found in PATH or standard locations. Pass its path as the first argument." >&2
  exit 1
fi

state_root="\${DEVICE_AUDIT_STATE_ROOT:-/var/lib/device-audit}"
install -d -m 0700 "$state_root"
config="$tmpdir/enrollment.json"
cat > "$config" <<'DEVICE_AUDIT_ENROLLMENT_CONFIG'
${JSON.stringify(config)}
DEVICE_AUDIT_ENROLLMENT_CONFIG

"$agent" --enroll --state-dir "$state_root/identity" --enrollment-config "$config"
echo "Enrolled. The identity is in $state_root/identity." >&2

if [ "\${DEVICE_AUDIT_NO_SERVICE:-0}" != "1" ] && [ "$state_root" = "/var/lib/device-audit" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  if [ ! -w /etc/systemd/system ]; then
    echo "Skipping systemd unit install because /etc/systemd/system is not writable." >&2
  else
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
    systemctl enable device-audit-endpoint.service
    systemctl restart device-audit-endpoint.service
    echo "Service device-audit-endpoint.service enabled and started." >&2
  fi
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
