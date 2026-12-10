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

// linuxScript is the one-shot root installer: it downloads and verifies the
// latest endpoint-agent release, enrolls, and starts the reporting service.
// The config sits in a quoted heredoc, so the shell expands nothing inside it;
// JSON.stringify output is one line and cannot contain the terminator line.
export function linuxScript(config: EnrollmentConfig, label: string) {
  return `#!/bin/sh
# Device Audit onboarding: ${label.replace(/[\r\n]/g, " ")}
# Expires ${config.expires_at}. Tries, in order: ${config.origins.join(", ")}
# This file contains a reusable installer key. Keep it private, and revoke the
# installer in the console when you no longer need it.
#
# Usage: sudo sh ${linuxScriptName(config.device_prefix)}
#    or, as root: curl -fsSL <link to this file> | sh
#
# Downloads the latest endpoint-agent release and checks it against the
# release's SHA256SUMS, enrolls this machine, and starts the
# device-audit-endpoint service, which reports signed telemetry every minute.
# Rerun it to upgrade the agent; the enrolled identity is kept.
# Pin a release with DEVICE_AUDIT_RELEASE_TAG=v1.2.3, or pass a local
# endpoint-agent binary as the first argument.
set -eu
umask 077

say() { printf 'device-audit: %s\\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run this script as root: sudo sh $0"
os="$(uname -s)"
case "$os" in
  Linux|Darwin) ;;
  *) die "unsupported OS: $os" ;;
esac

repo="i-got-this-faa/device-audit"
bin_dir="/usr/local/bin"
agent="$bin_dir/endpoint-agent"
state_dir="/var/lib/device-audit/identity"
unit="device-audit-endpoint.service"

tmpdir="$(mktemp -d "\${TMPDIR:-/tmp}/device-audit.XXXXXX")"
trap 'rm -rf "$tmpdir"' EXIT
trap 'exit 130' INT TERM

fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$2" "$1"
  else
    die "install curl or wget first"
  fi
}

latest_tag() {
  url="https://github.com/$repo/releases/latest"
  if command -v curl >/dev/null 2>&1; then
    final="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$url")"
  else
    final="$(wget --spider -S "$url" 2>&1 | awk '/^ *[Ll]ocation:/ {loc=$2} END {sub(/\\r$/, "", loc); print loc}')"
  fi
  case "$final" in
    */releases/tag/*) printf '%s\\n' "\${final##*/}" ;;
  esac
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# The whole body is one function, so a shell reading this file from a pipe
# parses all of it before running any of it.
main() {
# 1. Install the agent. Copy, then rename, so a running service never
# executes a half-written binary.
if [ $# -gt 0 ]; then
  [ -f "$1" ] && [ -x "$1" ] || die "$1 is not an executable endpoint-agent"
  source_agent="$1"
else
  case "$(uname -m)" in
    x86_64|amd64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac
  platform="$(printf '%s' "$os" | tr '[:upper:]' '[:lower:]')"
  tag="\${DEVICE_AUDIT_RELEASE_TAG:-}"
  [ -n "$tag" ] || tag="$(latest_tag)"
  case "$tag" in
    ""|*[!A-Za-z0-9._-]*) die "could not resolve the endpoint-agent release (got '$tag')" ;;
  esac
  asset="device-audit-endpoint-agent-$tag-$platform-$arch.tar.gz"
  base="https://github.com/$repo/releases/download/$tag"
  say "downloading endpoint-agent $tag ($platform/$arch)"
  fetch "$base/$asset" "$tmpdir/$asset" || die "download failed: $base/$asset"
  fetch "$base/SHA256SUMS" "$tmpdir/SHA256SUMS" || die "download failed: $base/SHA256SUMS"
  want="$(awk -v f="$asset" '$2 == f || $2 == ("*" f) {print $1; exit}' "$tmpdir/SHA256SUMS")"
  [ -n "$want" ] || die "$asset is not listed in SHA256SUMS"
  [ "$(sha256 "$tmpdir/$asset")" = "$want" ] || die "checksum mismatch for $asset"
  tar -xzf "$tmpdir/$asset" -C "$tmpdir" endpoint-agent
  source_agent="$tmpdir/endpoint-agent"
fi
install -d -m 0755 "$bin_dir"
cp "$source_agent" "$bin_dir/.endpoint-agent.new"
chmod 0755 "$bin_dir/.endpoint-agent.new"
mv -f "$bin_dir/.endpoint-agent.new" "$agent"
say "installed $agent"

# 2. Enroll. A rerun keeps the admitted identity and fetches any mesh
# delivery files it is missing.
install -d -m 0700 "$(dirname "$state_dir")"
config="$tmpdir/enrollment.json"
cat > "$config" <<'DEVICE_AUDIT_ENROLLMENT_CONFIG'
${JSON.stringify(config)}
DEVICE_AUDIT_ENROLLMENT_CONFIG
"$agent" --enroll --state-dir "$state_dir" --enrollment-config "$config" < /dev/null > "$tmpdir/receipt.json"
device_id="$(sed -n 's/.*"device_id":"\\([^"]*\\)".*/\\1/p' "$tmpdir/receipt.json")"
say "enrolled as $device_id"
for file in mesh-address controller-mesh.pub controller-ack.pub derp-region.json; do
  [ -s "$state_dir/$file" ] || die "the controller did not provide mesh delivery ($file is missing); see the messages above"
done

if [ "$os" != "Linux" ]; then
  say "done: enrolled. The background reporting service is installed on Linux only."
  exit 0
fi

# 3. Start the reporting service.
command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] ||
  die "systemd is not running; start '$agent --daemon --state-dir $state_dir' with your init system"

unit_file() {
  cat <<UNIT
[Unit]
Description=Device Audit endpoint agent
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=$agent --daemon --state-dir $state_dir
Restart=always
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=read-only
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT
}

# NixOS and other systems with a read-only /etc/systemd/system get the unit in
# /usr/local/lib/systemd/system, which is on systemd's search path, and are
# enabled by a static wants link there.
if { unit_file > "/etc/systemd/system/$unit.new"; } 2>/dev/null; then
  chmod 0644 "/etc/systemd/system/$unit.new"
  mv -f "/etc/systemd/system/$unit.new" "/etc/systemd/system/$unit"
  systemctl daemon-reload
  systemctl enable "$unit" >/dev/null 2>&1
else
  unit_dir="/usr/local/lib/systemd/system"
  install -d -m 0755 "$unit_dir/multi-user.target.wants"
  unit_file > "$unit_dir/$unit"
  chmod 0644 "$unit_dir/$unit"
  ln -sf "../$unit" "$unit_dir/multi-user.target.wants/$unit"
  systemctl daemon-reload
fi
since="$(date '+%Y-%m-%d %H:%M:%S')"
systemctl restart "$unit"

# 4. Confirm the controller accepted a report.
say "waiting for the first accepted report"
tries=0
while [ "$tries" -lt 24 ]; do
  if journalctl -u "$unit" --since "$since" -o cat --no-pager 2>/dev/null | grep -q 'telemetry delivered: status=accepted'; then
    say "done: $device_id reports every minute. Check it with: systemctl status $unit"
    exit 0
  fi
  sleep 5
  tries=$((tries + 1))
done
journalctl -u "$unit" --since "$since" -o cat --no-pager 2>/dev/null | tail -n 20 >&2 || true
die "no accepted report within 2 minutes. The service keeps retrying; follow it with: journalctl -fu $unit"
}

main "$@"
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
