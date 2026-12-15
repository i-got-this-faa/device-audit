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

export const agentReleasesURL = "https://github.com/i-got-this-faa/device-audit/releases/latest";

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
# If the endpoint cannot reach GitHub, download the matching release archive
# and its SHA256SUMS elsewhere, then pass --archive <archive> <SHA256SUMS>.
# The endpoint still needs network access to the controller to enroll.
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
state_root="\${DEVICE_AUDIT_STATE_ROOT:-/var/lib/device-audit}"
case "$state_root" in
  /*) ;;
  *) die "DEVICE_AUDIT_STATE_ROOT must be an absolute path" ;;
esac
case "$state_root/" in
  *[!A-Za-z0-9._/-]*|*"/../"*|*"/./"*|*"//"*) die "DEVICE_AUDIT_STATE_ROOT contains unsupported path characters" ;;
esac
state_dir="$state_root/identity"
unit="device-audit-endpoint.service"

tmpdir="$(mktemp -d "\${TMPDIR:-/tmp}/device-audit.XXXXXX")"
bin_stage=
unit_stage=
cleanup() {
  [ -z "$bin_stage" ] || rm -f "$bin_stage"
  [ -z "$unit_stage" ] || rm -f "$unit_stage"
  rm -rf "$tmpdir"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl -fSL --silent --show-error --connect-timeout 10 --max-time 180 --retry 2 --retry-max-time 240 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget --no-verbose --timeout=20 --tries=3 -O "$2" "$1"
  else
    die "install curl or wget first"
  fi
}

latest_tag() {
  url="https://github.com/$repo/releases/latest"
  if command -v curl >/dev/null 2>&1; then
    final="$(curl -fsSL --connect-timeout 10 --max-time 30 -o /dev/null -w '%{url_effective}' "$url")"
  else
    final="$(wget --timeout=10 --tries=2 -S -O /dev/null "$url" 2>&1 |
      awk -v path="/$repo/releases/tag/" 'tolower($1) == "location:" && index($2, path) {loc=$2} END {sub(/\r$/, "", loc); print loc}')"
  fi
  case "$final" in
    "https://github.com/$repo/releases/tag/"*|"/$repo/releases/tag/"*) printf '%s\\n' "\${final##*/}" ;;
  esac
}

download_help() {
  say "If GitHub or release-assets.githubusercontent.com is blocked, download the matching agent archive and SHA256SUMS on an allowed network:"
  say "  ${agentReleasesURL}"
  say "Then copy both files here. If running via a pipe, save this onboarding script first as ${linuxScriptName(config.device_prefix)}."
  say "Run: sudo sh ${linuxScriptName(config.device_prefix)} --archive <archive> <SHA256SUMS> (substitute your saved script filename if different)."
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

diagnose_delivery() {
  reason="$1"
  relay="$2"
  case "$reason" in
    relay_cert_pin_mismatch)
      printf '%s\\n' "The relay certificate changed after this device enrolled. Restore the previous relay.crt and relay.key on the controller host. If they are lost, delete both there and rerun setup, which issues a new certificate and pin; then on this device run systemctl stop $unit, delete $state_dir and rerun onboarding with a new installer." ;;
    relay_tls_failed)
      printf '%s\\n' "TLS verification failed when connecting to $relay; check the relay certificate chain, hostname, and this machine's clock." ;;
    relay_unreachable)
      printf '%s\\n' "Cannot reach the relay at $relay; allow outbound TCP on the relay port and verify the relay service is running." ;;
    relay_admission_denied)
      printf '%s\\n' "The relay at $relay refused this device's network key. Open the device in Devices > Manage device. If it is revoked, retired or removed, run systemctl stop $unit, delete $state_dir and rerun onboarding with a new installer. If it is active, look for 'relay admission could not be published' in the controller log." ;;
    mesh_admission_denied)
      printf '%s\\n' "The controller refused this device (HTTP 403). Open the device in Devices > Manage device. If it is revoked, retired or removed, run systemctl stop $unit, delete $state_dir and rerun onboarding with a new installer." ;;
    controller_unreachable)
      printf '%s\\n' "The relay at $relay connected, but the controller did not answer over the mesh; check that the controller mesh listener is running and this device's network key is admitted." ;;
    controller_unavailable)
      printf '%s\\n' "The controller returned a temporary error (HTTP 408/429/5xx); check controller and database health while the service retries." ;;
    clock_skew_or_expired)
      printf '%s\\n' "The controller rejected the report timestamp (expired or ahead of clock); synchronize this machine's clock (timedatectl / NTP) and restart $unit." ;;
    signature_rejected)
      printf '%s\\n' "The controller does not accept this device's signing key. Revoke the device in Devices > Manage device, then run systemctl stop $unit, delete $state_dir and rerun onboarding with a new installer." ;;
    device_revoked)
      printf '%s\\n' "The controller revoked or retired this device; run systemctl stop $unit, delete $state_dir and re-enroll with a new installer if this machine should keep reporting." ;;
    sequence_replay)
      printf '%s\\n' "This device's saved state is older than reports the controller already accepted, usually because the machine was restored from a snapshot or cloned from another enrolled machine. Give it its own enrollment: run systemctl stop $unit, delete $state_dir and rerun onboarding with a new installer." ;;
    enrollment_rejected)
      printf '%s\\n' "The controller rejected enrollment. Check the device identity in Devices > Manage device, then retry enrollment with a fresh installer from Onboarding." ;;
    invalid_payload)
      printf '%s\\n' "The controller rejected the report payload format; check that the endpoint agent and controller versions are compatible." ;;
    ack_verification_failed)
      printf '%s\\n' "The controller's acknowledgement key differs from the one this device received at enrollment, usually because the controller was rebuilt without its previous state. Restore the controller's previous state, or run systemctl stop $unit, delete $state_dir and rerun onboarding with a new installer." ;;
    *)
      printf '%s\\n' "Delivery failed with code '$reason'; check journalctl -u $unit and connectivity to $relay, then retry." ;;
  esac
}

# The whole body is one function, so a shell reading this file from a pipe
# parses all of it before running any of it.
main() {
# Check prerequisites before installing anything or spending an enrollment use.
if [ "$os" = "Linux" ]; then
  command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] ||
    die "systemd is not running; set up reporting with your init system first"
  case "$(systemctl is-enabled "$unit" 2>/dev/null || true)" in
    masked|masked-runtime) die "$unit is masked; have an administrator unmask it before rerunning" ;;
  esac
  unit_dir="/etc/systemd/system"
  unit_stage="$(mktemp "$unit_dir/.$unit.XXXXXX" 2>/dev/null)" || unit_stage=""
  if [ -z "$unit_stage" ]; then
    # Only select a persistent path actually searched by the local systemd.
    unit_paths="$(systemd-analyze unit-paths 2>/dev/null || true)"
    for candidate in /usr/local/lib/systemd/system /usr/lib/systemd/system; do
      printf '%s\n' "$unit_paths" | grep -Fxq "$candidate" || continue
      if [ ! -d "$candidate" ]; then
        install -d -m 0755 "$candidate" 2>/dev/null || continue
      fi
      unit_stage="$(mktemp "$candidate/.$unit.XXXXXX" 2>/dev/null)" || unit_stage=""
      if [ -n "$unit_stage" ]; then
        unit_dir="$candidate"
        break
      fi
    done
    [ -n "$unit_stage" ] || die "no writable persistent systemd unit directory; configure $unit through your system configuration before enrolling"
  fi
  [ "$(readlink "$unit_dir/$unit" 2>/dev/null || true)" != "/dev/null" ] ||
    die "$unit is masked; have an administrator unmask it before rerunning"
fi

# 1. Install the agent. Copy, then rename, so a running service never
# executes a half-written binary.
case "\${1:-}" in
--archive)
  [ "$#" -eq 3 ] || die "usage: sudo sh $0 --archive <archive> <SHA256SUMS>"
  archive="$2"
  sums="$3"
  [ -f "$archive" ] && [ -r "$archive" ] && [ -f "$sums" ] && [ -r "$sums" ] ||
    die "the local archive and SHA256SUMS must both be readable files"
  asset="\${archive##*/}"
  ;;
"")
  [ "$#" -eq 0 ] || die "pass an executable endpoint-agent or --archive <archive> <SHA256SUMS>"
  ;;
*)
  [ "$#" -eq 1 ] && [ -f "$1" ] && [ -x "$1" ] ||
    die "pass one executable endpoint-agent or --archive <archive> <SHA256SUMS>"
  source_agent="$1"
  ;;
esac

if [ -z "\${source_agent:-}" ]; then
  # Name a missing tool before any download, so it is not mistaken for a
  # blocked network.
  if [ "\${1:-}" != "--archive" ]; then
    command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 ||
      die "install curl or wget, or download the release on another machine and run with --archive <archive> <SHA256SUMS>"
  fi
  command -v tar >/dev/null 2>&1 || die "install tar first"
  command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 ||
    die "install sha256sum (coreutils) or shasum first"
  case "$(uname -m)" in
    x86_64|amd64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac
  platform="$(printf '%s' "$os" | tr '[:upper:]' '[:lower:]')"
  if [ "\${1:-}" != "--archive" ]; then
    if [ "$platform/$arch" = "darwin/amd64" ]; then
      die "no Intel macOS release archive is published; pass a trusted local Intel endpoint-agent executable"
    fi
    tag="\${DEVICE_AUDIT_RELEASE_TAG:-}"
    [ -n "$tag" ] || tag="$(latest_tag)" || tag=""
    case "$tag" in
      ""|*[!A-Za-z0-9._-]*) download_help; die "could not resolve the endpoint-agent release" ;;
    esac
    asset="device-audit-endpoint-agent-$tag-$platform-$arch.tar.gz"
    base="https://github.com/$repo/releases/download/$tag"
    archive="$tmpdir/$asset"
    sums="$tmpdir/SHA256SUMS"
    say "downloading endpoint-agent $tag ($platform/$arch)"
    fetch "$base/$asset" "$archive" || { download_help; die "download failed: $base/$asset"; }
    fetch "$base/SHA256SUMS" "$sums" || { download_help; die "download failed: $base/SHA256SUMS"; }
  else
    case "$asset" in
      device-audit-endpoint-agent-?*-"$platform-$arch.tar.gz") ;;
      *) die "expected an official endpoint-agent release archive for $platform/$arch (keep its original filename)" ;;
    esac
    case "$asset" in
      *[!A-Za-z0-9._-]*) die "unexpected characters in release archive filename" ;;
    esac
    # Check and extract the same private copy, not a file another user can
    # modify between verification and extraction.
    cp -- "$archive" "$tmpdir/$asset"
    cp -- "$sums" "$tmpdir/SHA256SUMS"
    archive="$tmpdir/$asset"
    sums="$tmpdir/SHA256SUMS"
  fi
  want="$(awk -v f="$asset" '($2 == f || $2 == ("*" f)) && length($1) == 64 && $1 !~ /[^0-9a-f]/ {print $1; exit}' "$sums")"
  [ -n "$want" ] || die "$asset is not listed with a valid checksum in SHA256SUMS"
  [ "$(sha256 "$archive")" = "$want" ] || die "checksum mismatch for $asset"
  tar -xzf "$archive" -C "$tmpdir" endpoint-agent
  source_agent="$tmpdir/endpoint-agent"
fi
install -d -m 0755 "$bin_dir"
bin_stage="$(mktemp "$bin_dir/.endpoint-agent.XXXXXX")"
cp "$source_agent" "$bin_stage"
chmod 0755 "$bin_stage"
mv -f "$bin_stage" "$agent"
bin_stage=
say "installed $agent"

# 2. Enroll. A rerun keeps the admitted identity and fetches any mesh
# delivery files it is missing.
if [ ! -d "$state_root" ]; then
  install -d -m 0700 "$state_root"
fi
config="$tmpdir/enrollment.json"
cat > "$config" <<'DEVICE_AUDIT_ENROLLMENT_CONFIG'
${JSON.stringify(config)}
DEVICE_AUDIT_ENROLLMENT_CONFIG
"$agent" --enroll --state-dir "$state_dir" --enrollment-config "$config" < /dev/null > "$tmpdir/receipt.json"
device_id="$(sed -n 's/.*"device_id":"\\([^"]*\\)".*/\\1/p' "$tmpdir/receipt.json")"
say "enrolled as $device_id"
if [ "$os" != "Linux" ]; then
  say "done: enrolled. The background reporting service is installed on Linux only."
  exit 0
fi
for file in mesh-address controller-mesh.pub controller-ack.pub derp-region.json; do
  [ -s "$state_dir/$file" ] || die "the controller did not provide mesh delivery ($file is missing); see the messages above"
done

# 3. Start the reporting service.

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
ReadWritePaths=$state_dir
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT
}

unit_file > "$unit_stage"
chmod 0644 "$unit_stage"
mv -f "$unit_stage" "$unit_dir/$unit"
unit_stage=
systemctl daemon-reload
if [ "$unit_dir" = "/etc/systemd/system" ]; then
  systemctl enable "$unit" >/dev/null 2>&1
else
  install -d -m 0755 "$unit_dir/multi-user.target.wants"
  ln -sf "../$unit" "$unit_dir/multi-user.target.wants/$unit"
  systemctl daemon-reload
fi
previous_invocation="$(systemctl show --value --property=InvocationID "$unit" 2>/dev/null || true)"
systemctl restart "$unit"

# 4. Confirm a new service invocation's first accepted report. Follow
# automatic restarts (for example after briefly waiting for an identity lock)
# and still check after the final sleep without accepting an older report.
say "waiting for the first accepted report"
invocation=
tries=0
while :; do
  current_invocation="$(systemctl show --value --property=InvocationID "$unit" 2>/dev/null || true)"
  case "$current_invocation" in
    ""|00000000000000000000000000000000|*[!0-9a-f]*) ;;
    *)
      if [ "$current_invocation" != "$previous_invocation" ] && [ "$(printf %s "$current_invocation" | wc -c)" -eq 32 ]; then
        invocation="$current_invocation"
      fi
      ;;
  esac
  if [ -n "$invocation" ] && journalctl "_SYSTEMD_INVOCATION_ID=$invocation" -o cat --no-pager 2>/dev/null | grep -q 'telemetry delivered: status=accepted'; then
    say "done: $device_id reports every minute. Check it with: systemctl status $unit"
    exit 0
  fi
  [ "$tries" -lt 24 ] || break
  sleep 5
  tries=$((tries + 1))
done
logs=
if [ -n "$invocation" ]; then
  logs="$(journalctl "_SYSTEMD_INVOCATION_ID=$invocation" -o cat --no-pager 2>/dev/null || true)"
  if [ -n "$logs" ]; then
    printf '%s\\n' "$logs" | tail -n 20 >&2 || true
  fi
fi
reason="$(printf '%s\\n' "$logs" | sed -n 's/.*delivery failed reason=\\([a-z0-9_]*\\):.*/\\1/p' | tail -n 1)"
relay="$(printf '%s\\n' "$logs" | sed -n 's/.*delivery relay "\\([]a-zA-Z0-9.:[%-]*\\)".*/\\1/p' | tail -n 1)"
[ -n "$relay" ] || relay="the configured relay"
if [ -n "$reason" ]; then
  die "no accepted report within 2 minutes ($reason): $(diagnose_delivery "$reason" "$relay")"
fi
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
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}
