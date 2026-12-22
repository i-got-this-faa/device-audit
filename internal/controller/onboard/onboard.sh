#!/bin/sh
# Device Audit onboarding: @@LABEL@@
# Expires @@EXPIRES_AT@@. Tries, in order: @@ORIGINS_LIST@@
# This file contains a reusable installer key. Keep it private, and revoke the
# installer in the console when you no longer need it.
#
# Usage: sh @@SCRIPT_NAME@@
#    or: the curl command from Onboarding, which pipes this script to sh
# Run it as any user: it asks sudo for root when it needs it. It asks for
# this device's name on the terminal. To skip the prompt, pass --automatic or
# --name-suffix front-desk before any archive or binary, for example:
#   sh @@SCRIPT_NAME@@ --automatic
# Without a terminal the controller assigns the next number.
#
# Downloads the endpoint agent from the controller and checks its SHA-256,
# enrolls this machine, and starts the device-audit-endpoint service, which
# reports signed telemetry every minute as the unprivileged device-audit user
# that this script creates. If the controller has no agent for
# this platform, it downloads the latest GitHub release instead and checks it
# against the release's SHA256SUMS. Rerun it to upgrade the agent; the
# enrolled identity is kept.
# Pin a GitHub release with DEVICE_AUDIT_RELEASE_TAG=v1.2.3, or pass a local
# endpoint-agent binary as the first argument. Without the controller agent
# or GitHub, download the matching release archive and its SHA256SUMS
# elsewhere, then pass --archive <archive> <SHA256SUMS>.
# The endpoint still needs network access to the controller to enroll.
#
# To remove the agent later, run: device-audit-uninstall
# or run this script with --uninstall.
set -eu
umask 077

# The installer runs from a private copy, so a shell reading this script from
# a pipe can rerun it through sudo and the name prompt can use the terminal.
body="$(mktemp "${TMPDIR:-/tmp}/device-audit-onboard.XXXXXX")"
trap 'rm -f "$body"' EXIT
trap 'exit 130' INT TERM
cat > "$body" <<'DEVICE_AUDIT_ONBOARD_BODY'
set -eu
umask 077

say() { printf 'device-audit: %s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run this script as root"
os="$(uname -s)"
case "$os" in
  Linux|Darwin) ;;
  *) die "unsupported OS: $os" ;;
esac

repo="i-got-this-faa/device-audit"
origins='@@ORIGINS@@'
# platform-arch=sha256 of each endpoint agent the controller serves.
controller_agents='@@CONTROLLER_AGENTS@@'
bin_dir="/usr/local/bin"
agent="$bin_dir/endpoint-agent"
state_root="${DEVICE_AUDIT_STATE_ROOT:-/var/lib/device-audit}"
case "$state_root" in
  /*) ;;
  *) die "DEVICE_AUDIT_STATE_ROOT must be an absolute path" ;;
esac
case "$state_root/" in
  *[!A-Za-z0-9._/-]*|*"/../"*|*"/./"*|*"//"*) die "DEVICE_AUDIT_STATE_ROOT contains unsupported path characters" ;;
esac
state_dir="$state_root/identity"
unit="device-audit-endpoint.service"
hardware_unit="device-audit-hardware.service"
storage_unit="device-audit-storage"
prompt_unit="device-audit-prompt"
uninstaller="$bin_dir/device-audit-uninstall"
svc_user="device-audit"
created_user=no
prefix='@@PREFIX@@'
id_rules="Use 1 to 31 lowercase letters or digits, with hyphens only inside the ID."

valid_suffix() {
  case "$1" in
    ""|-*|*-|*[!abcdefghijklmnopqrstuvwxyz0123456789-]*) return 1 ;;
  esac
  [ "${#1}" -le 31 ]
}

# normalize_suffix lowercases an ID and trims surrounding spaces.
normalize_suffix() {
  printf '%s' "$1" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz' |
    sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'
}

prompt_name() {
  printf '\n  Device Audit   /   Name this device\n\n' >&2
  printf '  Type an ID like front-desk to get %s-front-desk.\n' "$prefix" >&2
  printf '  Press Enter for the next number (%s-001, %s-002, ...).\n\n' "$prefix" "$prefix" >&2
  while :; do
    printf '  Device name    %s-' "$prefix" >&2
    IFS= read -r name_suffix || die "setup cancelled before enrollment"
    name_suffix="$(normalize_suffix "$name_suffix")"
    if [ -z "$name_suffix" ] || valid_suffix "$name_suffix"; then
      printf '\n' >&2
      return
    fi
    printf '  %s\n' "$id_rules" >&2
  done
}

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/device-audit.XXXXXX")"
bin_stage=
unit_stage=
config_stage=
resume_service=
cleanup() {
  [ -z "$bin_stage" ] || rm -f "$bin_stage"
  [ -z "$config_stage" ] || rm -f "$config_stage"
  [ -z "$unit_stage" ] || rm -f "$unit_stage"
  rm -rf "$tmpdir"
  [ -z "$resume_service" ] || systemctl start "$unit" || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# The controller CA, empty when its certificate is publicly trusted.
ca_file="$tmpdir/controller-ca.pem"
cat > "$ca_file" <<'DEVICE_AUDIT_CONTROLLER_CA'
@@CA_PEM@@
DEVICE_AUDIT_CONTROLLER_CA
grep -q 'BEGIN CERTIFICATE' "$ca_file" || ca_file=

fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl -fSL --silent --show-error --connect-timeout 10 --max-time 180 --retry 2 --retry-max-time 240 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget --no-verbose --timeout=20 --tries=3 -O "$2" "$1"
  else
    die "install curl or wget first"
  fi
}

# fetch_controller downloads from the controller, trusting its CA first and
# the system roots second, the way the agent does.
fetch_controller() {
  if command -v curl >/dev/null 2>&1; then
    { [ -n "$ca_file" ] && curl -fsS --proto '=https' --connect-timeout 10 --max-time 300 --cacert "$ca_file" -o "$2" "$1" 2>/dev/null; } ||
      curl -fsS --proto '=https' --connect-timeout 10 --max-time 300 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    { [ -n "$ca_file" ] && wget -q --timeout=20 --tries=2 --ca-certificate="$ca_file" -O "$2" "$1"; } ||
      wget -q --timeout=20 --tries=2 -O "$2" "$1"
  else
    return 1
  fi
}

# controller_agent downloads this platform's agent from the first controller
# that serves it with the expected checksum.
controller_agent() {
  want=
  for entry in $controller_agents; do
    case "$entry" in "$platform-$arch="*) want="${entry#*=}" ;; esac
  done
  [ -n "$want" ] || return 0
  for origin in $origins; do
    rm -f "$tmpdir/controller-agent"
    if ! fetch_controller "$origin/v1/enrollment/agents/endpoint-agent-$platform-$arch" "$tmpdir/controller-agent"; then
      say "could not download the agent from $origin"
      continue
    fi
    if [ "$(sha256 "$tmpdir/controller-agent")" = "$want" ]; then
      chmod 0755 "$tmpdir/controller-agent"
      source_agent="$tmpdir/controller-agent"
      say "downloaded endpoint-agent from $origin ($platform/$arch)"
      return 0
    fi
    say "the agent from $origin did not match its checksum"
  done
  say "trying GitHub Releases for the agent"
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
    "https://github.com/$repo/releases/tag/"*|"/$repo/releases/tag/"*) printf '%s\n' "${final##*/}" ;;
  esac
}

download_help() {
  say "If GitHub or release-assets.githubusercontent.com is blocked, download the matching agent archive and SHA256SUMS on an allowed network:"
  say "  https://github.com/i-got-this-faa/device-audit/releases/latest"
  say "Then copy both files here. If running via a pipe, save this onboarding script first as @@SCRIPT_NAME@@."
  say "Run: sh @@SCRIPT_NAME@@ --archive <archive> <SHA256SUMS> (substitute your saved script filename if different)."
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
      printf '%s\n' "The relay certificate changed after this device enrolled. Restore the previous relay.crt and relay.key on the controller host. If they are lost, delete both there and rerun setup, which issues a new certificate and pin; then on this device run systemctl stop $unit, delete $state_dir and rerun onboarding with a new installer." ;;
    relay_tls_failed)
      printf '%s\n' "TLS verification failed when connecting to $relay; check the relay certificate chain, hostname, and this machine's clock." ;;
    relay_unreachable)
      printf '%s\n' "Cannot reach the relay at $relay; allow outbound TCP on the relay port and verify the relay service is running." ;;
    relay_admission_denied)
      printf '%s\n' "The relay at $relay refused this device's network key. Open the device in Devices > Manage device. If it is revoked, retired or removed, run systemctl stop $unit, delete $state_dir and rerun onboarding with a new installer. If it is active, look for 'relay admission could not be published' in the controller log." ;;
    mesh_admission_denied)
      printf '%s\n' "The controller refused this device (HTTP 403). Open the device in Devices > Manage device. If it is revoked, retired or removed, run systemctl stop $unit, delete $state_dir and rerun onboarding with a new installer." ;;
    controller_unreachable)
      printf '%s\n' "The relay at $relay connected, but the controller did not answer over the mesh; check that the controller mesh listener is running and this device's network key is admitted." ;;
    controller_unavailable)
      printf '%s\n' "The controller returned a temporary error (HTTP 408/429/5xx); check controller and database health while the service retries." ;;
    clock_skew_or_expired)
      printf '%s\n' "The controller rejected the report timestamp (expired or ahead of clock); synchronize this machine's clock (timedatectl / NTP) and restart $unit." ;;
    signature_rejected)
      printf '%s\n' "The controller does not accept this device's signing key. Revoke the device in Devices > Manage device, then run systemctl stop $unit, delete $state_dir and rerun onboarding with a new installer." ;;
    device_revoked)
      printf '%s\n' "The controller revoked or retired this device; run systemctl stop $unit, delete $state_dir and re-enroll with a new installer if this machine should keep reporting." ;;
    sequence_replay)
      printf '%s\n' "This device's saved state is older than reports the controller already accepted, usually because the machine was restored from a snapshot or cloned from another enrolled machine. Give it its own enrollment: run systemctl stop $unit, delete $state_dir and rerun onboarding with a new installer." ;;
    enrollment_rejected)
      printf '%s\n' "The controller rejected enrollment. Check the device identity in Devices > Manage device, then retry enrollment with a fresh installer from Onboarding." ;;
    invalid_payload)
      printf '%s\n' "The controller rejected the report payload format; check that the endpoint agent and controller versions are compatible." ;;
    ack_verification_failed)
      printf '%s\n' "The controller's acknowledgement key differs from the one this device received at enrollment, usually because the controller was rebuilt without its previous state. Restore the controller's previous state, or run systemctl stop $unit, delete $state_dir and rerun onboarding with a new installer." ;;
    *)
      printf '%s\n' "Delivery failed with code '$reason'; check journalctl -u $unit and connectivity to $relay, then retry." ;;
  esac
}

# write_uninstaller prints a script that removes everything this one installs.
# It holds no key, so it can stay on the machine after the installer expires.
write_uninstaller() {
  cat <<UNINSTALL_VARS
#!/bin/sh
# Removes the Device Audit endpoint agent from this machine.
# Usage: device-audit-uninstall [--yes] [--keep-identity]
#   --yes            do not ask for confirmation
#   --keep-identity  keep the enrolled identity and unsent reports
set -eu
agent='$agent'
uninstaller='$uninstaller'
state_root='$state_root'
units='$unit $storage_unit.timer $storage_unit.service $hardware_unit'
prompt_unit='$prompt_unit'
svc_user='$svc_user'
created_user=$created_user
UNINSTALL_VARS
  cat <<'UNINSTALL_BODY'

say() { printf 'device-audit: %s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

# user_units runs systemctl in the service manager of every logged-in user.
user_units() {
  for user in /run/systemd/users/*; do
    [ -f "$user" ] || continue
    systemctl --user --machine="${user##*/}@.host" "$@" >/dev/null 2>&1 || true
  done
}

main() {
yes=false
keep=false
for arg in "$@"; do
  case "$arg" in
    --yes) yes=true ;;
    --keep-identity) keep=true ;;
    *) die "usage: device-audit-uninstall [--yes] [--keep-identity]" ;;
  esac
done
if [ "$(id -u)" -ne 0 ]; then
  command -v sudo >/dev/null 2>&1 || die "run this script as root"
  exec sudo sh "$uninstaller" "$@"
fi
if [ "$yes" = false ]; then
  ( : </dev/tty ) 2>/dev/null || die "pass --yes to uninstall without a terminal"
  if [ "$keep" = true ]; then
    printf 'Remove the Device Audit agent and keep its identity? [y/N] ' >&2
  else
    printf 'Remove the Device Audit agent, its identity and any unsent reports? [y/N] ' >&2
  fi
  IFS= read -r answer </dev/tty || answer=
  case "$answer" in y|Y|yes|YES) ;; *) die "nothing was removed" ;; esac
fi

if [ "$(uname -s)" = "Linux" ]; then
  for unit in $units; do
    systemctl stop "$unit" >/dev/null 2>&1 || true
    case "$(systemctl is-active "$unit" 2>/dev/null || true)" in
      active|activating|deactivating) die "$unit did not stop; nothing was removed. Stop it, then rerun" ;;
    esac
  done
  for unit in $units; do
    path="$(systemctl show --value --property=FragmentPath "$unit" 2>/dev/null || true)"
    systemctl disable "$unit" >/dev/null 2>&1 || true
    # A read-only unit directory keeps the enable link beside the unit file.
    case "$path" in
      */"$unit") rm -f "${path%/*}/multi-user.target.wants/$unit" "$path" ;;
    esac
  done
  for dir in /etc/systemd/user /usr/local/lib/systemd/user /usr/lib/systemd/user; do
    [ -f "$dir/$prompt_unit.timer" ] || continue
    user_units stop "$prompt_unit.timer" "$prompt_unit.service"
    rm -f "$dir/timers.target.wants/$prompt_unit.timer" "$dir/$prompt_unit.timer" "$dir/$prompt_unit.service"
    user_units daemon-reload
  done
  systemctl daemon-reload || true
  # Forget the state of units that no longer exist.
  systemctl reset-failed $units 2>/dev/null || true
fi
rm -f "$agent"
rm -rf /run/device-audit
if [ "$keep" = true ]; then
  # The uninstaller stays, so it can remove the identity and the user later.
  say "removed the endpoint agent and kept its identity in $state_root/identity. To remove that too, run: device-audit-uninstall"
  exit 0
fi
rm -rf "$state_root/identity"
rmdir "$state_root" 2>/dev/null || true
if [ "$created_user" = yes ] && id -u "$svc_user" >/dev/null 2>&1; then
  userdel "$svc_user" 2>/dev/null || say "could not remove the $svc_user user; remove it with: userdel $svc_user"
fi
rm -f "$uninstaller"
say "removed the endpoint agent. To stop the controller expecting reports, retire the device in Devices > Manage device."
}
main "$@"
UNINSTALL_BODY
}

# put_file installs standard input at $1 with mode $2, by rename.
put_file() {
  unit_stage="$(mktemp "${1%/*}/.${1##*/}.XXXXXX")"
  cat > "$unit_stage"
  chmod "$2" "$unit_stage"
  mv -f "$unit_stage" "$1"
  unit_stage=
}

# ensure_user creates the account the agent runs as. The agent reads
# world-readable /proc and /sys files and what the hardware unit writes for it,
# so the account needs no privileges.
ensure_user() {
  # A rerun must remember that an earlier run created the account.
  if grep -qx 'created_user=yes' "$uninstaller" 2>/dev/null; then created_user=yes; fi
  if ! id -u "$svc_user" >/dev/null 2>&1; then
    command -v useradd >/dev/null 2>&1 ||
      die "useradd is missing; create a system user named $svc_user with no login shell, then rerun"
    shell="$(command -v nologin || true)"
    if getent group "$svc_user" >/dev/null 2>&1; then group_option="--gid=$svc_user"; else group_option=--user-group; fi
    useradd --system "$group_option" --home-dir "$state_root" --no-create-home \
      --shell "${shell:-/usr/sbin/nologin}" --comment "Device Audit endpoint agent" "$svc_user" ||
      die "could not create the $svc_user system user"
    created_user=yes
    say "created the unprivileged $svc_user user for the agent"
  fi
  svc_uid="$(id -u "$svc_user")"
  svc_gid="$(id -g "$svc_user")"
  [ "$svc_uid" -ne 0 ] && [ "$svc_gid" -ne 0 ] || die "the $svc_user user is root; the agent must run without root"
}

# user_units runs systemctl in the service manager of every logged-in user.
user_units() {
  for user in /run/systemd/users/*; do
    [ -f "$user" ] || continue
    systemctl --user --machine="${user##*/}@.host" "$@" >/dev/null 2>&1 || true
  done
}

as_service() {
  if [ "$os" = "Linux" ]; then
    runuser -u "$svc_user" -- "$@"
  else
    "$@"
  fi
}

write_units() {
  # The daemon runs without root. Only this short command reads the serial
  # numbers and memory modules that Linux shows to root alone. It has no
  # network and no capabilities, and writes files that the daemon's group can
  # read.
  put_file "$unit_dir/$hardware_unit" 0644 <<UNIT
[Unit]
Description=Device Audit hardware serial numbers

[Service]
Type=oneshot
ExecStart=$agent --write-hardware-identity
Group=$svc_gid
RuntimeDirectory=device-audit
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=yes
UMask=0027
CapabilityBoundingSet=
NoNewPrivileges=yes
PrivateNetwork=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
UNIT
  # The kernel accepts drive health requests only with these two capabilities:
  # CAP_SYS_ADMIN for NVMe and CAP_SYS_RAWIO for SATA. The daemon must not hold
  # them, so this command reads the drives, writes one file and exits.
  put_file "$unit_dir/$storage_unit.service" 0644 <<UNIT
[Unit]
Description=Device Audit drive health

[Service]
Type=oneshot
ExecStart=$agent --write-storage-health
TimeoutStartSec=1min
Group=$svc_gid
RuntimeDirectory=device-audit
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=yes
UMask=0027
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_RAWIO
DevicePolicy=closed
DeviceAllow=char-nvme r
DeviceAllow=block-sd r
NoNewPrivileges=yes
PrivateNetwork=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
UNIT
  put_file "$unit_dir/$storage_unit.timer" 0644 <<UNIT
[Unit]
Description=Read Device Audit drive health every hour
PartOf=$unit

[Timer]
OnActiveSec=1h
OnUnitInactiveSec=1h
UNIT
  # A custom state directory may be under /home.
  case "$state_root/" in /home/*|/root/*|/run/user/*) protect_home=read-only ;; *) protect_home=yes ;; esac
  put_file "$unit_dir/$unit" 0644 <<UNIT
[Unit]
Description=Device Audit endpoint agent
Wants=network-online.target $hardware_unit $storage_unit.service $storage_unit.timer
After=network-online.target $hardware_unit $storage_unit.service

[Service]
User=$svc_user
Group=$svc_gid
ExecStart=$agent --daemon --state-dir $state_dir
Restart=always
RestartSec=10
UMask=0077
CapabilityBoundingSet=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=$protect_home
ReadWritePaths=$state_dir
RuntimeDirectory=device-audit-survey
RuntimeDirectoryMode=0755
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
UNIT
  # Asks a desktop user for a performance rating when the controller wants one.
  # It runs as that user and reaches the agent only through its local socket.
  user_dir="$(dirname "$unit_dir")/user"
  install -d -m 0755 "$user_dir/timers.target.wants"
  put_file "$user_dir/$prompt_unit.service" 0644 <<UNIT
[Unit]
Description=Device Audit performance question
ConditionEnvironment=|DISPLAY
ConditionEnvironment=|WAYLAND_DISPLAY

[Service]
Type=oneshot
ExecStart=$agent --session-prompt
TimeoutStartSec=30min
UNIT
  put_file "$user_dir/$prompt_unit.timer" 0644 <<UNIT
[Unit]
Description=Check for a Device Audit performance question

[Timer]
OnActiveSec=2min
OnUnitInactiveSec=5min

[Install]
WantedBy=timers.target
UNIT
  ln -sf "../$prompt_unit.timer" "$user_dir/timers.target.wants/$prompt_unit.timer"
  systemctl daemon-reload
}

# claim_state gives the identity directory to the service user. The parent
# stays root's, so the service cannot swap the directory for a link that a
# later run would follow as root.
claim_state() {
  [ ! -L "$state_dir" ] || die "$state_dir is a symbolic link; replace it with a directory, then rerun"
  if ! as_service test -x "$state_root"; then
    chgrp "$svc_gid" "$state_root"
    chmod g+x "$state_root"
  fi
  if [ ! -d "$state_dir" ]; then
    install -d -m 0700 -o "$svc_uid" -g "$svc_gid" "$state_dir"
  elif [ -n "$(find "$state_dir" ! -user "$svc_uid" -print -quit)" ]; then
    # An earlier version ran the service as root. Change the owner and the
    # unit together, so a failure later in this run leaves a working service.
    say "moving the service from root to the $svc_user user"
    chown -R -h "$svc_uid:$svc_gid" "$state_dir"
    write_units
  fi
  as_service test -w "$state_dir" ||
    die "the $svc_user user cannot reach $state_dir; allow it to enter every parent directory, then rerun"
}

# The whole body is one function, so a shell reading this file from a pipe
# parses all of it before running any of it.
main() {
if [ "${1:-}" = "--uninstall" ]; then
  shift
  if [ ! -f "$uninstaller" ]; then
    # Installed by a version that did not leave an uninstaller behind.
    install -d -m 0755 "$bin_dir"
    write_uninstaller | put_file "$uninstaller" 0755
  fi
  sh "$uninstaller" "$@"
  exit 0
fi
name_suffix=
ask=true
# The terminal the name was typed on, so a taken name can be asked again.
prompt_from=
case "${1:-}" in
  --name-suffix)
    [ "$#" -ge 2 ] || die "--name-suffix requires a custom ID. $id_rules"
    name_suffix="$(normalize_suffix "$2")"
    valid_suffix "$name_suffix" || die "--name-suffix requires a custom ID. $id_rules"
    ask=false
    shift 2 ;;
  --automatic) ask=false; shift ;;
esac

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
  rm -f "$unit_stage"
  unit_stage=
  command -v runuser >/dev/null 2>&1 || die "install runuser (util-linux) first"
fi

# 1. Install the agent. Copy, then rename, so a running service never
# executes a half-written binary.
case "${1:-}" in
--archive)
  [ "$#" -eq 3 ] || die "usage: sh @@SCRIPT_NAME@@ --archive <archive> <SHA256SUMS>"
  archive="$2"
  sums="$3"
  [ -f "$archive" ] && [ -r "$archive" ] && [ -f "$sums" ] && [ -r "$sums" ] ||
    die "the local archive and SHA256SUMS must both be readable files"
  asset="${archive##*/}"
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

if [ -f "$state_dir/admission.json" ]; then
  say "already enrolled. To change this device's name, open Devices in the dashboard."
  name_suffix=
else
  if [ "$ask" = true ] && [ -t 2 ]; then
    if [ -t 0 ]; then
      prompt_from=/dev/stdin
    elif [ -p /dev/stdin ] && ( : </dev/tty ) 2>/dev/null; then
      # curl | sh uses stdin for the script. Read only from the terminal.
      prompt_from=/dev/tty
    fi
    [ -z "$prompt_from" ] || prompt_name <"$prompt_from"
  fi
  if [ -n "$name_suffix" ]; then
    say "requesting the name $prefix-$name_suffix"
  else
    say "requesting the next number for $prefix"
  fi
fi

if [ -z "${source_agent:-}" ]; then
  # Name a missing tool before any download, so it is not mistaken for a
  # blocked network.
  if [ "${1:-}" != "--archive" ]; then
    command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 ||
      die "install curl or wget, or download the release on another machine and run with --archive <archive> <SHA256SUMS>"
  fi
  command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 ||
    die "install sha256sum (coreutils) or shasum first"
  case "$(uname -m)" in
    x86_64|amd64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac
  platform="$(printf '%s' "$os" | tr '[:upper:]' '[:lower:]')"
  # The controller's agent matches its version; a pinned release tag wins.
  if [ "${1:-}" != "--archive" ] && [ -z "${DEVICE_AUDIT_RELEASE_TAG:-}" ]; then
    controller_agent
  fi
fi
if [ -z "${source_agent:-}" ]; then
  command -v tar >/dev/null 2>&1 || die "install tar first"
  if [ "${1:-}" != "--archive" ]; then
    tag="${DEVICE_AUDIT_RELEASE_TAG:-}"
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
[ "$os" != "Linux" ] || ensure_user
write_uninstaller | put_file "$uninstaller" 0755

# 2. Enroll. A rerun keeps the admitted identity and fetches any mesh
# delivery files it is missing.
if [ ! -d "$state_root" ]; then
  install -d -m 0700 "$state_root"
fi
config="$tmpdir/enrollment.json"
cat > "$config" <<'DEVICE_AUDIT_ENROLLMENT_CONFIG'
@@CONFIG_JSON@@
DEVICE_AUDIT_ENROLLMENT_CONFIG
if [ "$os" = "Linux" ]; then
  # A running service holds the identity lock that enrollment needs. If this
  # run fails, cleanup starts the service again.
  case "$(systemctl is-active "$unit" 2>/dev/null || true)" in
    active|activating)
      resume_service=1
      systemctl stop "$unit"
      ;;
  esac
  claim_state
  # The service user cannot read root's temporary directory.
  config_stage="$(mktemp "$state_root/.enrollment.XXXXXX")"
  cat "$config" > "$config_stage"
  chown "$svc_uid:$svc_gid" "$config_stage"
  config="$config_stage"
fi
# A taken name spends no installer use and keeps the identity, so the prompt
# can ask again and the retry resumes with the same keys. The agent's messages
# are shown once it exits, so say what is happening first.
say "enrolling with the controller; this can take a minute if an address is unreachable"
while :; do
  set -- --enroll --state-dir "$state_dir" --enrollment-config "$config"
  if [ -n "$name_suffix" ]; then
    set -- "$@" --name-suffix "$name_suffix"
  fi
  if as_service "$agent" "$@" < /dev/null > "$tmpdir/receipt.json" 2> "$tmpdir/enroll.log"; then
    cat "$tmpdir/enroll.log" >&2
    break
  fi
  cat "$tmpdir/enroll.log" >&2
  grep -q 'device name taken' "$tmpdir/enroll.log" || die "enrollment failed; see the messages above"
  [ -n "$prompt_from" ] || die "$prefix-$name_suffix is already used by another device. Rerun with --name-suffix <another-id> or --automatic"
  printf '\n  %s-%s is already used by another device. Choose another ID.\n' "$prefix" "$name_suffix" >&2
  prompt_name <"$prompt_from"
done
rm -f "$config"
config_stage=
device_id="$(sed -n 's/.*"device_id":"\([^"]*\)".*/\1/p' "$tmpdir/receipt.json")"
device_name="$(sed -n 's/^Enrolled as \([a-z0-9-]*\)$/\1/p' "$tmpdir/enroll.log")"
[ -z "$device_name" ] || say "device name: $device_name"
say "device ID: $device_id"
if [ "$os" != "Linux" ]; then
  say "done: enrolled. The background reporting service is installed on Linux only. To remove the agent, run: device-audit-uninstall"
  exit 0
fi
for file in mesh-address controller-mesh.pub controller-ack.pub derp-region.json; do
  [ -s "$state_dir/$file" ] || die "the controller did not provide mesh delivery ($file is missing); see the messages above"
done

# 3. Start the reporting service.

write_units
if [ "$unit_dir" = "/etc/systemd/system" ]; then
  systemctl enable "$unit" >/dev/null 2>&1
else
  install -d -m 0755 "$unit_dir/multi-user.target.wants"
  ln -sf "../$unit" "$unit_dir/multi-user.target.wants/$unit"
  systemctl daemon-reload
fi
previous_invocation="$(systemctl show --value --property=InvocationID "$unit" 2>/dev/null || true)"
systemctl restart "$unit"
resume_service=
# People who are already logged in get the timer without a new login.
user_units daemon-reload
user_units start "$prompt_unit.timer"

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
    say "done: ${device_name:-$device_id} reports every minute. Check it with: systemctl status $unit"
    say "to remove the agent, run: device-audit-uninstall"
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
    printf '%s\n' "$logs" | tail -n 20 >&2 || true
  fi
fi
reason="$(printf '%s\n' "$logs" | sed -n 's/.*delivery failed reason=\([a-z0-9_]*\):.*/\1/p' | tail -n 1)"
relay="$(printf '%s\n' "$logs" | sed -n 's/.*delivery relay "\([]a-zA-Z0-9.:[%-]*\)".*/\1/p' | tail -n 1)"
[ -n "$relay" ] || relay="the configured relay"
if [ -n "$reason" ]; then
  die "no accepted report within 2 minutes ($reason): $(diagnose_delivery "$reason" "$relay")"
fi
die "no accepted report within 2 minutes. The service keeps retrying; follow it with: journalctl -fu $unit"
}

main "$@"
DEVICE_AUDIT_ONBOARD_BODY

status=0
if [ "$(id -u)" -eq 0 ]; then
  sh "$body" "$@" || status=$?
elif command -v sudo >/dev/null 2>&1; then
  printf 'device-audit: installing the agent needs root; asking sudo\n' >&2
  # sudo resets the environment; carry the documented settings across.
  sudo env ${DEVICE_AUDIT_RELEASE_TAG+"DEVICE_AUDIT_RELEASE_TAG=$DEVICE_AUDIT_RELEASE_TAG"} \
    ${DEVICE_AUDIT_STATE_ROOT+"DEVICE_AUDIT_STATE_ROOT=$DEVICE_AUDIT_STATE_ROOT"} \
    sh "$body" "$@" || status=$?
else
  printf 'device-audit: error: run this script as root (sudo is not installed)\n' >&2
  status=1
fi
exit "$status"
