#!/bin/sh
# Demo endpoints on this host, using the real endpoint-agent binary.
#
#   sh tools/demo/fleet.sh enroll <device-id>   # paste the console credential on stdin
#   sh tools/demo/fleet.sh run                  # keep every enrolled endpoint reporting
#
# Telemetry is synthetic and labeled source "fixture"; enrollment, signing,
# sequence numbers, mesh delivery and acknowledgements are the real code paths.
set -eu
umask 077
repo=$(cd "$(dirname "$0")/../.." && pwd)
demo=${DEMO_DIR:-$HOME/.local/share/device-audit-demo}
[ -f "$demo/.env" ] || { echo "run tools/demo/up.sh first" >&2; exit 1; }
[ -f "$demo/.initialized" ] || { echo "demo initialization did not finish; rerun tools/demo/up.sh" >&2; exit 1; }
origin=$(sed -n "s/^DEVICE_AUDIT_PUBLIC_ORIGIN='\{0,1\}\([^']*\)'\{0,1\}\$/\1/p" "$demo/.env")
mkdir -p "$demo/endpoints"
[ -x "$repo/bin/endpoint-agent" ] && [ -x "$repo/bin/simfleet" ] ||
	{ echo "build first: go build -o bin/ ./apps/endpoint-agent ./tools/demo/simfleet" >&2; exit 1; }

case "${1:-}" in
enroll)
	device=${2:?usage: fleet.sh enroll <device-id>}
	# Enrollment consumes the one-use token, so check the copied file first.
	[ -r "$demo/state/mesh/mesh-address" ] ||
		{ echo "controller mesh address is not ready: $demo/state/mesh/mesh-address; start the controller and retry" >&2; exit 1; }
	echo "paste the bootstrap credential JSON for $device from the console, then press Enter:" >&2
	IFS= read -r token
	printf '%s' "$token" | "$repo/bin/endpoint-agent" --enroll --state-dir "$demo/endpoints/$device" \
		--enrollment-origin "$origin" --ca-file "$demo/controller-ca.pem"
	# The installer step after enrollment: give the endpoint the controller's
	# private mesh address. It holds a PSK, so it is copied, never printed.
	cp "$demo/state/mesh/mesh-address" "$demo/endpoints/$device/mesh-address"
	chmod 600 "$demo/endpoints/$device/mesh-address"
	;;
run)
	exec "$repo/bin/simfleet" --agent "$repo/bin/endpoint-agent" --endpoints-dir "$demo/endpoints" \
		--mesh-server-key "$(cat "$demo/controller-mesh.pub")" --ack-key-file "$demo/controller-ack.pub" \
		--derp-region-file "$demo/endpoint-region.json" --interval "${DEMO_INTERVAL:-30s}"
	;;
*)
	echo "usage: fleet.sh enroll <device-id> | fleet.sh run" >&2
	exit 2
	;;
esac
