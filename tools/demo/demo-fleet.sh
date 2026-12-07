#!/bin/sh
# Start the v1.0.1 controller, relay and console, then enroll the 40-node
# fixture catalog in tools/demo/fleet-seed/nodes.json.
#
#   make demo-fleet
#   DEMO_HOST=localhost sh tools/demo/demo-fleet.sh
#
# Images come from ghcr.io/i-got-this-faa/device-audit-*:v1.0.1. A failed pull
# builds that image from this checkout. The endpoint agent is the published
# v1.0.1 linux/amd64 binary when this host is amd64; otherwise it is built here.
# Telemetry is synthetic and labeled source "fixture".
set -eu
umask 077
repo=$(cd "$(dirname "$0")/../.." && pwd)
release=${DEMO_RELEASE:-v1.0.1}
# The manual demo (tools/demo/up.sh) keeps ~/.local/share/device-audit-demo and
# Compose project device-audit-demo. This fleet uses its own directory and
# project so it does not enroll into that database.
demo=${DEMO_DIR:-$HOME/.local/share/device-audit-demo-fleet}
export DEMO_HOST=${DEMO_HOST:-localhost}
export DEMO_DIR=$demo
export DEMO_PROJECT=${DEMO_PROJECT:-device-audit-demo-fleet}
export DEMO_NO_BUILD=1
cd "$repo"
if [ -f "$demo/project" ]; then
	recorded=$(cat "$demo/project")
	if [ "$recorded" != "$DEMO_PROJECT" ]; then
		echo "DEMO_DIR $demo belongs to Compose project $recorded, not $DEMO_PROJECT." >&2
		echo "The 40-node fleet does not reuse another demo. Choose a different DEMO_DIR." >&2
		exit 1
	fi
fi

tag_release_image() { # name, dockerfile target
	ref="ghcr.io/i-got-this-faa/device-audit-$1:$release"
	if docker pull "$ref"; then
		docker tag "$ref" "device-audit/$1:local"
		echo "using $ref"
	else
		echo "pull of $ref failed; building $1 from $release checkout" >&2
		docker build -f infra/deploy/Dockerfile --target "$2" -t "device-audit/$1:local" .
	fi
}
tag_release_image controller controller
tag_release_image relay relay
tag_release_image console console

mkdir -p "$demo/bin" "$demo/cache"
agent=$demo/bin/endpoint-agent
if [ "$(uname -m)" = x86_64 ]; then
	archive=$demo/cache/device-audit-endpoint-agent-$release-linux-amd64.tar.gz
	sum=a903d935b325cad5ec8541822a3f3b0b4f254c97e97326523d825dc70251723b
	if [ ! -f "$archive" ] || ! printf '%s  %s\n' "$sum" "$archive" | sha256sum -c -; then
		curl -fsSL -o "$archive.partial" "https://github.com/i-got-this-faa/device-audit/releases/download/$release/device-audit-endpoint-agent-$release-linux-amd64.tar.gz"
		mv "$archive.partial" "$archive"
		printf '%s  %s\n' "$sum" "$archive" | sha256sum -c -
	fi
	tar -xzf "$archive" -C "$demo/bin" endpoint-agent
	chmod 755 "$agent"
else
	echo "no published endpoint-agent archive for $(uname -m); building from the checkout" >&2
	go build -o "$agent" ./apps/endpoint-agent
fi
go build -o "$demo/bin/demofleet" ./tools/demo/demofleet

auth=$demo/demo-fleet-auth.env
if [ -n "${DEMO_AUTH_ENV:-}" ]; then
	cp "$DEMO_AUTH_ENV" "$auth"
else
	# Placeholder OAuth settings let the controller start. They do not sign
	# anyone in. The seed inserts its own local demo session below.
	saved_origin=""
	if [ -f "$demo/.env" ]; then
		saved_origin=$(sed -n "s/^DEVICE_AUDIT_PUBLIC_ORIGIN='\{0,1\}\([^']*\)'\{0,1\}\$/\1/p" "$demo/.env")
	fi
	if [ -n "$saved_origin" ]; then
		public_origin=$saved_origin
	else
		controller_port=${DEMO_CONTROLLER_PORT:-443}
		public_origin=https://$DEMO_HOST
		if [ "$controller_port" != 443 ]; then
			public_origin=https://$DEMO_HOST:$controller_port
		fi
	fi
	cat >"$auth" <<EOF
DEVICE_AUDIT_GITHUB_CLIENT_ID=demo-fleet-placeholder
DEVICE_AUDIT_GITHUB_CLIENT_SECRET=demo-fleet-placeholder
DEVICE_AUDIT_GITHUB_ORG=demo-fleet
DEVICE_AUDIT_GITHUB_ADMIN_TEAM=demo-admins
DEVICE_AUDIT_GITHUB_REDIRECT_URL=$public_origin/auth/callback
DEVICE_AUDIT_GITHUB_REQUIRE_2FA=false
EOF
fi
DEMO_AUTH_ENV=$auth sh tools/demo/up.sh

origin=$(sed -n "s/^DEVICE_AUDIT_PUBLIC_ORIGIN='\{0,1\}\([^']*\)'\{0,1\}\$/\1/p" "$demo/.env")
echo "waiting for $origin/healthz"
ready=0
i=0
while [ "$i" -lt 60 ]; do
	if curl -fsS --cacert "$demo/ca.pem" "$origin/healthz" >"$demo/healthz.json"; then
		ready=1
		break
	fi
	i=$((i + 1))
	sleep 2
done
[ "$ready" = 1 ] || { echo "controller did not become healthy" >&2; exit 1; }
[ -s "$demo/state/mesh/mesh-address" ] || { echo "controller mesh address is missing" >&2; exit 1; }

# Local console session so the seed can call POST /admin/bootstrap-tokens.
# The issuer string is the controller's configured issuer. This is not a GitHub
# login and demo-operator is not a GitHub user.
cookie=$(openssl rand -hex 32)
csrf=$(openssl rand -hex 32)
digest=$(printf '%s' "$cookie" | sha256sum | awk '{print $1}')
printf 'cookie=%s\ncsrf=%s\n' "$cookie" "$csrf" >"$demo/session.env"
chmod 600 "$demo/session.env"
set -a
# shellcheck disable=SC1091
. "$demo/.env"
set +a
project=$(cat "$demo/project")
container=$(docker ps --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.service=postgres" --format '{{.ID}}')
[ -n "$container" ] || { echo "postgres container is not running" >&2; exit 1; }
# The password stays in the container environment. digest and csrf are hex
# written to a mode-600 file, so neither secret is on the host command line.
case $digest in *[!0-9a-f]* | '') echo "session digest is not hex" >&2; exit 1 ;; esac
case $csrf in *[!0-9a-f]* | '') echo "session csrf token is not hex" >&2; exit 1 ;; esac
session_sql=$demo/session.sql
cat >"$session_sql" <<EOF
INSERT INTO console_role_bindings (issuer, subject, role, created_at, updated_at)
VALUES ('https://github.com', 'demo-operator', 'admin', now(), now())
ON CONFLICT (issuer, subject) DO NOTHING;
INSERT INTO console_sessions (
    id_digest, csrf_token, issuer, subject, role,
    created_at, authenticated_at, last_seen_at, idle_expires_at, absolute_expires_at)
VALUES (decode('${digest}', 'hex'), '${csrf}', 'https://github.com', 'demo-operator', 'admin',
    now(), now(), now(), now() + interval '8 hours', now() + interval '8 hours');
EOF
docker exec -i "$container" \
	sh -c 'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -U device_audit -d device_audit -v ON_ERROR_STOP=1 -f -' \
	<"$session_sql" || { rm -f "$session_sql"; exit 1; }
rm -f "$session_sql"

# Signal only a live demofleet process. A reused pid must not be killed.
if [ -f "$demo/refresh.pid" ]; then
	pid=$(tr -cd '0-9' <"$demo/refresh.pid")
	cmd=$(ps -p "$pid" -o args= 2>/dev/null || true)
	case $cmd in
	*bin/demofleet*)
		kill "$pid" 2>/dev/null || true
		sleep 1
		;;
	esac
	rm -f "$demo/refresh.pid"
fi
: >"$demo/demofleet.log"
# --refresh keeps the catalog's current and stale ages while this host is up.
# Offline nodes stay offline, and the three unsampled nodes stay unsampled.
nohup "$demo/bin/demofleet" \
	--agent "$agent" \
	--catalog "$repo/tools/demo/fleet-seed/nodes.json" \
	--endpoints-dir "$demo/endpoints" \
	--origin "$origin" \
	--ca-file "$demo/controller-ca.pem" \
	--session-file "$demo/session.env" \
	--mesh-server-key "$(cat "$demo/controller-mesh.pub")" \
	--ack-key-file "$demo/controller-ack.pub" \
	--derp-region-file "$demo/endpoint-region.json" \
	--mesh-address-file "$demo/state/mesh/mesh-address" \
	--refresh 50s >>"$demo/demofleet.log" 2>&1 &
echo $! >"$demo/refresh.pid"
echo "seeding; log: $demo/demofleet.log"
seeded=0
i=0
while [ "$i" -lt 300 ]; do
	if grep -q "demo fleet ready" "$demo/demofleet.log"; then
		seeded=1
		break
	fi
	if ! kill -0 "$(cat "$demo/refresh.pid")" 2>/dev/null; then
		echo "demo fleet seeder exited before the fleet was ready" >&2
		tail -40 "$demo/demofleet.log" >&2
		exit 1
	fi
	i=$((i + 1))
	sleep 2
done
[ "$seeded" = 1 ] || { echo "timed out waiting for the demo fleet" >&2; exit 1; }

# The cookie is read from a mode-600 header file so it is not on the command line.
overview_header=$demo/overview.header
printf 'Cookie: __Host-device-audit-session=%s\n' "$cookie" >"$overview_header"
curl -fsS --cacert "$demo/ca.pem" -H @"$overview_header" \
	"$origin/console/api/dashboard/overview" >"$demo/overview.json" || { rm -f "$overview_header"; exit 1; }
rm -f "$overview_header"
python3 - "$demo/overview.json" <<'PY'
import json, sys
snap = json.load(open(sys.argv[1]))
cond = snap["condition"]
counts = {row["state"]: row["count"] for row in snap["counts"]}
print(f"enrolled: {snap['total']}  fixture samples: {snap['fixtureCount']}  partial: {snap['partial']}")
print("freshness: " + ", ".join(f"{state}={counts.get(state, 0)}" for state in ("current", "stale", "offline", "no-sample", "revoked")))
print(f"condition: critical={cond['critical']} degraded={cond['degraded']} healthy={cond['healthy']} unknown={cond['unknown']} not-reported={cond['notReported']}")
expected_fresh = {"current": 31, "stale": 4, "offline": 2, "no-sample": 3, "revoked": 0}
expected_cond = {"critical": 5, "degraded": 9, "healthy": 21, "unknown": 1, "notReported": 4}
if snap["total"] != 40 or snap["fixtureCount"] != 37 or snap["partial"] or counts != expected_fresh or cond != expected_cond:
    raise SystemExit("fleet overview does not match the demo catalog")
PY

echo "console: $origin/console"
echo "demo session (local, not a GitHub login): $demo/session.env"
quoted_dir=$(printf '%s' "$demo" | sed "s/'/'\\\\''/g")
echo "stop: DEMO_DIR='$quoted_dir' sh tools/demo/down.sh"
echo "reset: DEMO_DIR='$quoted_dir' sh tools/demo/down.sh --purge"
