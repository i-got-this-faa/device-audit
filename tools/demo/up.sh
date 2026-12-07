#!/bin/sh
# Bring up a demo deployment on this host: controller, PostgreSQL and DERP relay
# from infra/deploy, with a private CA for the LAN address, no chain anchoring,
# and console sign-in configured from the environment. Endpoints are enrolled
# from the console and kept reporting by tools/demo/fleet.sh.
#
#   DEMO_HOST=localhost sh tools/demo/up.sh   # console and endpoints on this host
#   DEMO_HOST=10.0.0.5 sh tools/demo/up.sh    # LAN endpoints; the address must stay fixed
#
# State lives in $DEMO_DIR (default ~/.local/share/device-audit-demo), outside
# the repository. Re-running reuses it; `sh tools/demo/down.sh` stops it.
# Compose runs as project device-audit-demo, or $DEMO_PROJECT at first run, so
# the demo never shares containers or volumes with a default deployment.
set -eu
umask 077
repo=$(cd "$(dirname "$0")/../.." && pwd)
: "${DEMO_HOST:?set DEMO_HOST to localhost or this machine's fixed LAN IPv4 address}"
if [ "$DEMO_HOST" = localhost ]; then
	# Docker's default bridge gateway: reachable from host processes and from
	# the controller container (connected below).
	endpoint_ip=$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')
	controller_san="DNS:localhost,IP:127.0.0.1"
else
	endpoint_ip=$DEMO_HOST controller_san="IP:$DEMO_HOST,IP:127.0.0.1,DNS:localhost"
fi
demo=${DEMO_DIR:-$HOME/.local/share/device-audit-demo}
# .env values are single-quoted for both sh and Compose, so the path may hold
# spaces but not a quote or a newline.
case $demo in *"'"* | *'
'*) echo "DEMO_DIR must not contain a single quote or newline" >&2; exit 1 ;; esac
relay_name=relay.device-audit.demo
relay_port=${DEMO_RELAY_PORT:-8444}
controller_port=${DEMO_CONTROLLER_PORT:-443}
# Port 443 stays off the origin. Any other published controller port is part of
# the origin the console, the health check and the OAuth callback share.
# Certificate names stay host-only.
public_origin=https://$DEMO_HOST
if [ "$controller_port" != 443 ]; then
	public_origin=https://$DEMO_HOST:$controller_port
fi
mkdir -p "$demo"
env_file=$demo/.env
marker=$demo/.initialized
outputs_present() {
	for name in endpoint-region.json controller-mesh.pub controller-ack.pub controller-ca.pem; do
		[ -s "$demo/$name" ] || return 1
	done
}
# Adopt a demo initialized before the marker existed.
if [ ! -f "$marker" ] && [ -f "$env_file" ] && outputs_present; then
	: >"$marker"
fi
# bootstrap.sh never overwrites keys, so a failed first run cannot be resumed
# in place. Nothing was enrolled because Compose had not started.
if [ ! -f "$marker" ] && [ -e "$env_file" ]; then
	echo "a previous initialization of $demo did not finish; nothing was enrolled." >&2
	echo "remove it with: DEMO_DIR='$demo' sh tools/demo/down.sh --purge, then rerun up.sh" >&2
	exit 1
fi

if [ ! -f "$marker" ]; then
	printf '%s\n' "${DEMO_PROJECT:-device-audit-demo}" >"$demo/project"
	secrets=$demo/secrets config=$demo/config state=$demo/state journal=$demo/journal
	mkdir -p "$secrets" "$config"
	# Private CA, then a controller certificate for the LAN address and a relay
	# certificate the endpoints pin by hash.
	# Name constraints limit the CA to the demo names, so trusting it in a browser
	# cannot let it vouch for any other site even if its key leaks.
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
		-subj "/CN=Device Audit demo CA" -keyout "$demo/ca.key" -out "$demo/ca.pem" \
		-addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
		-addext "nameConstraints=critical,permitted;DNS:localhost,permitted;DNS:$relay_name,permitted;IP:127.0.0.1/255.255.255.255,permitted;IP:$endpoint_ip/255.255.255.255" 2>/dev/null
	issue() { # name, subjectAltName
		openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" \
			-keyout "$secrets/$1.key" -out "$demo/$1.csr" 2>/dev/null
		printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$2" >"$demo/$1.ext"
		openssl x509 -req -in "$demo/$1.csr" -CA "$demo/ca.pem" -CAkey "$demo/ca.key" -CAcreateserial \
			-days 30 -extfile "$demo/$1.ext" -out "$secrets/$1.crt" 2>/dev/null
	}
	issue controller "$controller_san"
	issue relay "DNS:$relay_name,IP:$endpoint_ip"
	# The model publisher keeps its private key outside the controller's secrets.
	openssl genpkey -algorithm ED25519 -out "$demo/model-publisher.key"
	openssl pkey -in "$demo/model-publisher.key" -pubout -out "$secrets/model-publisher.pub"
	pin=$(openssl x509 -in "$secrets/relay.crt" -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)
	cat >"$env_file" <<EOF
DEVICE_AUDIT_SECRETS_DIR='$secrets'
DEVICE_AUDIT_CONFIG_DIR='$config'
DEVICE_AUDIT_STATE_DIR='$state'
DEVICE_AUDIT_JOURNAL_DIR='$journal'
DEVICE_AUDIT_UID=$(id -u)
DEVICE_AUDIT_GID=$(id -g)
DEVICE_AUDIT_DEPLOYMENT_ID=demo
DEVICE_AUDIT_PUBLIC_ORIGIN=$public_origin
DEVICE_AUDIT_RELAY_HOSTNAME=$relay_name
DEVICE_AUDIT_RELAY_PORT=$relay_port
DEVICE_AUDIT_CONTROLLER_PORT=$controller_port
DEVICE_AUDIT_RELAY_CERT_NAME=sha256-raw:$pin
DEVICE_AUDIT_POSTGRES_PASSWORD=$(openssl rand -hex 24)
EOF
	set -a; . "$env_file"; set +a
	sh "$repo/infra/deploy/bootstrap.sh"
	# The mesh address pins one DERP region, address included, so the controller
	# and every endpoint must use the same file. Nothing resolves the relay name
	# on this network, so the region carries an address both sides can reach.
	docker run --rm --user "$(id -u):$(id -g)" device-audit/relay:local --print-region \
		--hostname "$relay_name" --port "$relay_port" --ipv4 "$endpoint_ip" \
		--cert-name "sha256-raw:$pin" >"$demo/endpoint-region.json"
	cp "$demo/endpoint-region.json" "$config/derp-region.json"
	# Right after bootstrap the admission file holds only the controller's mesh key.
	sed -n 's/.*"network_public_keys":\["\([^"]*\)"\].*/\1/p' "$config/relay-admission.json" >"$demo/controller-mesh.pub"
	openssl pkey -in "$secrets/ack.key" -pubout -out "$demo/controller-ack.pub"
	cp "$demo/ca.pem" "$demo/controller-ca.pem"
	outputs_present || { echo "initialization did not produce every endpoint file" >&2; exit 1; }
	: >"$marker"
fi
project=$(cat "$demo/project" 2>/dev/null || echo device-audit-demo)

# Console sign-in settings come from the caller's environment and are written
# to a separate file so the secret never lands in the shared .env.
auth_file=$demo/auth.env
if [ -n "${DEMO_AUTH_ENV:-}" ]; then
	cp "$DEMO_AUTH_ENV" "$auth_file"
fi
[ -f "$auth_file" ] || { echo "missing $auth_file: pass DEMO_AUTH_ENV=<file with the sign-in settings>" >&2; exit 1; }

# DEMO_NO_BUILD=1 starts images already tagged device-audit/{controller,relay,console}:local.
if [ "${DEMO_NO_BUILD:-}" = 1 ]; then
	docker compose -p "$project" -f "$repo/infra/deploy/compose.yaml" --env-file "$env_file" --env-file "$auth_file" up -d
else
	docker compose -p "$project" -f "$repo/infra/deploy/compose.yaml" --env-file "$env_file" --env-file "$auth_file" up -d --build
fi
# Also join Docker's default bridge, so the controller reaches the relay at the
# same address the endpoints use (the mesh address pins one DERP region,
# address included). Host firewalls commonly trust docker0 but not Compose
# bridges. The default bridge takes no aliases, so this is done after start.
docker network connect bridge "$project-controller-1" 2>/dev/null || true
echo "console: https://$DEMO_HOST/console  (trust $demo/ca.pem or accept the warning)"
echo "next: enroll endpoints from the Devices page, then sh tools/demo/fleet.sh"
