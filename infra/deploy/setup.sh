#!/bin/sh
# Set up the Device Audit controller, PostgreSQL and the DERP relay on this host
# in one run. It asks only for what the operator must decide (the address and
# the GitHub team that administers the console) and generates the rest: the
# deployment ID, database password, signing keys, mesh identity, relay key and
# a private CA with certificates unless you bring your own controller
# certificate. Before starting anything it runs `controller --check-config`,
# which prints one fix per problem. Rerunning resumes; no key or certificate is
# ever overwritten.
#
#   sh infra/deploy/setup.sh                       # guided
#   sh infra/deploy/setup.sh --yes                 # take every answer from the environment
#   sh infra/deploy/setup.sh --renew-certificate   # reissue the private-CA controller certificate
#
# Environment (each has a prompt when unset, unless --yes):
#   DEVICE_AUDIT_HOST             DNS name or IPv4 address admins and endpoints use
#   DEVICE_AUDIT_HOME             state directory; default /var/lib/device-audit as root,
#                                 otherwise ~/.local/share/device-audit
#   DEVICE_AUDIT_RELAY_IPV4       IPv4 address endpoints reach the relay on; default: $DEVICE_AUDIT_HOST
#                                 when it is an address, otherwise its resolved address
#   DEVICE_AUDIT_CONTROLLER_PORT  default 443
#   DEVICE_AUDIT_RELAY_PORT       default 8444
#   DEVICE_AUDIT_TLS_CERT_FILE, DEVICE_AUDIT_TLS_KEY_FILE
#                                 your controller certificate and key; omit both for a private CA
#   DEVICE_AUDIT_PROJECT          Compose project name; default device-audit
#   DEVICE_AUDIT_IMAGE_TAG        image tag; default local
#   DEVICE_AUDIT_GITHUB_ORG, DEVICE_AUDIT_GITHUB_ADMIN_TEAM,
#   DEVICE_AUDIT_GITHUB_CLIENT_ID, DEVICE_AUDIT_GITHUB_CLIENT_SECRET
#                                 console sign-in (GitHub OAuth app)
set -eu
umask 077
repo=$(cd "$(dirname "$0")/../.." && pwd)
assume_yes=0 renew=0
for arg in "$@"; do
	case $arg in
	--yes) assume_yes=1 ;;
	--renew-certificate) renew=1 ;;
	*) echo "unknown option $arg; use --yes or --renew-certificate" >&2; exit 2 ;;
	esac
done

fail() { # problem, fix
	printf 'setup stopped: %s\n  fix: %s\n' "$1" "$2" >&2
	exit 1
}
step() { printf '\n== %s\n' "$1"; }
ask() { # variable, question, default
	eval "current=\${$1:-}"
	if [ -n "$current" ]; then return; fi
	if [ "$assume_yes" = 1 ] || [ ! -t 0 ]; then
		[ -n "$3" ] || fail "$1 is not set" "set $1 in the environment, or run setup without --yes to be asked"
		eval "$1=\$3"
		return
	fi
	if [ -n "$3" ]; then printf '%s [%s]: ' "$2" "$3"; else printf '%s: ' "$2"; fi
	read -r answer
	[ -n "$answer" ] || answer=$3
	[ -n "$answer" ] || fail "$1 is required" "rerun setup and answer: $2"
	eval "$1=\$answer"
}
ask_secret() { # variable, question
	eval "current=\${$1:-}"
	if [ -n "$current" ]; then return; fi
	if [ "$assume_yes" = 1 ] || [ ! -t 0 ]; then return; fi
	printf '%s (input hidden): ' "$2"
	stty -echo
	read -r answer
	stty echo
	printf '\n'
	eval "$1=\$answer"
}
is_ipv4() { printf '%s' "$1" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; }
single_quoted_safe() { case $1 in *"'"* | *'
'*) return 1 ;; esac; }

step "Checking this host"
for tool in docker openssl curl; do
	command -v "$tool" >/dev/null 2>&1 || fail "$tool is not installed" "install $tool with your package manager, then rerun setup"
done
docker compose version >/dev/null 2>&1 || fail "the Docker Compose plugin is missing" "install docker-compose-plugin (Compose v2), then rerun setup"
docker info >/dev/null 2>&1 || fail "Docker is not running or this user cannot use it" "start Docker (systemctl start docker) or add this user to the docker group, then log in again"
echo "docker, compose, openssl and curl are available"

if [ "$(id -u)" = 0 ]; then default_home=/var/lib/device-audit; else default_home=$HOME/.local/share/device-audit; fi
home=${DEVICE_AUDIT_HOME:-$default_home}
single_quoted_safe "$home" || fail "DEVICE_AUDIT_HOME contains a quote or newline" "choose a path without quotes or newlines"
mkdir -p "$home"
env_file=$home/.env auth_file=$home/auth.env
secrets=$home/secrets config=$home/config state=$home/state journal=$home/journal ca=$home/ca
compose() { docker compose -p "$project" -f "$repo/infra/deploy/compose.yaml" --env-file "$env_file" --env-file "$auth_file" "$@"; }

# A rerun reads the answers recorded by the first run.
if [ -f "$env_file" ]; then
	set -a
	# shellcheck source=/dev/null
	. "$env_file"
	set +a
	# shellcheck source=/dev/null
	[ ! -f "$auth_file" ] || { set -a; . "$auth_file"; set +a; }
fi

project=${DEVICE_AUDIT_PROJECT:-device-audit}
relay_name=relay.device-audit.internal

# controller_names sets the controller certificate's names and the CA
# constraint that covers them. An address-only certificate also carries an
# internal DNS name: with DNS constraints on the CA, GnuTLS (curl on many
# distributions) checks the subject CN as a DNS name when no DNS name is
# present, and rejects the chain.
controller_names() {
	if is_ipv4 "$DEVICE_AUDIT_HOST"; then
		controller_san="IP:$DEVICE_AUDIT_HOST,DNS:controller.device-audit.internal"
		host_constraint="permitted;IP:$DEVICE_AUDIT_HOST/255.255.255.255,permitted;DNS:controller.device-audit.internal"
	else
		controller_san="DNS:$DEVICE_AUDIT_HOST" host_constraint="permitted;DNS:$DEVICE_AUDIT_HOST"
	fi
}

issue_controller_certificate() {
	# The names live only in the subject alternative name. OpenSSL checks a
	# CN that looks like a host name against the CA's DNS constraints.
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=Device Audit controller" \
		-keyout "$secrets/controller.key.new" -out "$ca/controller.csr" 2>/dev/null
	printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$controller_san" >"$ca/controller.ext"
	openssl x509 -req -in "$ca/controller.csr" -CA "$ca/ca.pem" -CAkey "$ca/ca.key" -CAcreateserial \
		-days 397 -extfile "$ca/controller.ext" -out "$secrets/controller.crt.new" 2>/dev/null
	mv "$secrets/controller.key.new" "$secrets/controller.key"
	mv "$secrets/controller.crt.new" "$secrets/controller.crt"
}

if [ "$renew" = 1 ]; then
	[ -f "$ca/ca.key" ] || fail "this deployment does not use the setup private CA" "renew the certificate with the CA that issued it and replace $secrets/controller.crt and .key"
	controller_names
	issue_controller_certificate
	compose restart controller
	echo "renewed the controller certificate until $(openssl x509 -in "$secrets/controller.crt" -noout -enddate | cut -d= -f2)"
	exit 0
fi

step "Choosing the address"
ask DEVICE_AUDIT_HOST "DNS name or IPv4 address that admins and endpoints use for this controller" "$(hostname -f 2>/dev/null || hostname)"
case $DEVICE_AUDIT_HOST in *[!A-Za-z0-9.-]* | "") fail "'$DEVICE_AUDIT_HOST' is not a host name or IPv4 address" "use a name such as audit.example.org or an address such as 10.0.0.5" ;; esac
if [ -z "${DEVICE_AUDIT_RELAY_IPV4:-}" ]; then
	if is_ipv4 "$DEVICE_AUDIT_HOST"; then
		DEVICE_AUDIT_RELAY_IPV4=$DEVICE_AUDIT_HOST
	else
		resolved=$(getent ahostsv4 "$DEVICE_AUDIT_HOST" 2>/dev/null | awk 'NR==1 {print $1}')
		ask DEVICE_AUDIT_RELAY_IPV4 "IPv4 address endpoints reach this host on" "${resolved:-}"
	fi
fi
is_ipv4 "$DEVICE_AUDIT_RELAY_IPV4" || fail "relay address '$DEVICE_AUDIT_RELAY_IPV4' is not IPv4" "set DEVICE_AUDIT_RELAY_IPV4 to this host's address, such as 10.0.0.5"
controller_port=${DEVICE_AUDIT_CONTROLLER_PORT:-443}
relay_port=${DEVICE_AUDIT_RELAY_PORT:-8444}
[ "$controller_port" != "$relay_port" ] || fail "the controller and relay both use port $controller_port" "set DEVICE_AUDIT_RELAY_PORT to a different port, such as 8444"
public_origin=https://$DEVICE_AUDIT_HOST
[ "$controller_port" = 443 ] || public_origin=$public_origin:$controller_port

# A port is free when nothing listens on it or our own stack already holds it.
running=$(compose ps -q 2>/dev/null || true)
if [ -z "$running" ] && command -v ss >/dev/null 2>&1; then
	for port in "$controller_port" "$relay_port"; do
		if [ -n "$(ss -Hltn "sport = :$port" 2>/dev/null)" ]; then
			fail "port $port is already in use on this host" "stop the program using it (ss -ltnp 'sport = :$port'), or set DEVICE_AUDIT_CONTROLLER_PORT / DEVICE_AUDIT_RELAY_PORT to a free port"
		fi
	done
fi
echo "controller $public_origin, relay port $relay_port on $DEVICE_AUDIT_RELAY_IPV4"

step "Certificates"
mkdir -p "$secrets" "$config" "$state" "$journal" "$ca"
private_ca=0
if [ -n "${DEVICE_AUDIT_TLS_CERT_FILE:-}${DEVICE_AUDIT_TLS_KEY_FILE:-}" ]; then
	[ -r "${DEVICE_AUDIT_TLS_CERT_FILE:-}" ] && [ -r "${DEVICE_AUDIT_TLS_KEY_FILE:-}" ] ||
		fail "the supplied certificate or key cannot be read" "set both DEVICE_AUDIT_TLS_CERT_FILE and DEVICE_AUDIT_TLS_KEY_FILE to readable PEM files"
	[ -e "$secrets/controller.crt" ] || cp "$DEVICE_AUDIT_TLS_CERT_FILE" "$secrets/controller.crt"
	[ -e "$secrets/controller.key" ] || cp "$DEVICE_AUDIT_TLS_KEY_FILE" "$secrets/controller.key"
	echo "using your controller certificate"
fi
controller_names
relay_constraint=",permitted;IP:$DEVICE_AUDIT_RELAY_IPV4/255.255.255.255"
[ "$DEVICE_AUDIT_RELAY_IPV4" != "$DEVICE_AUDIT_HOST" ] || relay_constraint=""
if [ ! -f "$ca/ca.pem" ]; then
	# Name constraints limit the CA to this deployment's names, so trusting it
	# cannot let it vouch for any other site even if its key leaks.
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
		-subj "/CN=Device Audit $DEVICE_AUDIT_HOST CA" -keyout "$ca/ca.key" -out "$ca/ca.pem" \
		-addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
		-addext "nameConstraints=critical,$host_constraint,permitted;DNS:$relay_name$relay_constraint" 2>/dev/null
fi
if [ ! -f "$secrets/controller.crt" ]; then
	issue_controller_certificate
	private_ca=1
	echo "issued a private-CA controller certificate for $DEVICE_AUDIT_HOST (renew yearly with --renew-certificate)"
fi
if openssl verify -CAfile "$ca/ca.pem" "$secrets/controller.crt" >/dev/null 2>&1; then private_ca=1; fi
if [ ! -f "$secrets/relay.crt" ]; then
	# Endpoints pin the relay certificate by hash, so it needs no public CA.
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$relay_name" \
		-keyout "$secrets/relay.key" -out "$ca/relay.csr" 2>/dev/null
	printf 'subjectAltName=DNS:%s,IP:%s\nextendedKeyUsage=serverAuth\n' "$relay_name" "$DEVICE_AUDIT_RELAY_IPV4" >"$ca/relay.ext"
	openssl x509 -req -in "$ca/relay.csr" -CA "$ca/ca.pem" -CAkey "$ca/ca.key" -CAcreateserial \
		-days 3650 -extfile "$ca/relay.ext" -out "$secrets/relay.crt" 2>/dev/null
fi
relay_pin=$(openssl x509 -in "$secrets/relay.crt" -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)
if [ ! -f "$secrets/model-publisher.pub" ]; then
	# The model publisher's private key stays outside the controller's secrets.
	openssl genpkey -algorithm ED25519 -out "$home/model-publisher.key"
	openssl pkey -in "$home/model-publisher.key" -pubout -out "$secrets/model-publisher.pub"
fi

if [ ! -f "$env_file" ]; then
	cat >"$env_file" <<EOF
DEVICE_AUDIT_SECRETS_DIR='$secrets'
DEVICE_AUDIT_CONFIG_DIR='$config'
DEVICE_AUDIT_STATE_DIR='$state'
DEVICE_AUDIT_JOURNAL_DIR='$journal'
DEVICE_AUDIT_UID=$(id -u)
DEVICE_AUDIT_GID=$(id -g)
DEVICE_AUDIT_DEPLOYMENT_ID=da-$(openssl rand -hex 6)
DEVICE_AUDIT_HOST=$DEVICE_AUDIT_HOST
DEVICE_AUDIT_PUBLIC_ORIGIN=$public_origin
DEVICE_AUDIT_RELAY_HOSTNAME=$relay_name
DEVICE_AUDIT_RELAY_IPV4=$DEVICE_AUDIT_RELAY_IPV4
DEVICE_AUDIT_RELAY_PORT=$relay_port
DEVICE_AUDIT_CONTROLLER_PORT=$controller_port
DEVICE_AUDIT_RELAY_CERT_NAME=sha256-raw:$relay_pin
DEVICE_AUDIT_POSTGRES_PASSWORD=$(openssl rand -hex 24)
DEVICE_AUDIT_PROJECT=$project
DEVICE_AUDIT_IMAGE_TAG=${DEVICE_AUDIT_IMAGE_TAG:-local}
EOF
fi
set -a
# shellcheck source=/dev/null
. "$env_file"
set +a

step "Keys and mesh identity"
if [ ! -f "$home/.bootstrapped" ]; then
	for f in "$secrets/ack.key" "$secrets/audit.key" "$secrets/diagnostic.key" "$secrets/relay-node.key" "$state/mesh"; do
		[ ! -e "$f" ] || fail "an earlier setup stopped after creating $f" "move $home aside (mv '$home' '$home.partial') and rerun setup; nothing was enrolled yet"
	done
	sh "$repo/infra/deploy/bootstrap.sh"
	# Endpoints dial the relay by address: its name is only for the certificate.
	docker run --rm --user "$(id -u):$(id -g)" "device-audit/relay:${DEVICE_AUDIT_IMAGE_TAG:-local}" --print-region \
		--hostname "$relay_name" --port "$relay_port" --ipv4 "$DEVICE_AUDIT_RELAY_IPV4" \
		--cert-name "sha256-raw:$relay_pin" >"$config/derp-region.json"
	: >"$home/.bootstrapped"
else
	echo "keys already exist; keeping them"
fi

step "Console sign-in"
if [ ! -f "$auth_file" ]; then
	if [ "$assume_yes" != 1 ] && [ -t 0 ] && [ -z "${DEVICE_AUDIT_GITHUB_CLIENT_ID:-}" ]; then
		ask DEVICE_AUDIT_GITHUB_ORG "GitHub organization that owns the admin team" ""
		ask DEVICE_AUDIT_GITHUB_ADMIN_TEAM "Slug of the GitHub team whose members administer the console" "device-audit-admins"
		cat <<EOF

Register a GitHub OAuth app for console sign-in:
  1. Open https://github.com/organizations/$DEVICE_AUDIT_GITHUB_ORG/settings/applications/new
  2. Application name: Device Audit
     Homepage URL:     $public_origin
     Callback URL:     $public_origin/auth/callback
  3. Register it, copy the client ID, then generate a client secret.
  If the organization restricts third-party access, approve the app afterwards.

EOF
	fi
	ask DEVICE_AUDIT_GITHUB_CLIENT_ID "Client ID" ""
	ask_secret DEVICE_AUDIT_GITHUB_CLIENT_SECRET "Client secret"
	ask DEVICE_AUDIT_GITHUB_ORG "GitHub organization" ""
	ask DEVICE_AUDIT_GITHUB_ADMIN_TEAM "Admin team slug" ""
	[ -n "${DEVICE_AUDIT_GITHUB_CLIENT_SECRET:-}" ] || fail "no GitHub client secret" "set DEVICE_AUDIT_GITHUB_CLIENT_SECRET, or rerun setup interactively to paste it"
	cat >"$auth_file" <<EOF
DEVICE_AUDIT_GITHUB_CLIENT_ID=$DEVICE_AUDIT_GITHUB_CLIENT_ID
DEVICE_AUDIT_GITHUB_CLIENT_SECRET=$DEVICE_AUDIT_GITHUB_CLIENT_SECRET
DEVICE_AUDIT_GITHUB_ORG=$DEVICE_AUDIT_GITHUB_ORG
DEVICE_AUDIT_GITHUB_ADMIN_TEAM=$DEVICE_AUDIT_GITHUB_ADMIN_TEAM
DEVICE_AUDIT_GITHUB_REDIRECT_URL=$public_origin/auth/callback
EOF
	echo "saved sign-in settings to $auth_file (readable by you only)"
else
	echo "keeping the sign-in settings in $auth_file"
fi

step "Checking the configuration"
# --wait returns once the PostgreSQL health check passes.
compose up -d --wait postgres >/dev/null
compose stop controller >/dev/null 2>&1 || true
if ! compose run --rm --no-deps -e DEVICE_AUDIT_CHECK_CONFIG=true controller; then
	fail "the configuration check found problems (listed above)" "apply each fix, then rerun sh infra/deploy/setup.sh; it keeps everything already created"
fi

step "Starting"
compose up -d --build
# Endpoints dial the relay by this host's address. Joining Docker's default
# bridge lets the controller do the same through firewalls that trust docker0
# but not Compose networks.
docker network connect bridge "$project-controller-1" 2>/dev/null || true
curl_trust=""
[ "$private_ca" != 1 ] || curl_trust="--cacert $ca/ca.pem"
attempt=0
# shellcheck disable=SC2086 # curl_trust is either empty or two words.
until curl -fsS $curl_trust --resolve "$DEVICE_AUDIT_HOST:$controller_port:127.0.0.1" "$public_origin/readyz" >/dev/null 2>&1; do
	attempt=$((attempt + 1))
	if [ "$attempt" -ge 60 ]; then
		fail "the controller did not become ready within two minutes" "read the reason with: docker compose -p $project logs controller"
	fi
	sleep 2
done

cat <<EOF

Device Audit is running.
  Console:   $public_origin/console   (sign in with a member of $DEVICE_AUDIT_GITHUB_ORG/$DEVICE_AUDIT_GITHUB_ADMIN_TEAM)
  Next:      open Onboarding, create an installer and run it on your first device.
EOF
if [ "$private_ca" = 1 ]; then
	cat <<EOF
  Trust:     browsers and endpoints need $ca/ca.pem. The Onboarding page
             includes it in each installer automatically when you paste it under
             Controller addresses. The CA can only vouch for this deployment's names.
EOF
fi
echo "  State:     $home (back up $home and keep $journal on another disk)"
