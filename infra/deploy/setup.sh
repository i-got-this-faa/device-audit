#!/bin/sh
# Set up the Device Audit controller, PostgreSQL and the DERP relay on this host
# in one run. It asks only for what the operator must decide (the address and
# the GitHub team that administers the console) and generates the rest: the
# deployment ID, database password, signing keys, mesh identity, relay key and
# a private CA with certificates unless you bring your own controller
# certificate. Before starting anything it runs `controller --check-config`,
# which prints one fix per problem. Rerunning resumes from where it stopped; no
# key or certificate is ever overwritten.
#
#   sh infra/deploy/setup.sh                       # guided
#   sh infra/deploy/setup.sh --yes                 # take every answer from the environment
#   sh infra/deploy/setup.sh --renew-certificate   # reissue the private-CA controller certificate
#   sh infra/deploy/setup.sh --build-images        # build the images from this checkout
#
# A clean checkout of a release tag (git clone --branch vX.Y.Z ...) downloads
# that release's signed images from ghcr.io; any other checkout, or a release
# without signed images, builds them here, which takes 10 to 20 minutes on a
# 2-CPU host.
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
#   DEVICE_AUDIT_IMAGE_TAG        tag for images built here; default local
#   DEVICE_AUDIT_GITHUB_ORG, DEVICE_AUDIT_GITHUB_ADMIN_TEAM,
#   DEVICE_AUDIT_GITHUB_CLIENT_ID, DEVICE_AUDIT_GITHUB_CLIENT_SECRET
#                                 console sign-in (GitHub OAuth app)
set -eu
umask 077
repo=$(cd "$(dirname "$0")/../.." && pwd)
assume_yes=0 renew=0 pricing=0 build_images=0
for arg in "$@"; do
	case $arg in
	--yes) assume_yes=1 ;;
	--part-prices) pricing=1 ;;
	--renew-certificate) renew=1 ;;
	--build-images) build_images=1 ;;
	*) echo "unknown option $arg; use --yes, --part-prices, --renew-certificate or --build-images" >&2; exit 2 ;;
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
	# Restore echo even when the read is interrupted or hits end of input.
	tty_state=$(stty -g)
	trap 'stty "$tty_state"' EXIT
	trap 'stty "$tty_state"; exit 130' INT TERM
	stty -echo
	read -r answer || answer=""
	stty "$tty_state"
	trap - EXIT INT TERM
	printf '\n'
	eval "$1=\$answer"
}
is_ipv4() {
	printf '%s\n' "$1" | awk -F '[.]' '
		NR != 1 || NF != 4 { exit 1 }
		{ for (i = 1; i <= 4; i++) if ($i !~ /^(0|[1-9][0-9]?[0-9]?)$/ || $i > 255) exit 1 }'
}
local_ipv4() { case $1 in 127.*|0.*) return 0 ;; *) return 1 ;; esac; }
loopback_host() {
	case $DEVICE_AUDIT_HOST in
		localhost) return 0 ;;
		127.*) is_ipv4 "$DEVICE_AUDIT_HOST" ;;
		*) return 1 ;;
	esac
}
single_quoted_safe() { case $1 in *"'"* | *'
'*) return 1 ;; esac; }

# Start the stack. Retry once when a host port is still held: Compose can
# recreate a container before Docker releases the old one's port.
start_stack() {
	log="$home/compose-up.log"
	tries=0
	while :; do
		tries=$((tries + 1))
		echo 0 >"$log.code"
		{
			compose up -d ${build_flag:+"$build_flag"} 2>&1 || echo $? >"$log.code"
		} | tee "$log"
		if [ "$(cat "$log.code")" = 0 ]; then
			rm -f "$log" "$log.code"
			return 0
		fi
		grep -Eq 'address already in use|port is already allocated' "$log" || break
		port=$(sed -n -e 's/.*host port [^ ]*:\([0-9][0-9]*\).*/\1/p' -e 's/.*Bind for [^ ]*:\([0-9][0-9]*\) failed.*/\1/p' "$log" | head -n 1)
		port=${port:-$controller_port}
		if [ "$tries" -ge 2 ]; then
			rm -f "$log.code"
			fail "port $port is in use on this host, so a container could not start" "stop the program using it (ss -ltnp 'sport = :$port'), or set DEVICE_AUDIT_CONTROLLER_PORT / DEVICE_AUDIT_RELAY_PORT to a free port, then rerun sh infra/deploy/setup.sh"
		fi
		echo "port $port is still held; retrying in 3 seconds"
		sleep 3
	done
	rm -f "$log.code"
	fail "the containers could not be built or started (error above; saved in $log)" "check disk space and network access for the image build, then rerun sh infra/deploy/setup.sh; it keeps everything already created"
}

# docker_install_fix [os-release]: the exact Docker install step for this
# distribution. Stock Ubuntu names the Compose v2 package docker-compose-v2;
# docker-compose-plugin exists only in Docker's own repository.
docker_install_fix() {
	os=$(sed -n 's/^ID=//p; s/^ID_LIKE=//p' "${1:-/etc/os-release}" 2>/dev/null | tr -d '"' | tr '\n' ' ')
	case " $os " in
	*" ubuntu "*) echo "run: sudo apt-get install -y docker.io docker-compose-v2, then rerun setup" ;;
	*) echo "install Docker Engine with the Compose v2 plugin (https://docs.docker.com/engine/install/), then rerun setup" ;;
	esac
}

# wait_ready CURL-ARGS...: poll /readyz for two minutes. The controller dials
# the relay at this host's address, so a failing relay check names the
# firewall rule rather than only pointing at the logs.
wait_ready() {
	deadline=$(($(date +%s) + 120))
	while :; do
		code=$(curl -sS -m 5 "$@" --resolve "$DEVICE_AUDIT_HOST:$controller_port:127.0.0.1" -o "$home/readyz.json" -w '%{http_code}' "$public_origin/readyz" 2>/dev/null) || code=
		[ "$code" = 200 ] && break
		if [ "$(date +%s)" -ge "$deadline" ]; then
			if grep -q '"relay": *"failing"' "$home/readyz.json" 2>/dev/null; then
				fail "the controller cannot reach its relay at $DEVICE_AUDIT_RELAY_IPV4:$relay_port" "allow TCP $relay_port to this host from your endpoints and from this host's own address $DEVICE_AUDIT_RELAY_IPV4 (cloud firewalls often block a host's own public address), then rerun sh infra/deploy/setup.sh"
			fi
			fail "the controller did not become ready within two minutes" "read the reason with: docker compose -p $project logs controller"
		fi
		sleep 2
	done
	rm -f "$home/readyz.json"
}

# The release workflow publishes x86-64 images built from each release tag's
# commit and signs each one, keyless, with that commit as an annotation.
release_repo=ghcr.io/i-got-this-faa/device-audit- local_repo=device-audit/
# cosign checks those signatures. Its image is pinned by digest, so a moved
# tag cannot swap the verifier.
cosign_image=ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d
release_signer='^https://github\.com/i-got-this-faa/device-audit/\.github/workflows/release\.yml@refs/(heads/main|tags/v[0-9][A-Za-z0-9_.-]*)$'

# release_tag: the release tag this checkout is, when no tracked file differs
# from it; nothing otherwise.
release_tag() {
	command -v git >/dev/null 2>&1 || return 0
	# Setup often runs as root on a checkout another user owns.
	tag=$(git -c safe.directory="$repo" -C "$repo" describe --exact-match --tags --match 'v[0-9]*' HEAD 2>/dev/null) || return 0
	git -c safe.directory="$repo" -C "$repo" diff --quiet HEAD -- 2>/dev/null || return 0
	! valid DEVICE_AUDIT_IMAGE_TAG "$tag" || echo "$tag"
}

# pull_release_images TAG: download each image the release workflow signed for
# TAG's commit and name it TAG here, or print why one could not be used and
# return 1. The registry tag only finds the signature: the verified digest is
# downloaded, and replaces any local image with that name.
pull_release_images() {
	commit=$(git -c safe.directory="$repo" -C "$repo" rev-parse --verify -q "refs/tags/$1^{commit}") || {
		echo "the $1 tag has no commit here"
		return 1
	}
	for target in controller console relay backup; do
		image=$release_repo$target
		digest=$(docker run --rm "$cosign_image" verify \
			--certificate-oidc-issuer https://token.actions.githubusercontent.com \
			--certificate-identity-regexp "$release_signer" \
			-a commit="$commit" "$image:$1" 2>"$home/pull.log" |
			grep -o '"docker-manifest-digest":"sha256:[0-9a-f]\{64\}"' | sed -n '1s/.*"\(sha256:[0-9a-f]*\)"$/\1/p')
		if [ -z "$digest" ]; then
			echo "the $target image has no release signature for commit $commit: $(sed -n 's/^error during command execution: //; $p' "$home/pull.log")"
		elif docker pull -q "$image@$digest" >/dev/null 2>"$home/pull.log" && docker tag "$image@$digest" "$image:$1" 2>"$home/pull.log"; then
			continue
		else
			sed -n '$p' "$home/pull.log"
		fi
		rm -f "$home/pull.log"
		return 1
	done
	rm -f "$home/pull.log"
}

step "Checking this host"
for tool in docker openssl curl; do
	[ "$tool" = docker ] && fix=$(docker_install_fix) || fix="install $tool with your package manager, then rerun setup"
	command -v "$tool" >/dev/null 2>&1 || fail "$tool is not installed" "$fix"
done
docker compose version >/dev/null 2>&1 || fail "the Docker Compose plugin is missing" "$(docker_install_fix)"
docker info >/dev/null 2>&1 || fail "Docker is not running or this user cannot use it" "start Docker (systemctl start docker) or add this user to the docker group, then log in again"
echo "docker, compose, openssl and curl are available"

if [ "$(id -u)" = 0 ]; then default_home=/var/lib/device-audit; else default_home=$HOME/.local/share/device-audit; fi
home=${DEVICE_AUDIT_HOME:-$default_home}
# Recorded paths compare literally, so /srv/da/ and /srv/da are one home.
case $home in ?*/) home=${home%/} ;; esac
single_quoted_safe "$home" || fail "DEVICE_AUDIT_HOME contains a quote or newline" "choose a path without quotes or newlines"
mkdir -p "$home"
env_file=$home/.env auth_file=$home/auth.env
secrets=$home/secrets config=$home/config state=$home/state journal=$home/journal ca=$home/ca
compose() { docker compose -p "$project" -f "$repo/infra/deploy/compose.yaml" --env-file "$env_file" --env-file "$auth_file" "$@"; }

# valid NAME VALUE: whether VALUE is acceptable for setting NAME. Every value
# setup records or reads passes this check, so the files stay plain data for
# both this script and Compose.
valid() {
	# grep matches line by line, so a value with a newline could smuggle a
	# second NAME=VALUE line past it.
	case $2 in *'
'*) return 1 ;; esac
	case $1 in
	DEVICE_AUDIT_ENROLLMENT_CA_FILE) [ "$2" = "$ca/ca.pem" ] ;;
	DEVICE_AUDIT_ENROLLMENT_CA_SHA256) [ "$2" = none ] || printf '%s' "$2" | grep -Eq '^[a-f0-9]{64}$' ;;
	DEVICE_AUDIT_NOTIFICATIONS_TOKEN_FILE) [ "$2" = /secrets/notifications.token ] ;;
	DEVICE_AUDIT_SECRETS_DIR | DEVICE_AUDIT_CONFIG_DIR | DEVICE_AUDIT_STATE_DIR | DEVICE_AUDIT_JOURNAL_DIR)
		case $2 in /*) single_quoted_safe "$2" ;; *) return 1 ;; esac ;;
	DEVICE_AUDIT_UID | DEVICE_AUDIT_GID) printf '%s' "$2" | grep -Eq '^[0-9]{1,10}$' ;;
	DEVICE_AUDIT_CONTROLLER_PORT | DEVICE_AUDIT_RELAY_PORT)
		printf '%s' "$2" | grep -Eq '^[1-9][0-9]{0,4}$' && [ "$2" -le 65535 ] ;;
	DEVICE_AUDIT_DEPLOYMENT_ID) printf '%s' "$2" | grep -Eq '^da-[0-9a-f]{12}$' ;;
	DEVICE_AUDIT_HOST | DEVICE_AUDIT_RELAY_HOSTNAME) printf '%s' "$2" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$' ;;
	DEVICE_AUDIT_RELAY_IPV4) is_ipv4 "$2" ;;
	DEVICE_AUDIT_PUBLIC_ORIGIN | DEVICE_AUDIT_GITHUB_REDIRECT_URL) printf '%s' "$2" | grep -Eq '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/auth/callback)?$' ;;
	DEVICE_AUDIT_RELAY_CERT_NAME) printf '%s' "$2" | grep -Eq '^sha256-raw:[0-9a-f]{64}$' ;;
	DEVICE_AUDIT_POSTGRES_PASSWORD) printf '%s' "$2" | grep -Eq '^[0-9a-f]{48}$' ;;
	DEVICE_AUDIT_PROJECT) printf '%s' "$2" | grep -Eq '^[a-z0-9][a-z0-9_-]{0,62}$' ;;
	DEVICE_AUDIT_IMAGE_TAG) printf '%s' "$2" | grep -Eq '^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$' ;;
	DEVICE_AUDIT_IMAGE_REPO) [ "$2" = "$local_repo" ] || [ "$2" = "$release_repo" ] ;;
	DEVICE_AUDIT_PART_PRICES_ENABLED | DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED) [ "$2" = true ] || [ "$2" = false ] ;;
	DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET) case $2 in IN|US|GB|DE) return 0 ;; *) return 1 ;; esac ;;
	DEVICE_AUDIT_PART_PRICES_SCHEDULE_DAILY_BUDGET) printf '%s' "$2" | grep -Eq '^[1-9][0-9]{0,2}$' && [ "$2" -le 200 ] ;;
	DEVICE_AUDIT_PART_PRICES_PROVIDER | DEVICE_AUDIT_PART_PRICES_FALLBACK_PROVIDER) case $2 in serpapi|firecrawl|ebay) return 0 ;; *) return 1 ;; esac ;;
	DEVICE_AUDIT_PART_PRICES_API_KEY | DEVICE_AUDIT_PART_PRICES_FALLBACK_API_KEY) printf '%s' "$2" | grep -Eq '^[A-Za-z0-9_.:-]{1,512}$' ;;
	DEVICE_AUDIT_GITHUB_CLIENT_ID | DEVICE_AUDIT_GITHUB_CLIENT_SECRET) printf '%s' "$2" | grep -Eq '^[A-Za-z0-9_.]{1,100}$' ;;
	DEVICE_AUDIT_GITHUB_ORG | DEVICE_AUDIT_GITHUB_ADMIN_TEAM) printf '%s' "$2" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$' ;;
	*) return 1 ;;
	esac
}

# load FILE: read NAME=VALUE lines that setup wrote. It never runs the file as
# shell, so an edited or planted file cannot execute commands.
load() {
	while IFS= read -r line || [ -n "$line" ]; do
		case $line in "" | "#"*) continue ;; *=*) ;; *) fail "$1 has a line without NAME=VALUE" "correct that line, or move $home aside and rerun setup" ;; esac
		name=${line%%=*} value=${line#*=}
		case $value in "'"*"'") value=${value#"'"} value=${value%"'"} ;; esac
		valid "$name" "$value" || fail "$1 has an unexpected line for ${name:-(no name)}" "correct that line, or move $home aside and rerun setup"
		eval "$name=\$value"
		export "${name?}"
	done <"$1"
}

# A provider, key or build tag from the environment replaces a saved one, so read them before the files.
requested_image_tag=${DEVICE_AUDIT_IMAGE_TAG:-}
pricing_provider=${DEVICE_AUDIT_PART_PRICES_PROVIDER:-}
pricing_key=${DEVICE_AUDIT_PART_PRICES_API_KEY:-}
schedule_enabled=${DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED:-}
schedule_market=${DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET:-}
schedule_budget=${DEVICE_AUDIT_PART_PRICES_SCHEDULE_DAILY_BUDGET:-}
# A rerun reads the answers recorded by the first run.
[ ! -f "$env_file" ] || load "$env_file"
[ ! -f "$auth_file" ] || load "$auth_file"

project=${DEVICE_AUDIT_PROJECT:-device-audit}
valid DEVICE_AUDIT_PROJECT "$project" || fail "DEVICE_AUDIT_PROJECT '$project' is not a Compose project name" "use lowercase letters, digits, - and _"
for value in "${DEVICE_AUDIT_IMAGE_TAG:-local}" "${requested_image_tag:-local}"; do
	valid DEVICE_AUDIT_IMAGE_TAG "$value" || fail "DEVICE_AUDIT_IMAGE_TAG is not an image tag" "use letters, digits, ., - and _"
done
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

# create_private_ca makes the trust anchor (ca.pem) and the issuing CA that
# signs this deployment's certificates. Both carry name constraints, but some
# clients ignore constraints on a trust anchor, so the anchor's own key signs
# only the issuing CA and is then deleted. Clients enforce constraints on an
# intermediate CA, so even a stolen issuing key can only vouch for this
# deployment's names (and names below them).
create_private_ca() {
	rm -f "$ca/root.key" "$ca/ca.pem.new" "$ca/issuing.pem"
	constraints="nameConstraints=critical,$host_constraint,permitted;DNS:$relay_name$relay_constraint"
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
		-subj "/CN=Device Audit $DEVICE_AUDIT_HOST root" -keyout "$ca/root.key" -out "$ca/ca.pem.new" \
		-addext "basicConstraints=critical,CA:TRUE,pathlen:1" -addext "keyUsage=critical,keyCertSign,cRLSign" \
		-addext "$constraints" 2>/dev/null
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=Device Audit $DEVICE_AUDIT_HOST issuing CA" \
		-keyout "$ca/issuing.key" -out "$ca/issuing.csr" 2>/dev/null
	# serverAuth limits the issuing CA to TLS servers: a leaked key cannot
	# sign code or email certificates that chain to the trusted root.
	printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nextendedKeyUsage=serverAuth\n%s\n' "$constraints" >"$ca/issuing.ext"
	openssl x509 -req -in "$ca/issuing.csr" -CA "$ca/ca.pem.new" -CAkey "$ca/root.key" -CAcreateserial \
		-days 3650 -extfile "$ca/issuing.ext" -out "$ca/issuing.pem" 2>/dev/null
	rm -f "$ca/root.key" "$ca/ca.pem.srl"
	mv "$ca/ca.pem.new" "$ca/ca.pem"
	# The root certificate is public; the controller container may run as
	# another uid. The 0700 directory still keeps the issuing key private.
	chmod 0644 "$ca/ca.pem"
}

# issue NAME SAN DAYS: sign a server certificate with the issuing CA and
# install NAME.key and NAME.crt in secrets. The controller certificate file
# also carries the issuing CA so clients can build the chain; the relay's
# must not, because endpoints pin it by hash and reject extra certificates.
issue() {
	# The names live only in the subject alternative name. OpenSSL checks a
	# CN that looks like a host name against the CA's DNS constraints.
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=Device Audit $1" \
		-keyout "$secrets/$1.key.new" -out "$ca/$1.csr" 2>/dev/null
	printf 'subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n' "$2" >"$ca/$1.ext"
	openssl x509 -req -in "$ca/$1.csr" -CA "$ca/issuing.pem" -CAkey "$ca/issuing.key" -CAcreateserial \
		-days "$3" -extfile "$ca/$1.ext" -out "$secrets/$1.crt.new" 2>/dev/null
	[ "$1" != controller ] || cat "$ca/issuing.pem" >>"$secrets/$1.crt.new"
	mv "$secrets/$1.key.new" "$secrets/$1.key"
	mv "$secrets/$1.crt.new" "$secrets/$1.crt"
}

# key_matches CRT KEY: whether the certificate carries the key's public key.
key_matches() {
	cert_pub=$(openssl x509 -in "$1" -noout -pubkey 2>/dev/null) && [ -n "$cert_pub" ] &&
		key_pub=$(openssl pkey -in "$2" -pubout 2>/dev/null) && [ "$cert_pub" = "$key_pub" ]
}

# installed_pair NAME: whether NAME.crt and NAME.key match, finishing an
# issue() that stopped after installing the key but before the certificate.
# The relay certificate is pinned by hash, so only the staged one may finish it.
installed_pair() {
	key_matches "$secrets/$1.crt" "$secrets/$1.key" && return 0
	[ -f "$secrets/$1.crt.new" ] && key_matches "$secrets/$1.crt.new" "$secrets/$1.key" || return 1
	mv "$secrets/$1.crt.new" "$secrets/$1.crt"
	echo "finished installing the interrupted $1 certificate"
}

# issued_here: whether the controller certificate came from this setup's CA,
# which is the only certificate setup may replace.
issued_here() {
	[ -f "$ca/issuing.key" ] && [ -f "$secrets/controller.crt" ] &&
		[ -f "$ca/issuing.pem" ] &&
		# An expired certificate is exactly what renewal is for.
		openssl verify -no_check_time -CAfile "$ca/ca.pem" -untrusted "$ca/issuing.pem" "$secrets/controller.crt" >/dev/null 2>&1
}

if [ "$renew" = 1 ]; then
	[ -n "${DEVICE_AUDIT_HOST:-}" ] || fail "no setup has run in $home" "run sh infra/deploy/setup.sh first, or set DEVICE_AUDIT_HOME to the deployment's state directory"
	# Renewal replaces a mismatched pair, so only finish a staged one here.
	installed_pair controller || true
	issued_here || fail "the controller certificate was not issued by this setup's private CA" "renew it with the CA that issued it and replace $secrets/controller.crt and $secrets/controller.key"
	controller_names
	issue controller "$controller_san" 397
	compose restart controller || fail "the renewed certificate is saved, but the controller did not restart" "read the reason with: docker compose -p $project logs controller, then rerun sh infra/deploy/setup.sh"
	echo "renewed the controller certificate until $(openssl x509 -in "$secrets/controller.crt" -noout -enddate | cut -d= -f2)"
	exit 0
fi

step "Choosing the address"
ask DEVICE_AUDIT_HOST "DNS name or IPv4 address that admins and endpoints use for this controller" "$(hostname -f 2>/dev/null || hostname)"
valid DEVICE_AUDIT_HOST "$DEVICE_AUDIT_HOST" || fail "'$DEVICE_AUDIT_HOST' is not a host name or IPv4 address" "use a name such as audit.example.org or an address such as 10.0.0.5"
if [ -z "${DEVICE_AUDIT_RELAY_IPV4:-}" ]; then
	if is_ipv4 "$DEVICE_AUDIT_HOST"; then
		DEVICE_AUDIT_RELAY_IPV4=$DEVICE_AUDIT_HOST
	else
		resolved=$(getent ahostsv4 "$DEVICE_AUDIT_HOST" 2>/dev/null | awk 'NR==1 {print $1}')
		if local_ipv4 "$resolved" && ! loopback_host; then
			resolved=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1; i<NF; i++) if ($i=="src") {print $(i+1); exit}}')
			if ! is_ipv4 "$resolved" || local_ipv4 "$resolved"; then resolved=; fi
		fi
		ask DEVICE_AUDIT_RELAY_IPV4 "IPv4 address endpoints reach this host on" "${resolved:-}"
	fi
fi
is_ipv4 "$DEVICE_AUDIT_RELAY_IPV4" || fail "relay address '$DEVICE_AUDIT_RELAY_IPV4' is not IPv4" "set DEVICE_AUDIT_RELAY_IPV4 to this host's address, such as 10.0.0.5"
if local_ipv4 "$DEVICE_AUDIT_RELAY_IPV4" && ! loopback_host; then
	fail "remote endpoints cannot reach relay $DEVICE_AUDIT_RELAY_IPV4" "set DEVICE_AUDIT_RELAY_IPV4 to this host's reachable IPv4 address, such as 10.0.0.5"
fi
controller_port=${DEVICE_AUDIT_CONTROLLER_PORT:-443}
relay_port=${DEVICE_AUDIT_RELAY_PORT:-8444}
for port in "$controller_port" "$relay_port"; do
	valid DEVICE_AUDIT_CONTROLLER_PORT "$port" || fail "port '$port' is not a number from 1 to 65535" "set DEVICE_AUDIT_CONTROLLER_PORT and DEVICE_AUDIT_RELAY_PORT to free ports such as 443 and 8444"
done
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
# ca.pem is written last, so an interrupted CA creation starts again. Once it
# exists endpoints may trust it: never replace it.
if [ ! -f "$ca/ca.pem" ]; then
	create_private_ca
elif [ ! -f "$ca/issuing.key" ] || [ ! -f "$ca/issuing.pem" ]; then
	fail "the private CA in $ca is incomplete (issuing.key or issuing.pem is missing)" "restore $ca from your backup of $home; replacing the CA would break every installed endpoint"
fi
if [ ! -f "$secrets/controller.crt" ]; then
	issue controller "$controller_san" 397
	echo "issued a private-CA controller certificate for $DEVICE_AUDIT_HOST (renew yearly with --renew-certificate)"
fi
if ! installed_pair controller; then
	issued_here || fail "$secrets/controller.crt does not match $secrets/controller.key" "restore both files from your backup of $home, or set DEVICE_AUDIT_TLS_CERT_FILE and DEVICE_AUDIT_TLS_KEY_FILE to a matching pair and remove the two files"
	fail "$secrets/controller.crt does not match $secrets/controller.key" "run sh infra/deploy/setup.sh --renew-certificate to issue a matching pair"
fi
if issued_here; then private_ca=1; fi
# Endpoints pin the relay certificate by hash, so it needs no public CA.
# A new relay certificate would break every endpoint's pin, so issue one only
# when neither file exists, and otherwise finish or refuse.
if [ ! -f "$secrets/relay.crt" ] && [ ! -f "$secrets/relay.key" ]; then
	issue relay "DNS:$relay_name,IP:$DEVICE_AUDIT_RELAY_IPV4" 3650
fi
installed_pair relay || fail "$secrets/relay.crt and $secrets/relay.key are missing or do not match" "restore both files from your backup of $home; a new relay certificate breaks every installed endpoint. If they are lost, delete both files and rerun setup, then reinstall every endpoint with a new installer"
relay_pin=$(openssl x509 -in "$secrets/relay.crt" -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)
# The model publisher's private key stays outside the controller's secrets.
# A missing public key is derived again, never replaced by a new key pair.
if [ ! -f "$home/model-publisher.key" ]; then
	[ ! -f "$secrets/model-publisher.pub" ] || fail "$secrets/model-publisher.pub exists without its private key" "restore $home/model-publisher.key from backup, or remove the public key if no model was ever published"
	openssl genpkey -algorithm ED25519 -out "$home/model-publisher.key.new"
	mv "$home/model-publisher.key.new" "$home/model-publisher.key"
fi
[ -f "$secrets/model-publisher.pub" ] || openssl pkey -in "$home/model-publisher.key" -pubout -out "$secrets/model-publisher.pub"

# The bearer token for GET /v1/notifications. Delete it and rerun setup to
# replace it.
if [ ! -s "$secrets/notifications.token" ]; then
	openssl rand -hex 24 >"$secrets/notifications.token.new"
	mv "$secrets/notifications.token.new" "$secrets/notifications.token"
fi

if [ ! -f "$env_file" ]; then
	rm -f "$env_file.new"
	cat >"$env_file.new" <<EOF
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
	mv "$env_file.new" "$env_file"
fi
# A reissued relay certificate needs a new pin, or every new installer would
# carry the old one. Endpoints installed before keep the old pin. The env file
# changes last, so an interrupted run repeats these steps; the marker keeps
# the relay restart pending until the controller is ready again.
if ! grep -qx "DEVICE_AUDIT_RELAY_CERT_NAME=sha256-raw:$relay_pin" "$env_file"; then
	: >"$home/relay-reissue.pending"
	# The controller's stored mesh address embeds the relay region and pin;
	# removing it is the explicit reprovisioning the controller asks for.
	rm -f "$config/derp-region.json" "$state/mesh/mesh-address"
	rm -f "$env_file.new"
	sed "s/^DEVICE_AUDIT_RELAY_CERT_NAME=.*/DEVICE_AUDIT_RELAY_CERT_NAME=sha256-raw:$relay_pin/" "$env_file" >"$env_file.new"
	grep -qx "DEVICE_AUDIT_RELAY_CERT_NAME=sha256-raw:$relay_pin" "$env_file.new" || echo "DEVICE_AUDIT_RELAY_CERT_NAME=sha256-raw:$relay_pin" >>"$env_file.new"
	mv "$env_file.new" "$env_file"
	echo "the relay certificate changed: new installers carry its new pin. Reinstall endpoints installed before this change with a new installer"
fi
# Bind only the public root. A changed fingerprint also forces Compose to
# recreate the controller after an atomic replacement of the mounted file.
# "none" records an operator certificate, so a later switch to the private
# CA warns about installers issued without it.
previous_ca=${DEVICE_AUDIT_ENROLLMENT_CA_SHA256:-}
unset DEVICE_AUDIT_ENROLLMENT_CA_FILE DEVICE_AUDIT_ENROLLMENT_CA_SHA256
rm -f "$env_file.new"
sed '/^DEVICE_AUDIT_ENROLLMENT_CA_FILE=/d; /^DEVICE_AUDIT_ENROLLMENT_CA_SHA256=/d; /^DEVICE_AUDIT_NOTIFICATIONS_TOKEN_FILE=/d' "$env_file" >"$env_file.new"
echo "DEVICE_AUDIT_NOTIFICATIONS_TOKEN_FILE=/secrets/notifications.token" >>"$env_file.new"
if [ "$private_ca" = 1 ]; then
	# Refuse a bundle or appended key before the file can enter a container.
	openssl x509 -in "$ca/ca.pem" -outform PEM | cmp -s - "$ca/ca.pem" ||
		fail "expected one public root certificate in $ca/ca.pem" "restore ca.pem from backup"
	digest=$(openssl dgst -sha256 -r "$ca/ca.pem")
	digest=${digest%% *}
	valid DEVICE_AUDIT_ENROLLMENT_CA_SHA256 "$digest" || fail "cannot fingerprint the controller CA" "check $ca/ca.pem"
	if [ -n "$previous_ca" ] && [ "$previous_ca" != "$digest" ]; then
		: >"$home/ca-reissue.pending"
	fi
	chmod 0644 "$ca/ca.pem"
	printf "DEVICE_AUDIT_ENROLLMENT_CA_FILE='%s'\nDEVICE_AUDIT_ENROLLMENT_CA_SHA256=%s\n" "$ca/ca.pem" "$digest" >>"$env_file.new"
else
	echo "DEVICE_AUDIT_ENROLLMENT_CA_SHA256=none" >>"$env_file.new"
fi
mv "$env_file.new" "$env_file"
load "$env_file"

step "Images"
# A tag recorded with release images is the release's, not a build tag.
build_tag=${DEVICE_AUDIT_IMAGE_TAG:-local}
[ "${DEVICE_AUDIT_IMAGE_REPO:-$local_repo}" = "$local_repo" ] || build_tag=local
build_tag=${requested_image_tag:-$build_tag}
image_repo=$local_repo image_tag=$build_tag build_flag=--build
release=
[ "$build_images" = 1 ] || release=$(release_tag)
build_note="building the images here; this takes 10 to 20 minutes on a 2-CPU host"
if [ "$build_images" = 1 ]; then
	echo "$build_note (--build-images)"
elif [ -z "$release" ]; then
	echo "this checkout is not a release tag, so setup is $build_note"
elif [ "$(uname -m)" != x86_64 ]; then
	echo "release images are x86-64 only, so setup is $build_note"
elif reason=$(pull_release_images "$release"); then
	image_repo=$release_repo image_tag=$release build_flag=
	echo "using the $release release images from ghcr.io"
else
	echo "could not download the $release release images (${reason:-no reason given}), so setup is $build_note"
fi
rm -f "$env_file.new"
sed '/^DEVICE_AUDIT_IMAGE_REPO=/d; /^DEVICE_AUDIT_IMAGE_TAG=/d' "$env_file" >"$env_file.new"
printf 'DEVICE_AUDIT_IMAGE_REPO=%s\nDEVICE_AUDIT_IMAGE_TAG=%s\n' "$image_repo" "$image_tag" >>"$env_file.new"
mv "$env_file.new" "$env_file"
DEVICE_AUDIT_IMAGE_REPO=$image_repo DEVICE_AUDIT_IMAGE_TAG=$image_tag
export DEVICE_AUDIT_IMAGE_REPO DEVICE_AUDIT_IMAGE_TAG

# Images built here report the commit they came from; release images carry their tag.
DEVICE_AUDIT_VERSION=$(git -c safe.directory="$repo" -C "$repo" describe --tags --always --dirty --match 'v[0-9]*' 2>/dev/null) || DEVICE_AUDIT_VERSION=
export DEVICE_AUDIT_VERSION

step "Keys and mesh identity"
# bootstrap.sh skips each key that exists, so an interrupted run resumes.
# A running controller holds the mesh state lock; "Starting" restarts it.
compose stop controller >/dev/null 2>&1 || true
sh "$repo/infra/deploy/bootstrap.sh"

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
	for name in DEVICE_AUDIT_GITHUB_CLIENT_ID DEVICE_AUDIT_GITHUB_CLIENT_SECRET DEVICE_AUDIT_GITHUB_ORG DEVICE_AUDIT_GITHUB_ADMIN_TEAM; do
		eval "value=\$$name"
		valid "$name" "$value" || fail "$name does not look like a GitHub value" "copy it again from the GitHub OAuth app page (no spaces or quotes) and rerun setup"
	done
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

# --part-prices also replaces a saved provider or key, for example after the
# provider rejected a key or when switching providers. An empty answer keeps
# the saved key only when the provider did not change.
if [ "$pricing" = 1 ]; then
	# Read the saved provider from the file: an older file has no provider line,
	# and the environment value must not pass for the saved one.
	saved_provider=$(sed -n 's/^DEVICE_AUDIT_PART_PRICES_PROVIDER=//p' "$auth_file" 2>/dev/null | tail -n 1)
	saved_key=$(grep '^DEVICE_AUDIT_PART_PRICES_API_KEY=' "$auth_file" || true)
	if [ -n "$saved_key" ] && [ -z "$saved_provider" ]; then
		saved_provider=serpapi
	fi
	if [ -n "${pricing_provider:-}" ]; then
		DEVICE_AUDIT_PART_PRICES_PROVIDER=$pricing_provider
	fi
	DEVICE_AUDIT_PART_PRICES_PROVIDER=${DEVICE_AUDIT_PART_PRICES_PROVIDER:-serpapi}
	valid DEVICE_AUDIT_PART_PRICES_PROVIDER "$DEVICE_AUDIT_PART_PRICES_PROVIDER" ||
		fail "invalid part-price provider '$DEVICE_AUDIT_PART_PRICES_PROVIDER'" "set DEVICE_AUDIT_PART_PRICES_PROVIDER to serpapi, firecrawl or ebay, then rerun: DEVICE_AUDIT_PART_PRICES_PROVIDER=serpapi sh infra/deploy/setup.sh --part-prices"
	same_provider=0
	if [ -n "$saved_key" ] && [ "$DEVICE_AUDIT_PART_PRICES_PROVIDER" = "$saved_provider" ]; then
		same_provider=1
	fi
	saved_price_key=${DEVICE_AUDIT_PART_PRICES_API_KEY:-}
	DEVICE_AUDIT_PART_PRICES_API_KEY=$pricing_key
	if [ "$same_provider" = 1 ]; then
		ask_secret DEVICE_AUDIT_PART_PRICES_API_KEY "New $DEVICE_AUDIT_PART_PRICES_PROVIDER key for public part prices (empty keeps the saved key)"
	else
		ask_secret DEVICE_AUDIT_PART_PRICES_API_KEY "$DEVICE_AUDIT_PART_PRICES_PROVIDER key for public part prices"
	fi
	key_note="saved the $DEVICE_AUDIT_PART_PRICES_PROVIDER part-price key to $auth_file; the controller restarts with it (switch provider with DEVICE_AUDIT_PART_PRICES_PROVIDER=<serpapi|firecrawl|ebay> sh infra/deploy/setup.sh --part-prices)"
	if [ -z "$DEVICE_AUDIT_PART_PRICES_API_KEY" ] && [ "$same_provider" = 1 ]; then
		DEVICE_AUDIT_PART_PRICES_API_KEY=$saved_price_key
		key_note="keeping the saved $DEVICE_AUDIT_PART_PRICES_PROVIDER part-price key in $auth_file (switch provider with DEVICE_AUDIT_PART_PRICES_PROVIDER=<serpapi|firecrawl|ebay> sh infra/deploy/setup.sh --part-prices)"
	fi
	valid DEVICE_AUDIT_PART_PRICES_API_KEY "$DEVICE_AUDIT_PART_PRICES_API_KEY" ||
		fail "missing or invalid $DEVICE_AUDIT_PART_PRICES_PROVIDER key" "rerun: DEVICE_AUDIT_PART_PRICES_PROVIDER=$DEVICE_AUDIT_PART_PRICES_PROVIDER sh infra/deploy/setup.sh --part-prices and enter the key at the hidden prompt"
	if [ -n "${DEVICE_AUDIT_PART_PRICES_FALLBACK_PROVIDER:-}" ]; then
		valid DEVICE_AUDIT_PART_PRICES_FALLBACK_API_KEY "${DEVICE_AUDIT_PART_PRICES_FALLBACK_API_KEY:-}" ||
			fail "missing or invalid fallback key" "set DEVICE_AUDIT_PART_PRICES_FALLBACK_API_KEY in $auth_file and rerun setup"
	fi
	check_ebay_key() {
		[ "$1" = ebay ] || return 0
		case $2 in
		:*) ;;
		*:*) [ -z "${2#*:}" ] || return 0 ;;
		esac
		fail "invalid $3 eBay key" "use client_id:client_secret for the $3 key and rerun sh infra/deploy/setup.sh --part-prices"
	}
	check_ebay_key "$DEVICE_AUDIT_PART_PRICES_PROVIDER" "$DEVICE_AUDIT_PART_PRICES_API_KEY" primary
	check_ebay_key "${DEVICE_AUDIT_PART_PRICES_FALLBACK_PROVIDER:-}" "${DEVICE_AUDIT_PART_PRICES_FALLBACK_API_KEY:-}" fallback
	requested_enabled=${schedule_enabled:-}
	schedule_enabled=${requested_enabled:-${DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED:-}}
	if [ -n "$schedule_enabled" ]; then
		valid DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED "$schedule_enabled" ||
			fail "invalid schedule flag" "rerun: DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED=false sh infra/deploy/setup.sh --part-prices"
	fi
	# Scheduled pricing spends provider credits unattended, so it starts only
	# when the admin names a daily budget and a market. A rerun without them
	# keeps the saved schedule; SCHEDULE_ENABLED=false turns it off.
	schedule_fix="rerun: DEVICE_AUDIT_PART_PRICES_SCHEDULE_DAILY_BUDGET=<1-200> DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET=<IN|US|GB|DE> sh infra/deploy/setup.sh --part-prices"
	if [ "$requested_enabled" = false ]; then
		schedule_lines=DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED=false
	elif [ -n "${schedule_budget:-}${schedule_market:-}" ] || [ "$schedule_enabled" = true ]; then
		# Changing one setting keeps the other saved one.
		schedule_budget=${schedule_budget:-${DEVICE_AUDIT_PART_PRICES_SCHEDULE_DAILY_BUDGET:-}}
		schedule_market=${schedule_market:-${DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET:-}}
		valid DEVICE_AUDIT_PART_PRICES_SCHEDULE_DAILY_BUDGET "$schedule_budget" ||
			fail "scheduled part pricing needs a daily lookup budget from 1 to 200" "$schedule_fix"
		valid DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET "$schedule_market" ||
			fail "scheduled part pricing needs a market (IN, US, GB or DE)" "$schedule_fix"
		schedule_enabled=true
		schedule_lines="DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED=true
DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET=$schedule_market
DEVICE_AUDIT_PART_PRICES_SCHEDULE_DAILY_BUDGET=$schedule_budget"
	else
		schedule_lines=
		if [ "$schedule_enabled" = false ]; then
			schedule_lines=DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED=false
		else
			echo "to price parts automatically within a daily budget, $schedule_fix"
		fi
	fi
	# eBay has no India marketplace, and the controller refuses to start with
	# a scheduled market its providers cannot search. This also catches a
	# provider switch that leaves a saved IN schedule.
	if [ "$schedule_enabled" = true ] && [ "${schedule_market:-}" = IN ] &&
		[ "${DEVICE_AUDIT_PART_PRICES_PROVIDER:-}" = ebay ] && [ "${DEVICE_AUDIT_PART_PRICES_FALLBACK_PROVIDER:-ebay}" = ebay ]; then
		fail "eBay part prices cover US, GB and DE, not the scheduled market IN" "rerun: DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET=US sh infra/deploy/setup.sh --part-prices, or choose serpapi or firecrawl with DEVICE_AUDIT_PART_PRICES_PROVIDER"
	fi
	# Commit the provider and schedule together after validating both.
	rm -f "$auth_file.new"
	if grep -Ev '^DEVICE_AUDIT_PART_PRICES_(ENABLED|PROVIDER|API_KEY|SCHEDULE_ENABLED|SCHEDULE_MARKET|SCHEDULE_DAILY_BUDGET)=' "$auth_file" >"$auth_file.new"; then :
	elif [ $? -ne 1 ]; then
		rm -f "$auth_file.new"
		fail "could not read $auth_file" "check that the disk is healthy and the file is readable, then rerun setup with --part-prices"
	fi
	cat >>"$auth_file.new" <<EOF
DEVICE_AUDIT_PART_PRICES_ENABLED=true
DEVICE_AUDIT_PART_PRICES_PROVIDER=$DEVICE_AUDIT_PART_PRICES_PROVIDER
DEVICE_AUDIT_PART_PRICES_API_KEY=$DEVICE_AUDIT_PART_PRICES_API_KEY
EOF
	if [ -n "$schedule_lines" ]; then
		printf '%s\n' "$schedule_lines" >>"$auth_file.new"
	fi
	mv "$auth_file.new" "$auth_file"
	load "$auth_file"
	echo "$key_note"
	case $schedule_lines in
	*=false) echo "turned off scheduled part pricing in $auth_file" ;;
	?*) echo "scheduled part pricing: up to $schedule_budget attempts a day for market $schedule_market, starting one hour after the controller starts" ;;
	esac
fi

step "Checking the configuration"
# --wait returns once the PostgreSQL health check passes.
compose up -d --wait postgres >/dev/null || fail "PostgreSQL did not start or become healthy" "read the reason with: docker compose -p $project logs postgres (often a full disk), fix it, then rerun sh infra/deploy/setup.sh"
if ! compose run --rm --no-deps -e DEVICE_AUDIT_CHECK_CONFIG=true controller; then
	fail "the configuration check found problems (listed above)" "apply each fix, then rerun sh infra/deploy/setup.sh; it keeps everything already created"
fi

step "Starting"
# A running relay keeps serving the certificate it loaded at start.
# rm succeeds when no relay container exists; any other failure must stop
# setup, or the old certificate keeps serving and the marker is cleared.
if [ -f "$home/relay-reissue.pending" ]; then
	compose rm -sf relay >/dev/null ||
		fail "could not remove the relay container to load its new certificate" "check docker compose -p $project ps relay, then rerun setup"
fi
start_stack
# Endpoints dial the relay by this host's address. Joining Docker's default
# bridge lets the controller do the same through firewalls that trust docker0
# but not Compose networks.
docker network connect bridge "$project-controller-1" 2>/dev/null || true
# Trust the private CA, or the system roots for an operator certificate.
set -- --cacert "$ca/ca.pem"
[ "$private_ca" = 1 ] || set --
wait_ready "$@"
rm -f "$home/relay-reissue.pending"

cat <<EOF

Device Audit is running.
  Console:   $public_origin/console   (sign in with a member of $DEVICE_AUDIT_GITHUB_ORG/$DEVICE_AUDIT_GITHUB_ADMIN_TEAM)
  Next:      open Onboarding, create an installer and run it on your first device.
EOF
if [ "$private_ca" = 1 ]; then
	cat <<EOF
  Trust:     Trust $ca/ca.pem in your browser. New installers include it automatically.
EOF
fi
echo "  Alerts:    other tools can poll $public_origin/v1/notifications with the bearer token in $secrets/notifications.token"
if [ -f "$home/ca-reissue.pending" ]; then
	echo "  Warning: the controller CA changed. Endpoints that finished enrolling keep working."
	echo "           Revoke older installers in Onboarding and create new ones; rerun a new installer on machines that had not finished enrolling."
	rm -f "$home/ca-reissue.pending"
fi
echo "  State:     $home (back up $home and keep $journal on another disk)"
