#!/bin/sh
# OPS01 #56: build and start the self-hosted deployment from infra/deploy on
# this host, then check health, the closed network surfaces and the failure
# paths. Every secret is generated into a temporary directory and removed.
# The chain URLs name no live node, so this does not exercise anchoring
# (CHAIN03/05/06 cover that against a local node). Needs docker with compose,
# openssl, curl and python3. Ports default to 18443 (controller) and 18444 (relay).
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
deploy=$repo/infra/deploy
controller_port=${SMOKE_CONTROLLER_PORT:-18443}
relay_port=${SMOKE_RELAY_PORT:-18444}
relay_host=relay.deploy.test

# A stray operator setting must not leak into the checks.
for name in $(env | sed -n 's/^\(DEVICE_AUDIT_[A-Z_]*\)=.*/\1/p'); do unset "$name"; done

work=$(mktemp -d)
project=da-smoke-$$
dc() { docker compose -p "$project" -f "$deploy/compose.yaml" -f "$work/override.yaml" --env-file "$work/env" "$@"; }
cleanup() {
	dc down -v --remove-orphans >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok: $*"; }

secrets=$work/secrets config=$work/config state=$work/state journal=$work/journal
mkdir -p "$secrets" "$config" "$state" "$journal"
tls() { # name, subject alternative names
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
		-keyout "$secrets/$1.key" -out "$secrets/$1.crt" -subj "/CN=$1" -addext "subjectAltName=$2" 2>/dev/null
}
tls controller "DNS:localhost,IP:127.0.0.1"
tls relay "DNS:$relay_host"
openssl genpkey -algorithm ED25519 2>/dev/null | openssl pkey -pubout -out "$secrets/model-publisher.pub"
chmod 600 "$secrets"/*.key

addr() { printf '0x%s' "$(printf '%040d' "$1")"; }
hash() { printf '0x%s' "$(printf "$1%.0s" $(seq 64))"; }
descriptor() { # contract address
	cat <<JSON
{"policy_version":"device-audit.chain-policy.v1","adapter_id":"local-evm-registry-v1","environment":"local","chain_id":31337,"enabled":true,
"contract_address":"$1","runtime_code_keccak256":"$(hash a)","deployment_transaction_hash":"$(hash 1)","deployment_block_hash":"$(hash 2)",
"administrator_multisig":"$(addr 2)","administrator_threshold":2,"administrator_owner_count":3,"writer_address":"$(addr 3)",
"signer_service_reference":"signer:smoke","trusted_verifier_reference":"verifier:smoke","independent_rpc_reference":"rpc:smoke",
"finality":"verified-canonical-l2-at-or-below-l1-derived-finalized-head","max_total_fee_wei":"100000000000000","rolling_24h_fee_budget_wei":"1000000000000000"}
JSON
}
descriptor "$(addr 1)" >"$config/chain-descriptor.json"
# compose.yaml already gives the relay its DNS name as an alias on the edge
# network, so the controller dials it privately. The override adds nothing yet;
# the expect_abort checks below still pass it.
cat >"$work/override.yaml" <<YAML
services: {}
YAML
relay_pin=sha256-raw:$(openssl x509 -in "$secrets/relay.crt" -outform DER | openssl dgst -sha256 -hex | awk '{print $NF}')

cat >"$work/env" <<ENV
DEVICE_AUDIT_SECRETS_DIR=$secrets
DEVICE_AUDIT_CONFIG_DIR=$config
DEVICE_AUDIT_STATE_DIR=$state
DEVICE_AUDIT_JOURNAL_DIR=$journal
DEVICE_AUDIT_UID=$(id -u)
DEVICE_AUDIT_GID=$(id -g)
DEVICE_AUDIT_DEPLOYMENT_ID=smoke
DEVICE_AUDIT_PUBLIC_ORIGIN=https://localhost:$controller_port
DEVICE_AUDIT_RELAY_HOSTNAME=$relay_host
DEVICE_AUDIT_RELAY_PORT=$relay_port
DEVICE_AUDIT_CONTROLLER_PORT=$controller_port
DEVICE_AUDIT_POSTGRES_PASSWORD=$(openssl rand -hex 16)
DEVICE_AUDIT_GITHUB_CLIENT_ID=smoke
DEVICE_AUDIT_GITHUB_CLIENT_SECRET=$(openssl rand -hex 16)
DEVICE_AUDIT_GITHUB_ORG=smoke-org
DEVICE_AUDIT_GITHUB_ADMIN_TEAM=smoke-admins
DEVICE_AUDIT_GITHUB_REDIRECT_URL=https://localhost:$controller_port/auth/callback
ENV

# 1. No secret defaults are checked in, and each required value stops Compose.
if grep -nE '\$\{DEVICE_AUDIT_(POSTGRES_PASSWORD|GITHUB_CLIENT_SECRET)[^}]*:-' "$deploy/compose.yaml"; then fail "a secret has a default in compose.yaml"; fi
if grep -nE '^DEVICE_AUDIT_(POSTGRES_PASSWORD|GITHUB_CLIENT_SECRET)=.' "$deploy/.env.example"; then fail ".env.example holds a secret value"; fi
for var in $(sed -n 's/^\(DEVICE_AUDIT_[A-Z_]*\)=.*/\1/p' "$work/env"); do
	grep -v "^$var=" "$work/env" >"$work/env.missing"
	# Anchoring is optional: its settings may be absent.
	case $var in DEVICE_AUDIT_UID|DEVICE_AUDIT_GID|DEVICE_AUDIT_RELAY_PORT|DEVICE_AUDIT_CONTROLLER_PORT|DEVICE_AUDIT_CHAIN_*) continue ;; esac
	if docker compose -p "$project" -f "$deploy/compose.yaml" --env-file "$work/env.missing" config >/dev/null 2>"$work/err"; then
		fail "compose accepted a missing $var"
	fi
	grep -q "$var" "$work/err" || fail "compose did not name $var: $(cat "$work/err")"
done
pass "no secret defaults; each required value stops Compose by name"

# 2. Bootstrap, then start the pinned deployment.
export DEVICE_AUDIT_SECRETS_DIR=$secrets DEVICE_AUDIT_CONFIG_DIR=$config DEVICE_AUDIT_STATE_DIR=$state DEVICE_AUDIT_JOURNAL_DIR=$journal DEVICE_AUDIT_JOURNAL_DIR=$journal
export DEVICE_AUDIT_RELAY_HOSTNAME=$relay_host DEVICE_AUDIT_RELAY_PORT=$relay_port DEVICE_AUDIT_RELAY_CERT_NAME=$relay_pin
sh "$deploy/bootstrap.sh" >/dev/null
unset DEVICE_AUDIT_SECRETS_DIR DEVICE_AUDIT_CONFIG_DIR DEVICE_AUDIT_STATE_DIR DEVICE_AUDIT_JOURNAL_DIR DEVICE_AUDIT_RELAY_HOSTNAME DEVICE_AUDIT_RELAY_PORT DEVICE_AUDIT_RELAY_CERT_NAME
if sh "$deploy/bootstrap.sh" >/dev/null 2>&1; then fail "bootstrap overwrote existing keys"; fi
pass "bootstrap created keys and refuses to overwrite them"

dc up -d >/dev/null 2>"$work/up.log" || { cat "$work/up.log" >&2; fail "compose up"; }
health="$work/health.json"
i=0
until curl -fsS --cacert "$secrets/controller.crt" "https://localhost:$controller_port/healthz" >"$health" 2>/dev/null; do
	i=$((i + 1))
	[ "$i" -lt 60 ] || { dc logs controller >&2; fail "controller did not become healthy"; }
	sleep 1
done
expected_schema=$(ls "$repo/infra/database/migrations" | sed -n 's/^\([0-9]*\)_.*sql$/\1/p' | sort -n | tail -1 | sed 's/^0*//')
python3 -I - "$health" "$expected_schema" <<'PY' || fail "unexpected /healthz: $(cat "$health")"
import json, sys
h = json.load(open(sys.argv[1]))
want = {"status": "ok", "database": "connected", "schema_version": int(sys.argv[2]), "auth": "github",
        "mesh": "mesh", "enrollment": "configured", "model_registry": "configured",
        "audit_manifests": "configured", "diagnostics": "configured"}
bad = {k: h.get(k) for k, v in want.items() if h.get(k) != v}
# No chain node runs here, so the deployment starts without anchoring; the
# chain misconfiguration aborts below enable it explicitly.
if bad or h.get("audit_anchoring") != "not_configured":
    sys.exit("mismatch: %s anchoring=%s" % (bad, h.get("audit_anchoring")))
PY
pass "controller healthy: database connected, schema $expected_schema, GitHub sign-in, mesh, enrollment, models, audit configured, anchoring off"

dc logs controller 2>&1 | grep -q 'self-hosted DERP relay check passed' || { dc logs controller relay >&2; fail "controller could not reach the relay"; }
pass "controller reached the relay at $relay_host:$relay_port on the Compose network with the pinned certificate"

# 3. Authentication is required, the fixture and device routes are closed, and
# the database has no published port.
code() { curl -s -o /dev/null -w '%{http_code}' --cacert "$secrets/controller.crt" "$@"; }
base=https://localhost:$controller_port
[ "$(code "$base/auth/session")" = 401 ] || fail "unauthenticated /auth/session was not refused"
[ "$(code -X POST -H 'Content-Type: application/json' -d '{}' "$base/console/api/fleet/component-cohorts")" = 401 ] || fail "unauthenticated admin API was not refused"
[ "$(code -X POST -d '{}' "$base/v1/telemetry")" = 404 ] || fail "fixture telemetry is reachable on the public listener"
docker inspect "$(dc ps -q postgres)" --format '{{json .NetworkSettings.Ports}}' | grep -q HostPort && fail "postgres has a published port"
pass "console and admin APIs refuse anonymous callers; fixture routes closed; database not published"

# 4. The relay terminates TLS for its own hostname only.
curl -sS -o /dev/null --cacert "$secrets/relay.crt" --resolve "$relay_host:$relay_port:127.0.0.1" "https://$relay_host:$relay_port/" || fail "relay TLS handshake failed"
pass "relay serves TLS for $relay_host"

# 5. A restart reapplies no migration and keeps the schema version.
dc restart controller >/dev/null 2>&1
i=0
until curl -fsS --cacert "$secrets/controller.crt" "$base/healthz" >"$health" 2>/dev/null; do
	i=$((i + 1))
	[ "$i" -lt 60 ] || fail "controller did not return after restart"
	sleep 1
done
grep -q "\"schema_version\":$expected_schema" "$health" || fail "schema version changed on restart"
pass "restart is idempotent at schema $expected_schema"

# 6. Failures abort startup before the listener binds, with a visible reason.
expect_abort() { # name, pattern, command...
	name=$1 pattern=$2
	shift 2
	if "$@" >"$work/abort.log" 2>&1; then fail "$name: controller started"; fi
	grep -q "$pattern" "$work/abort.log" || { cat "$work/abort.log" >&2; fail "$name: no visible reason matching '$pattern'"; }
	pass "$name aborts: $(grep -m1 "$pattern" "$work/abort.log" | sed 's/^.*error=//' | cut -c1-140)"
}
# Each abort starts its own controller; the running one holds the revocation
# journal lock, which would abort them all for the same reason.
dc stop controller >/dev/null 2>&1
mkdir -p "$work/bad-config"
cp "$config"/* "$work/bad-config/"
descriptor "0x12" >"$work/bad-config/chain-descriptor.json"
expect_abort "invalid chain address" "chain descriptor" env DEVICE_AUDIT_CHAIN_DESCRIPTOR_FILE=/config/chain-descriptor.json DEVICE_AUDIT_CONFIG_DIR="$work/bad-config" docker compose -p "$project" -f "$deploy/compose.yaml" -f "$work/override.yaml" --env-file "$work/env" run --rm -T controller
expect_abort "plaintext chain RPC address" "JSON-RPC endpoints must use HTTPS or loopback" env DEVICE_AUDIT_CHAIN_DESCRIPTOR_FILE=/config/chain-descriptor.json DEVICE_AUDIT_CHAIN_RPC_URL=http://203.0.113.9:8545 DEVICE_AUDIT_CHAIN_SIGNER_URL=https://signer.deploy.test docker compose -p "$project" -f "$deploy/compose.yaml" -f "$work/override.yaml" --env-file "$work/env" run --rm -T controller
expect_abort "chain URLs without a descriptor" "DEVICE_AUDIT_CHAIN_DESCRIPTOR_FILE is empty" env DEVICE_AUDIT_CHAIN_RPC_URL=https://rpc.deploy.test DEVICE_AUDIT_CHAIN_SIGNER_URL=https://signer.deploy.test docker compose -p "$project" -f "$deploy/compose.yaml" -f "$work/override.yaml" --env-file "$work/env" run --rm -T controller
mkdir -p "$work/bad-secrets"
cp "$secrets"/* "$work/bad-secrets/"
rm "$work/bad-secrets/ack.key"
expect_abort "missing acknowledgement key" "ack-key-file" env DEVICE_AUDIT_SECRETS_DIR="$work/bad-secrets" docker compose -p "$project" -f "$deploy/compose.yaml" -f "$work/override.yaml" --env-file "$work/env" run --rm -T controller
dc exec -T postgres psql -q -U device_audit -d device_audit -c "UPDATE schema_migrations SET name = 'tampered' WHERE version = 1" >/dev/null
expect_abort "migration failure" "schema migration failed" docker compose -p "$project" -f "$deploy/compose.yaml" -f "$work/override.yaml" --env-file "$work/env" run --rm -T controller
echo "deployment smoke passed"
