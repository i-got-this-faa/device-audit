#!/bin/sh
# Create the keys and generated configuration a new deployment needs, using the
# same binaries that will run it. It never overwrites an existing file. It does
# not create the TLS certificates, the model publisher key, the chain
# descriptor or the GitHub OAuth app: those are selected and held by the operator.
#
#   set -a; . infra/deploy/.env; set +a; sh infra/deploy/bootstrap.sh
set -eu
umask 077
: "${DEVICE_AUDIT_SECRETS_DIR:?set the secrets directory}"
: "${DEVICE_AUDIT_CONFIG_DIR:?set the config directory}"
: "${DEVICE_AUDIT_STATE_DIR:?set the controller state directory}"
: "${DEVICE_AUDIT_JOURNAL_DIR:?set the revocation journal directory}"
: "${DEVICE_AUDIT_RELAY_HOSTNAME:?set the relay DNS name}"
relay_port=${DEVICE_AUDIT_RELAY_PORT:-443}
# DEVICE_AUDIT_IMAGE_TAG keeps a second deployment's images apart from the default ones.
tag=${DEVICE_AUDIT_IMAGE_TAG:-local}
here=$(cd "$(dirname "$0")" && pwd)
secrets=$DEVICE_AUDIT_SECRETS_DIR
config=$DEVICE_AUDIT_CONFIG_DIR
state=$DEVICE_AUDIT_STATE_DIR
journal=$DEVICE_AUDIT_JOURNAL_DIR

mkdir -p "$secrets" "$config" "$state" "$journal"
for f in "$secrets/ack.key" "$secrets/audit.key" "$secrets/diagnostic.key" "$secrets/relay-node.key" \
	"$config/derp-region.json" "$config/relay-admission.json" "$state/mesh"; do
	[ ! -e "$f" ] || { echo "refusing to overwrite $f" >&2; exit 1; }
done

# DEMO_NO_BUILD=1 uses images already tagged device-audit/{controller,relay}:local
# (for example the published v1.0.1 GHCR images). The default still builds them.
if [ "${DEMO_NO_BUILD:-}" != 1 ]; then
	for target in controller relay; do
		docker build -q -f "$here/Dockerfile" --target "$target" -t "device-audit/$target:$tag" "$here/../.." >/dev/null
	done
fi
run() {
	image=$1
	shift
	docker run --rm --user "$(id -u):$(id -g)" -v "$secrets:/secrets" -v "$config:/config" -v "$state:/state" "device-audit/$image:$tag" "$@"
}

# Three separate Ed25519 keys: acknowledgements, audit manifests, diagnostics.
for name in ack audit diagnostic; do
	openssl genpkey -algorithm ED25519 -out "$secrets/$name.key"
done
run relay --init-key --key-file /secrets/relay-node.key
controller_key=$(run controller --mesh-init --mesh-state-dir /state/mesh)
printf '{"version":"device-audit.relay-admission.v1","network_public_keys":["%s"]}\n' "$controller_key" >"$config/relay-admission.json"
# DEVICE_AUDIT_RELAY_CERT_NAME optionally pins the relay certificate, such as
# sha256-raw:<hex>; use it for a self-signed or private-CA relay certificate.
run relay --print-region --hostname "$DEVICE_AUDIT_RELAY_HOSTNAME" --port "$relay_port" --cert-name "${DEVICE_AUDIT_RELAY_CERT_NAME:-}" >"$config/derp-region.json"

echo "created keys in $secrets and generated config in $config"
echo "run the containers as the owner of these files: DEVICE_AUDIT_UID=$(id -u) DEVICE_AUDIT_GID=$(id -g)"
missing=""
for f in controller.crt controller.key relay.crt relay.key model-publisher.pub; do
	[ -e "$secrets/$f" ] || missing="$missing $f"
done
if [ -n "$missing" ]; then
	echo "next: add$missing to $secrets (and chain-descriptor.json to $config only to enable anchoring)"
fi
