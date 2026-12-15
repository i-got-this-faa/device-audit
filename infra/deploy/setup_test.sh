#!/bin/sh
set -eu
setup=$(dirname "$0")/setup.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# Only source input handling and validation. Never run host or Compose checks.
sed -n '/^fail() {/,/^step "Checking this host"/{ /^step "/!p; }
 /^valid() {/,/^}/p
 /^load() {/,/^}/p' "$setup" >"$tmp/functions"
. "$tmp/functions"
sed -n '/^if \[ -z "\${DEVICE_AUDIT_RELAY_IPV4:-}"/,/^controller_port=/{ /^controller_port=/!p; }' "$setup" >"$tmp/address"
sed -n '/^if \[ "\$pricing" = 1 /,/^fi$/p' "$setup" >"$tmp/prices"
assume_yes=1
getent() { echo '127.0.1.1 STREAM audit'; }
ip() { echo "1.1.1.1 via 10.0.0.1 dev eth0 src 10.0.0.5 uid 1000"; }
failed=0
bad() { echo "$1" >&2; failed=1; }
is_ipv4 255.0.1.2
for addr in 999.0.0.1 1.256.0.0 1.2.3.256; do
	is_ipv4 "$addr" && bad "accepted $addr"
done
DEVICE_AUDIT_HOST=audit.example.org
for DEVICE_AUDIT_RELAY_IPV4 in 127.0.1.1 0.0.0.0; do
	if (. "$tmp/address") 2>"$tmp/error"; then
		bad "accepted $DEVICE_AUDIT_RELAY_IPV4"
	else
		grep -q 'fix: .*DEVICE_AUDIT_RELAY_IPV4' "$tmp/error"
	fi
done
unset DEVICE_AUDIT_RELAY_IPV4
. "$tmp/address"
[ "$DEVICE_AUDIT_RELAY_IPV4" = 10.0.0.5 ] || bad "missing route fallback"
unset DEVICE_AUDIT_RELAY_IPV4
getent() { echo '0.0.0.0 STREAM audit'; }
ip() { return 1; }
if (. "$tmp/address") 2>"$tmp/error"; then
	bad "accepted unspecified address without a route"
else
	grep -q 'fix: .*DEVICE_AUDIT_RELAY_IPV4' "$tmp/error"
fi
DEVICE_AUDIT_HOST=localhost
DEVICE_AUDIT_RELAY_IPV4=127.0.0.1
. "$tmp/address"

pricing=1
auth_file=$tmp/auth
printf '%s\n' DEVICE_AUDIT_PART_PRICES_PROVIDER=firecrawl DEVICE_AUDIT_PART_PRICES_API_KEY=old DEVICE_AUDIT_PART_PRICES_FALLBACK_PROVIDER=ebay DEVICE_AUDIT_PART_PRICES_FALLBACK_API_KEY=backup >"$auth_file"
load "$auth_file"
pricing_key=replacement
. "$tmp/prices"
[ "$DEVICE_AUDIT_PART_PRICES_PROVIDER" = firecrawl ] || bad "provider changed"
grep -qx DEVICE_AUDIT_PART_PRICES_FALLBACK_PROVIDER=ebay "$auth_file"
grep -qx DEVICE_AUDIT_PART_PRICES_FALLBACK_API_KEY=backup "$auth_file"
grep -qx DEVICE_AUDIT_PART_PRICES_API_KEY=replacement "$auth_file"
cp "$auth_file" "$tmp/before"
pricing_key=
. "$tmp/prices"
cmp "$auth_file" "$tmp/before"
for provider in ebay serpapi; do
	: >"$auth_file"
	unset DEVICE_AUDIT_PART_PRICES_PROVIDER
	if [ "$provider" = ebay ]; then DEVICE_AUDIT_PART_PRICES_PROVIDER=ebay; fi
	pricing_key=example
	. "$tmp/prices"
	grep -qx "DEVICE_AUDIT_PART_PRICES_PROVIDER=$provider" "$auth_file"
done
exit "$failed"
