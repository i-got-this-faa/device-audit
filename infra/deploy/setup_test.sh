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
sed -n '/^pricing_provider=/,/\[ ! -f "\$auth_file" \]/p' "$setup" >"$tmp/load_env"
sed -n '/^step "Images"/,/^step "Keys and mesh identity"/{ /^step "/!p; }' "$setup" >"$tmp/images"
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
printf '%s\n' DEVICE_AUDIT_PART_PRICES_PROVIDER=firecrawl DEVICE_AUDIT_PART_PRICES_API_KEY=old DEVICE_AUDIT_PART_PRICES_FALLBACK_PROVIDER=ebay DEVICE_AUDIT_PART_PRICES_FALLBACK_API_KEY=backup:fixture >"$auth_file"
load "$auth_file"
pricing_key=replacement
. "$tmp/prices"
[ "$DEVICE_AUDIT_PART_PRICES_PROVIDER" = firecrawl ] || bad "provider changed"
grep -qx DEVICE_AUDIT_PART_PRICES_FALLBACK_PROVIDER=ebay "$auth_file"
grep -qx DEVICE_AUDIT_PART_PRICES_FALLBACK_API_KEY=backup:fixture "$auth_file"
grep -qx DEVICE_AUDIT_PART_PRICES_API_KEY=replacement "$auth_file"
cp "$auth_file" "$tmp/before"
pricing_key=
. "$tmp/prices"
cmp "$auth_file" "$tmp/before"
for provider in ebay serpapi; do
	: >"$auth_file"
	unset DEVICE_AUDIT_PART_PRICES_PROVIDER pricing_provider
	if [ "$provider" = ebay ]; then DEVICE_AUDIT_PART_PRICES_PROVIDER=ebay; fi
	pricing_key=example:fixture
	. "$tmp/prices"
	grep -qx "DEVICE_AUDIT_PART_PRICES_PROVIDER=$provider" "$auth_file"
done

# Environment DEVICE_AUDIT_PART_PRICES_PROVIDER must survive load "$auth_file" and switch providers cleanly.
env_file=$tmp/missing.env
printf '%s\n' DEVICE_AUDIT_PART_PRICES_PROVIDER=firecrawl DEVICE_AUDIT_PART_PRICES_API_KEY=old-fc DEVICE_AUDIT_PART_PRICES_FALLBACK_PROVIDER=ebay DEVICE_AUDIT_PART_PRICES_FALLBACK_API_KEY=backup:fixture >"$auth_file"
DEVICE_AUDIT_PART_PRICES_PROVIDER=serpapi
DEVICE_AUDIT_PART_PRICES_API_KEY=new-serp
. "$tmp/load_env"
[ "$pricing_provider" = serpapi ] || bad "env provider was not preserved before load"
[ "$DEVICE_AUDIT_PART_PRICES_PROVIDER" = firecrawl ] || bad "load did not read saved provider"
. "$tmp/prices"
[ "$DEVICE_AUDIT_PART_PRICES_PROVIDER" = serpapi ] || bad "env provider did not override saved provider"
grep -qx DEVICE_AUDIT_PART_PRICES_PROVIDER=serpapi "$auth_file" || bad "saved provider not updated"
grep -qx DEVICE_AUDIT_PART_PRICES_API_KEY=new-serp "$auth_file" || bad "saved key not updated"
grep -qx DEVICE_AUDIT_PART_PRICES_FALLBACK_PROVIDER=ebay "$auth_file" || bad "fallback provider dropped"

# Switching providers without supplying a new key must fail instead of reusing the old provider's key.
DEVICE_AUDIT_PART_PRICES_PROVIDER=ebay
unset DEVICE_AUDIT_PART_PRICES_API_KEY
if (. "$tmp/load_env"; . "$tmp/prices") 2>"$tmp/error"; then
	bad "accepted switching provider without a new key"
else
	grep -q 'fix: .*DEVICE_AUDIT_PART_PRICES_PROVIDER=ebay sh infra/deploy/setup.sh --part-prices' "$tmp/error" || bad "missing exact rerun fix when switching provider"
fi
grep -qx DEVICE_AUDIT_PART_PRICES_PROVIDER=serpapi "$auth_file" || bad "failed switch altered auth_file"

# An older auth file has a key but no provider line, so the key is SerpApi's;
# a provider from the environment must not adopt it.
printf '%s\n' DEVICE_AUDIT_PART_PRICES_API_KEY=old-serp >"$auth_file"
DEVICE_AUDIT_PART_PRICES_PROVIDER=ebay
unset DEVICE_AUDIT_PART_PRICES_API_KEY
if (. "$tmp/load_env"; . "$tmp/prices") 2>"$tmp/error"; then
	bad "kept a SerpApi key from an auth file without a provider line for ebay"
else
	grep -q 'fix: .*DEVICE_AUDIT_PART_PRICES_PROVIDER=ebay sh infra/deploy/setup.sh --part-prices' "$tmp/error" || bad "missing rerun fix for an old auth file"
fi

# An invalid provider fails with the valid list and rerun command.
DEVICE_AUDIT_PART_PRICES_PROVIDER=bogus
DEVICE_AUDIT_PART_PRICES_API_KEY=some-key
if (. "$tmp/load_env"; . "$tmp/prices") 2>"$tmp/error"; then
	bad "accepted invalid part-price provider"
else
	grep -q 'fix: .*serpapi, firecrawl or ebay' "$tmp/error" || bad "invalid provider fix missing valid list"
fi
unset DEVICE_AUDIT_PART_PRICES_PROVIDER DEVICE_AUDIT_PART_PRICES_API_KEY pricing_provider pricing_key

# Scheduled pricing starts only with a named budget and market, keeps the
# other saved value when one changes, survives a plain rerun and can be
# turned off. Every refusal names the rerun command.
schedule() {
	(
		DEVICE_AUDIT_PART_PRICES_PROVIDER=${4:-serpapi}
		unset DEVICE_AUDIT_PART_PRICES_API_KEY DEVICE_AUDIT_PART_PRICES_FALLBACK_PROVIDER DEVICE_AUDIT_PART_PRICES_FALLBACK_API_KEY
		DEVICE_AUDIT_PART_PRICES_API_KEY=${5:-}
		[ -z "${1:-}" ] || DEVICE_AUDIT_PART_PRICES_SCHEDULE_DAILY_BUDGET=$1
		[ -z "${2:-}" ] || DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET=$2
		[ -z "${3:-}" ] || DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED=$3
		. "$tmp/load_env"
		. "$tmp/prices"
	) >"$tmp/out" 2>"$tmp/error"
}
unset DEVICE_AUDIT_PART_PRICES_SCHEDULE_DAILY_BUDGET DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED
printf '%s\n' DEVICE_AUDIT_PART_PRICES_ENABLED=true DEVICE_AUDIT_PART_PRICES_PROVIDER=serpapi DEVICE_AUDIT_PART_PRICES_API_KEY=serp-key >"$auth_file"
schedule || bad "plain --part-prices failed: $(cat "$tmp/error")"
grep -q 'DEVICE_AUDIT_PART_PRICES_SCHEDULE_DAILY_BUDGET=<1-200>' "$tmp/out" || bad "no hint for scheduled pricing"
grep -q SCHEDULE "$auth_file" && bad "schedule turned on without consent"
schedule 50 US || bad "schedule opt-in failed: $(cat "$tmp/error")"
grep -qx DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED=true "$auth_file" && grep -qx DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET=US "$auth_file" &&
	grep -qx DEVICE_AUDIT_PART_PRICES_SCHEDULE_DAILY_BUDGET=50 "$auth_file" || bad "schedule not saved"
grep -qx DEVICE_AUDIT_PART_PRICES_API_KEY=serp-key "$auth_file" || bad "schedule dropped the saved key"
schedule '' GB || bad "market change failed: $(cat "$tmp/error")"
grep -qx DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET=GB "$auth_file" && grep -qx DEVICE_AUDIT_PART_PRICES_SCHEDULE_DAILY_BUDGET=50 "$auth_file" || bad "market change lost the saved budget"
[ "$(grep -c '^DEVICE_AUDIT_PART_PRICES_SCHEDULE_' "$auth_file")" = 3 ] || bad "duplicate schedule lines"
schedule || bad "plain rerun failed with a saved schedule"
grep -q 'keeping the saved serpapi part-price key' "$tmp/out" || bad "rerun did not say it kept the saved key"
grep -qx DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED=true "$auth_file" || bad "plain rerun dropped the schedule"
grep -q 'DAILY_BUDGET=<1-200>' "$tmp/out" && bad "hint shown although a schedule is on"
(. "$tmp/functions"; load "$auth_file") || bad "saved schedule does not load"
if schedule 500 US; then bad "accepted a budget above 200"; else grep -q 'fix: .*DAILY_BUDGET=<1-200>' "$tmp/error" || bad "budget refusal without fix"; fi
if schedule 10 XX; then bad "accepted an unknown market"; else grep -q 'fix: .*MARKET=<IN|US|GB|DE>' "$tmp/error" || bad "market refusal without fix"; fi
schedule '' '' false || bad "turning off failed: $(cat "$tmp/error")"
grep -qx DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED=false "$auth_file" && ! grep -q '^DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET=' "$auth_file" || bad "schedule not turned off"
printf '%s\n' DEVICE_AUDIT_PART_PRICES_ENABLED=true DEVICE_AUDIT_PART_PRICES_PROVIDER=serpapi DEVICE_AUDIT_PART_PRICES_API_KEY=serp-key >"$auth_file"
if schedule 10; then bad "accepted a budget without a market"; else grep -q 'needs a market' "$tmp/error" || bad "missing-market refusal unclear"; fi
schedule 10 IN || bad "SerpApi IN schedule failed"
cp "$auth_file" "$tmp/before"
if schedule '' '' '' ebay id:fixture; then bad "switched to eBay with saved IN"; fi
cmp "$auth_file" "$tmp/before" || bad "failed switch changed saved provider"
# eBay alone has no IN marketplace; the controller would refuse to start.
printf '%s\n' DEVICE_AUDIT_PART_PRICES_ENABLED=true DEVICE_AUDIT_PART_PRICES_PROVIDER=ebay DEVICE_AUDIT_PART_PRICES_API_KEY=ebay:fixture >"$auth_file"
cp "$auth_file" "$tmp/before"
if schedule 10 US typo ebay; then bad "invalid enable flag accepted"; fi
if schedule 10 US true ebay invalid; then bad "invalid eBay key accepted"; fi
if schedule 10 IN '' ebay; then bad "accepted IN for eBay"; else grep -q 'fix: .*SCHEDULE_MARKET=US' "$tmp/error" || bad "eBay IN refusal without fix"; fi
cmp "$auth_file" "$tmp/before" || bad "failed schedule changed auth file"
schedule 10 US '' ebay || bad "eBay US schedule failed: $(cat "$tmp/error")"
echo DEVICE_AUDIT_PART_PRICES_FALLBACK_PROVIDER=serpapi >>"$auth_file"
if schedule 10 IN true ebay; then bad "accepted missing fallback key"; fi
echo DEVICE_AUDIT_PART_PRICES_FALLBACK_API_KEY=fixture >>"$auth_file"
schedule '' IN '' ebay || bad "eBay with a SerpApi fallback refused IN: $(cat "$tmp/error")"

# start_stack retries once when a port is still held, then names the port.
home=$tmp/home
mkdir -p "$home"
controller_port=443
sleep() { :; }
held='Error response from daemon: failed to bind host port 0.0.0.0:18443/tcp: address already in use'
echo 1 >"$tmp/ups"
compose() { n=$(cat "$tmp/ups"); echo $((n + 1)) >"$tmp/ups"; [ "$n" -ge 2 ] || { echo "$held"; return 1; }; }
(start_stack) >"$tmp/out" 2>&1 || bad "start_stack did not retry a held port"
grep -q 'port 18443 is still held' "$tmp/out" || bad "retry did not name the port"
[ ! -e "$home/compose-up.log" ] || bad "start_stack kept the log after success"
compose() { echo "$held"; return 1; }
if (start_stack) >"$tmp/out" 2>&1; then bad "start_stack accepted a busy port"; fi
grep -q "setup stopped: port 18443 is in use" "$tmp/out" || bad "busy port not named"
grep -q "fix: .*ss -ltnp 'sport = :18443'" "$tmp/out" || bad "busy port fix missing"
compose() { echo 'Bind for 0.0.0.0:443 failed: port is already allocated'; return 1; }
(start_stack) >"$tmp/out" 2>&1 && bad "start_stack accepted an allocated port"
grep -q "setup stopped: port 443 is in use" "$tmp/out" || bad "allocated port not named"
echo 1 >"$tmp/ups"
compose() { n=$(cat "$tmp/ups"); echo $((n + 1)) >"$tmp/ups"; echo 'failed to solve: no space left on device'; return 1; }
(start_stack) >"$tmp/out" 2>&1 && bad "start_stack accepted a build failure"
[ "$(cat "$tmp/ups")" = 2 ] || bad "start_stack retried a non-port failure"
grep -q 'fix: check disk space' "$tmp/out" || bad "build failure fix missing"

# Docker install fixes name a package the distribution has.
printf 'ID=ubuntu\nVERSION_ID="24.04"\n' >"$tmp/os-ubuntu"
printf 'ID=linuxmint\nID_LIKE="ubuntu debian"\n' >"$tmp/os-mint"
printf 'ID=fedora\n' >"$tmp/os-fedora"
docker_install_fix "$tmp/os-ubuntu" | grep -q 'apt-get install -y docker.io docker-compose-v2' || bad "Ubuntu Docker fix"
docker_install_fix "$tmp/os-mint" | grep -q 'docker-compose-v2' || bad "Ubuntu-like Docker fix"
docker_install_fix "$tmp/os-fedora" | grep -q 'docs.docker.com/engine/install' || bad "generic Docker fix"
docker_install_fix "$tmp/os-fedora" | grep -q 'docker-compose-plugin' && bad "Docker fix names a repository-only package"

# wait_ready gives up after two minutes of clock time, and a failing relay
# check names the firewall rule for this host's own address.
ready_case() (
	home=$tmp project=p public_origin=https://audit.example.org DEVICE_AUDIT_HOST=audit.example.org
	controller_port=443 relay_port=8444 DEVICE_AUDIT_RELAY_IPV4=203.0.113.7
	# $(date) runs in a subshell, so the stub clock lives in a file.
	echo 1000 >"$tmp/clock"
	date() { now=$(($(cat "$tmp/clock") + 30)); echo "$now" >"$tmp/clock"; echo "$now"; }
	sleep() { :; }
	curl() {
		while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
		printf '%s\n' "$ready_body" >"$out"
		printf '%s' "$ready_code"
	}
	wait_ready --cacert ca.pem
)
ready_code=503 ready_body='{"dependencies":{"database":"ok","relay":"failing"},"status":"not_ready"}'
if ready_case >"$tmp/out" 2>&1; then bad "wait_ready accepted a failing relay"; fi
grep -q 'cannot reach its relay at 203.0.113.7:8444' "$tmp/out" && grep -q "fix: allow TCP 8444 .*own address 203.0.113.7" "$tmp/out" || bad "relay failure without firewall fix: $(cat "$tmp/out")"
ready_body='{"dependencies":{"database":"failing","relay":"ok"},"status":"not_ready"}'
if ready_case >"$tmp/out" 2>&1; then bad "wait_ready accepted a failing database"; fi
grep -q 'did not become ready within two minutes' "$tmp/out" || bad "generic readiness failure missing"
ready_code=200 ready_body='{"status":"ready"}'
ready_case >"$tmp/out" 2>&1 || bad "wait_ready refused a ready controller: $(cat "$tmp/out")"
[ ! -e "$tmp/readyz.json" ] || bad "wait_ready kept its readiness file"
# Compose passes this path to the controller, so only the generated file is valid.
valid DEVICE_AUDIT_NOTIFICATIONS_TOKEN_FILE /secrets/notifications.token || bad "notifications token path refused"
valid DEVICE_AUDIT_NOTIFICATIONS_TOKEN_FILE /config/relay-admission.json && bad "accepted another file as the notifications token"
# Only a clean checkout of a release tag counts as that release.
valid DEVICE_AUDIT_IMAGE_REPO ghcr.io/i-got-this-faa/device-audit- && valid DEVICE_AUDIT_IMAGE_REPO device-audit/ || bad "image registry refused"
valid DEVICE_AUDIT_IMAGE_REPO registry.example/device-audit- && bad "accepted another registry"
(
	export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
	repo=$tmp/repo
	g() { git -C "$repo" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false -c tag.gpgsign=false "$@" >/dev/null; }
	git init -q "$repo"
	echo a >"$repo/file"
	g add file
	g commit -q -m one
	[ -z "$(release_tag)" ] || bad "an untagged commit is a release"
	g tag nightly
	[ -z "$(release_tag)" ] || bad "a non-release tag is a release"
	g tag -a v9.8.7 -m v9.8.7
	[ "$(release_tag)" = v9.8.7 ] || bad "release tag not found: '$(release_tag)'"
	echo b >"$repo/file"
	[ -z "$(release_tag)" ] || bad "a changed checkout is a release"
	exit "$failed"
) || failed=1

# Only images signed for the tag's commit are used, by the verified digest,
# whatever a local image of that name holds; a refused image says why.
digest=sha256:$(printf '%064d' 7)
images_case() (
	repo=$tmp
	git() { [ -z "$no_commit" ] && echo c0ffee; }
	docker() {
		echo "$*" >>"$tmp/docker"
		case $1 in
		run)
			signed=
			for arg; do case $arg in commit=c0ffee) signed=1 ;; esac; done
			[ -n "$signed" ] && [ -z "$unsigned" ] && echo "[{\"critical\":{\"image\":{\"docker-manifest-digest\":\"$digest\"}},\"optional\":{\"commit\":\"c0ffee\"}}]" ||
				echo 'error during command execution: no signatures found' >&2
			[ -z "$unsigned" ] ;;
		pull) [ -z "$pull_error" ] || { echo "$pull_error" >&2; return 1; } ;;
		esac
	}
	pull_release_images v9.8.7
)
: >"$tmp/docker"
no_commit= unsigned= pull_error= images_case || bad "signed images refused"
[ "$(grep -c '^run --rm ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:[0-9a-f]\{64\} verify .*release\\\.yml.* -a commit=c0ffee ghcr.io/i-got-this-faa/device-audit-[a-z]*:v9.8.7$' "$tmp/docker")" -eq 4 ] &&
	grep -qx "pull -q ghcr.io/i-got-this-faa/device-audit-backup@$digest" "$tmp/docker" &&
	grep -qx "tag ghcr.io/i-got-this-faa/device-audit-backup@$digest ghcr.io/i-got-this-faa/device-audit-backup:v9.8.7" "$tmp/docker" &&
	! grep -q '^image\|^pull .*:v9.8.7' "$tmp/docker" || bad "release images not verified by digest: $(cat "$tmp/docker")"
: >"$tmp/docker"
reason=$(no_commit= unsigned=1 pull_error= images_case) && bad "an unsigned image was used"
[ "$reason" = 'the controller image has no release signature for commit c0ffee: no signatures found' ] || bad "unsigned image reason: '$reason'"
! grep -q '^pull\|^tag' "$tmp/docker" || bad "an unsigned image was downloaded: $(cat "$tmp/docker")"
: >"$tmp/docker"
reason=$(no_commit= unsigned= pull_error='Error response from daemon: manifest unknown' images_case) && bad "a failed download succeeded"
[ "$reason" = 'Error response from daemon: manifest unknown' ] || bad "download failure reason: '$reason'"
[ "$(grep -c '^pull' "$tmp/docker")" -eq 1 ] || bad "kept downloading after a failure"
reason=$(no_commit=1 images_case) && bad "a tag without a commit was used"
[ "$reason" = 'the v9.8.7 tag has no commit here' ] || bad "missing commit reason: '$reason'"
[ ! -e "$home/pull.log" ] || bad "pull log kept"

# The Images step records the images Compose and bootstrap.sh run.
step_case() (
	repo=$tmp/repo
	env_file=$tmp/images.env
	release_tag() { echo "$tag_here"; }
	uname() { echo "${arch:-x86_64}"; }
	pull_release_images() { [ -z "$pull_error" ] || { echo "$pull_error"; return 1; }; }
	. "$tmp/images"
	echo "flag=$build_flag"
)
printf 'DEVICE_AUDIT_PROJECT=p\nDEVICE_AUDIT_IMAGE_TAG=mine\n' >"$tmp/images.env"
unset DEVICE_AUDIT_IMAGE_REPO DEVICE_AUDIT_IMAGE_TAG
build_images=0 tag_here=v9.8.7 pull_error= requested_image_tag=
DEVICE_AUDIT_IMAGE_TAG=mine step_case >"$tmp/out" || bad "release step failed"
grep -qx 'DEVICE_AUDIT_IMAGE_REPO=ghcr.io/i-got-this-faa/device-audit-' "$tmp/images.env" && grep -qx DEVICE_AUDIT_IMAGE_TAG=v9.8.7 "$tmp/images.env" &&
	grep -qx DEVICE_AUDIT_PROJECT=p "$tmp/images.env" && grep -qx 'flag=' "$tmp/out" && grep -q 'using the v9.8.7 release images' "$tmp/out" || bad "release images not recorded: $(cat "$tmp/out" "$tmp/images.env")"
[ "$(grep -c '^DEVICE_AUDIT_IMAGE_' "$tmp/images.env")" = 2 ] || bad "image lines repeated"
# The next run cannot download: it builds under a build tag, not the release's.
pull_error='Error response from daemon: manifest unknown'
DEVICE_AUDIT_IMAGE_REPO=ghcr.io/i-got-this-faa/device-audit- DEVICE_AUDIT_IMAGE_TAG=v9.8.7 step_case >"$tmp/out" || bad "fallback step failed"
grep -qx DEVICE_AUDIT_IMAGE_REPO=device-audit/ "$tmp/images.env" && grep -qx DEVICE_AUDIT_IMAGE_TAG=local "$tmp/images.env" && grep -qx 'flag=--build' "$tmp/out" &&
	grep -q 'could not download the v9.8.7 release images (Error response from daemon: manifest unknown), so setup is building' "$tmp/out" || bad "download failure did not build: $(cat "$tmp/out" "$tmp/images.env")"
arch=aarch64 pull_error= DEVICE_AUDIT_IMAGE_TAG=mine step_case >"$tmp/out"
grep -q 'x86-64 only' "$tmp/out" && grep -qx DEVICE_AUDIT_IMAGE_TAG=mine "$tmp/images.env" || bad "arm host did not build: $(cat "$tmp/out")"
# A build tag from the environment wins over the recorded release tag.
requested_image_tag=second DEVICE_AUDIT_IMAGE_REPO=ghcr.io/i-got-this-faa/device-audit- DEVICE_AUDIT_IMAGE_TAG=v9.8.7 build_images=1 step_case >/dev/null
grep -qx DEVICE_AUDIT_IMAGE_TAG=second "$tmp/images.env" || bad "requested build tag ignored: $(cat "$tmp/images.env")"
build_images=1 step_case >"$tmp/out"
grep -q -- '--build-images' "$tmp/out" && grep -qx 'flag=--build' "$tmp/out" || bad "--build-images did not build"
build_images=0 tag_here= step_case >"$tmp/out"
grep -q 'not a release tag' "$tmp/out" || bad "untagged checkout not explained"
exit "$failed"
