#!/bin/sh
# Stop the demo deployment. Add --purge to also delete its database volume and
# $DEMO_DIR (keys, certificates and enrolled demo endpoints).
set -eu
repo=$(cd "$(dirname "$0")/../.." && pwd)
demo=${DEMO_DIR:-$HOME/.local/share/device-audit-demo}
# Signal only a live demofleet process. A reused pid must not be killed.
if [ -f "$demo/refresh.pid" ]; then
	pid=$(tr -cd '0-9' <"$demo/refresh.pid")
	cmd=$(ps -p "$pid" -o args= 2>/dev/null || true)
	case $cmd in
	*bin/demofleet*) kill "$pid" 2>/dev/null || true ;;
	esac
	rm -f "$demo/refresh.pid"
fi
# The project name up.sh recorded, never the default device-audit project.
project=$(cat "$demo/project" 2>/dev/null || echo device-audit-demo)
mode=${1:-}
if [ -f "$demo/.initialized" ]; then
	# Containers may be running. Teardown must succeed before any state goes.
	for f in .env auth.env; do
		[ -f "$demo/$f" ] || { echo "cannot stop the demo: $demo/$f is missing; restore it and retry" >&2; exit 1; }
	done
	args=down
	[ "$mode" = "--purge" ] && args="down -v"
	# shellcheck disable=SC2086
	docker compose -p "$project" -f "$repo/infra/deploy/compose.yaml" --env-file "$demo/.env" --env-file "$demo/auth.env" $args
fi
# An unfinished initialization never started Compose, so there is nothing to
# stop; --purge only removes its files.
if [ "$mode" = "--purge" ]; then
	rm -rf "$demo"
fi
