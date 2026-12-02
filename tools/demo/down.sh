#!/bin/sh
# Stop the demo deployment. Add --purge to also delete its database volume and
# $DEMO_DIR (keys, certificates and enrolled demo endpoints).
set -eu
repo=$(cd "$(dirname "$0")/../.." && pwd)
demo=${DEMO_DIR:-$HOME/.local/share/device-audit-demo}
# The project name up.sh recorded, never the default device-audit project.
project=$(cat "$demo/project" 2>/dev/null || echo device-audit-demo)
mode=${1:-}
compose() {
	if [ -f "$demo/.env" ] && [ -f "$demo/auth.env" ]; then
		docker compose -p "$project" -f "$repo/infra/deploy/compose.yaml" --env-file "$demo/.env" --env-file "$demo/auth.env" "$@"
	else
		# An unfinished initialization has no running stack to stop.
		return 0
	fi
}
if [ "$mode" = "--purge" ]; then
	compose down -v
	rm -rf "$demo"
else
	compose down
fi
