#!/bin/sh
# Stop the demo deployment. Add --purge to also delete its database volume and
# $DEMO_DIR (keys, certificates and enrolled demo endpoints).
set -eu
repo=$(cd "$(dirname "$0")/../.." && pwd)
demo=${DEMO_DIR:-$HOME/.local/share/device-audit-demo}
if [ "${1:-}" = "--purge" ]; then
	docker compose -f "$repo/infra/deploy/compose.yaml" --env-file "$demo/.env" --env-file "$demo/auth.env" down -v
	rm -rf "$demo"
else
	docker compose -f "$repo/infra/deploy/compose.yaml" --env-file "$demo/.env" --env-file "$demo/auth.env" down
fi
