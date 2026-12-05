#!/usr/bin/env bash
set -euo pipefail

bun=${DASHBOARD_BUN:-bun}
app_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/dashboard" && pwd)
log=$(mktemp)
port=$("$bun" -e 'const listener = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } }); console.log(listener.port); listener.stop(true);')
HOSTNAME=127.0.0.1 PORT="$port" NEXT_TELEMETRY_DISABLED=1 "$bun" "$app_dir/.next/standalone/server.js" > "$log" 2>&1 &
ui_pid=$!
cleanup() {
  kill "$ui_pid" 2>/dev/null || true
  wait "$ui_pid" 2>/dev/null || true
  rm -f "$log"
}
trap cleanup EXIT

origin="http://127.0.0.1:$port"
for ((attempt = 0; attempt < 100; attempt++)); do
  if curl -fsS -o /dev/null "$origin/console/sign-in" 2>/dev/null; then
    DEVICE_AUDIT_CONSOLE_UI_ORIGIN="$origin" "$@"
    exit
  fi
  if ! kill -0 "$ui_pid" 2>/dev/null; then break; fi
  sleep 0.2
done
cat "$log" >&2
exit 1
