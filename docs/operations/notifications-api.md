# Notification API polling guide

The controller exposes a pull-based alert event stream at `GET /v1/notifications`
so external monitoring scripts, ticketing tools, or incident pipelines can read
alert transitions without outbound push delivery (email, Slack, or webhooks are
out of scope).

## Configuration

`infra/deploy/setup.sh` turns the API on. It creates the token once in
`secrets/notifications.token` under the state directory and prints the path.
Copy the token to the polling host over a secure channel. To replace it,
delete the file and rerun setup. A deployment set up before this release gets
the token on its next setup run.

For a controller you start yourself, generate a random token of at least 24
bytes in a file readable only by the controller user:

```sh
umask 077
openssl rand -hex 24 > /etc/device-audit/notifications.token
```

Start the controller with `--notifications-token-file /etc/device-audit/notifications.token`.
When the flag is unset, `GET /v1/notifications` is not registered and returns
`404`. Verify the configuration before startup with:

```sh
controller --check-config --notifications-token-file /etc/device-audit/notifications.token
```

Optional evaluator tuning flags:

- `--alert-silent-after` (default `24h`): how long an enrolled, non-revoked
  device may go without reporting telemetry before `device_silent` opens.
- `--alert-eval-interval` (default `1m`): how often the background evaluator
  runs.

## Event stream and cursor contract

`GET /v1/notifications?after=<cursor>&limit=<1..100>` returns `device-audit.notifications.v1`:

- `events`: ordered list of `opened`, `acknowledged`, and `resolved` events.
- `cursor`: opaque monotonic cursor of the last returned event (or the caller's
  `after` cursor when `events` is empty). Persist `cursor` only after
  processing `events` and pass it as `after` on the next poll.
- `has_more`: `true` when additional events are immediately available without
  waiting for the next poll interval.

Event IDs are assigned under a per-deployment commit lock, so concurrent
controller transactions always commit in strict cursor order. A poller that
persists `cursor` misses no late commits and sees no duplicate events.

Alert kinds:

- `device_silent`: enrolled, non-revoked device silent past `--alert-silent-after`.
- `device_never_reported`: enrolled, non-revoked device with no telemetry more
  than 1 hour after enrollment.
- `component_critical` and `component_degraded`: graded from stored evidence by
  `condition-rules.v1`.
- `hardware_changed`: non-initial part `replaced` or `removed` change (component
  ID and kind only, never serials); remains open until acknowledged, then
  resolves on the next evaluator pass.
- `controller_ops`: operational health signals from `OpsThresholds`, and a
  paused agent rollout (component `agent_updates`).

Privacy boundary: responses never include hardware serial numbers, raw evidence
contents, or user identities (for example, `acknowledged_by` is omitted).

## Polling examples

Always read the bearer token from a file with restricted permissions (`0600`)
and never place the token on a command line (where process listings such as
`ps` expose arguments).

### POSIX shell with `curl --config -`

Passing the header through `curl`'s stdin config keeps the token out of `curl`'s
argument vector:

```sh
#!/bin/sh
set -eu

BASE_URL="https://audit.example.org"
TOKEN_FILE="/etc/device-audit/notifications.token"
CURSOR_FILE="/var/lib/device-audit-poller/cursor"

cursor=""
if [ -f "$CURSOR_FILE" ]; then
  cursor=$(cat "$CURSOR_FILE")
fi

url="${BASE_URL}/v1/notifications?limit=100"
if [ -n "$cursor" ]; then
  url="${url}&after=${cursor}"
fi

response=$(
  {
    printf 'url = "%s"\n' "$url"
    printf 'header = "Accept: application/json"\n'
    printf 'header = "Authorization: Bearer %s"\n' "$(tr -d '\r\n' < "$TOKEN_FILE")"
  } | curl --silent --show-error --fail --config -
)

printf '%s\n' "$response" | jq -c '.events[]'

next_cursor=$(printf '%s\n' "$response" | jq -r '.cursor')
if [ -n "$next_cursor" ]; then
  tmp="${CURSOR_FILE}.tmp"
  printf '%s' "$next_cursor" > "$tmp"
  mv "$tmp" "$CURSOR_FILE"
fi
```

### Python

```python
from pathlib import Path
import json
import urllib.parse
import urllib.request

BASE_URL = "https://audit.example.org"
TOKEN_PATH = Path("/etc/device-audit/notifications.token")
CURSOR_PATH = Path("/var/lib/device-audit-poller/cursor")

token = TOKEN_PATH.read_text(encoding="utf-8").strip()
cursor = CURSOR_PATH.read_text(encoding="utf-8").strip() if CURSOR_PATH.exists() else ""

params = {"limit": "100"}
if cursor:
    params["after"] = cursor
url = f"{BASE_URL}/v1/notifications?{urllib.parse.urlencode(params)}"

req = urllib.request.Request(
    url,
    headers={"Accept": "application/json", "Authorization": f"Bearer {token}"},
)
with urllib.request.urlopen(req, timeout=10) as resp:
    page = json.load(resp)

for event in page["events"]:
    print(json.dumps(event))

if page["cursor"]:
    tmp = CURSOR_PATH.with_suffix(".tmp")
    tmp.write_text(page["cursor"], encoding="utf-8")
    tmp.replace(CURSOR_PATH)
```
