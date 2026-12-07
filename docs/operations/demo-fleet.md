# 40-node demo fleet

`make demo-fleet` starts the [v1.0.1](https://github.com/i-got-this-faa/device-audit/releases/tag/v1.0.1) controller, DERP relay and console on this host, then enrolls 40 simulated endpoints. The console fleet dashboard reads them from the controller database.

This is a demo dataset. Every hostname starts with `demo-`, every machine id starts with `demo-mid-`, and every sample is signed fixture telemetry (`source: "fixture"`). The console shows a Fixture badge. Nothing in the catalog is a physical-device measurement, a qualification receipt, or a release approval.

## Command

Docker with Compose, `curl`, `openssl`, Python 3 and Go 1.27 are required. From the repository root:

```sh
make demo-fleet
```

That is `sh tools/demo/demo-fleet.sh`. `DEMO_HOST` defaults to `localhost`. State is kept in `~/.local/share/device-audit-demo-fleet` (`DEMO_DIR`), and Compose uses project `device-audit-demo-fleet`. That is separate from the manual demo in `~/.local/share/device-audit-demo`. A directory that already belongs to another Compose project is refused. A second run of this same directory is reused.

What it uses:

- Controller, relay and console images `ghcr.io/i-got-this-faa/device-audit-{controller,relay,console}:v1.0.1`, tagged for Compose as `device-audit/*:local`. If a pull fails, that image is built from this checkout.
- The published `device-audit-endpoint-agent-v1.0.1-linux-amd64` binary on amd64. Other architectures build `apps/endpoint-agent` from this checkout.
- The catalog [`tools/demo/fleet-seed/nodes.json`](../../tools/demo/fleet-seed/nodes.json). `tools/demo/demofleet` loads it, asks the controller for a one-use enrollment credential per device, and runs the endpoint agent to enroll, sign and deliver history over the relay.

A second run reuses the deployment and skips devices that already have a `demo-fleet-seeded` marker. Stop and reset with the same directory the script prints, for example `DEMO_DIR=~/.local/share/device-audit-demo-fleet sh tools/demo/down.sh`. Adding `--purge` also deletes that directory.

## What the dashboard shows

The catalog is 40 nodes: 21 healthy, 9 degraded, 5 critical, 1 unknown and 4 not reported. Freshness is 31 current, 4 stale, 2 offline and 3 enrolled with no sample. The 37 nodes that report send eight fixture samples spread across the last 23 hours, so a device history page has a scan trail. Each node also gets one inventory record through `PUT /console/api/devices/{id}/inventory`, sourced as `demo:fixture-catalog`, so the device page can show the simulated hostname, machine id, OS and parts. That record is an administrator entry, not signed endpoint evidence. Groups are `demo:laptops`, `demo:desktops`, `demo:servers` and `demo:field`.

Current samples are only "current" for three minutes, and stale samples become offline after about seven more. After the seed, `demofleet --refresh 50s` keeps sending one fixture sample per current or stale node so that mix stays put. The command leaves that process running and records its pid in `DEMO_DIR/refresh.pid`. `sh tools/demo/down.sh` stops it. Offline nodes and the three nodes with no sample are not refreshed.

The dashboard roster lists the worst 12 devices. The enrolled count on that page is the full 40. **Devices** lists every node.

## Opening the console

The script writes `~/.local/share/device-audit-demo-fleet/session.env` with a local admin session (`demo-operator`). That session is inserted into the console tables so the seed can issue enrollment credentials. It is not a GitHub sign-in, and `demo-operator` is not a GitHub account. The controller still requires the issuer value `https://github.com`, which is why the row uses that issuer string.

Trust `ca.pem` from the demo directory, or accept the browser warning, then open `https://localhost/console`. The session cookie is `__Host-device-audit-session`. Its value is the `cookie=` line in `session.env`. A real GitHub OAuth app still works if you pass `DEMO_AUTH_ENV` to `tools/demo/up.sh` separately; the placeholder values written for this fleet do not complete a GitHub login.

`sh tools/demo/fleet.sh run` reports every enrolled endpoint, including the ones the catalog leaves stale, offline, or without a sample. That reporter is separate from this catalog. Build it in the checkout first:

```sh
go build -o bin/ ./apps/endpoint-agent ./tools/demo/simfleet
```

Stop the refresher before starting it, and only if that pid is still `demofleet`. The two loops both deliver samples if they run together.

```sh
pid=$(cat ~/.local/share/device-audit-demo-fleet/refresh.pid 2>/dev/null || true)
case $(ps -p "$pid" -o args= 2>/dev/null) in *bin/demofleet*) kill "$pid" ;; esac
```
