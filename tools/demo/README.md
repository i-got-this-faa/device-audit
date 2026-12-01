# Demo deployment

Runs the real controller, PostgreSQL and DERP relay from
[`infra/deploy`](../../infra/deploy) on one Linux host. A few demo endpoints run
the real `endpoint-agent` to keep reporting. It is a demo, not a release
qualification:

- **Synthetic telemetry.** Demo endpoints send synthetic telemetry with
  `source: "fixture"`, and the console shows a "Fixture source" badge. The
  agent's real code runs for enrollment, Ed25519 evidence signatures, sequence
  numbers, mesh delivery through the relay, signed acknowledgements, replay
  rejection and revocation. A Windows endpoint running the service reports
  measured telemetry instead.
- **No model-backed health.** No model has passed the ML05 gate, so health
  shows `unknown`.
- **No anchoring.** Audit anchoring is off. Audit manifests are still signed
  and verifiable off-chain.
- **Private CA.** The certificates come from a private CA that lasts 30 days,
  issued for one LAN address.

## Start

You need Docker with Compose, `openssl` and the nix dev shell (`nix develop`).

1. Build the agent and the fleet runner:
   `go build -o bin/ ./apps/endpoint-agent ./tools/demo/simfleet`.
2. Write the console sign-in settings to a private file. The
   [deployment guide](../../docs/operations/deployment.md) lists the variables.
   Then start the stack:

   ```sh
   DEMO_HOST=localhost DEMO_AUTH_ENV=<sign-in env file> sh tools/demo/up.sh
   ```

   Use `localhost` when the console and the demo endpoints run on this host.
   Use a LAN IPv4 address only if it stays fixed: the certificate, the origin
   and the GitHub callback URL are all tied to it.
   Keys, certificates and state go to `~/.local/share/device-audit-demo`
   (`DEMO_DIR`), outside the repository. A rerun reuses them.
3. Open `https://<host>/console`. Trust `ca.pem` from the demo directory, or
   accept the browser warning, and sign in.
4. On **Devices**, enter a device ID and choose **Issue enrollment token**.
   Issuing a token needs a sign-in from the last five minutes. Then enroll it:

   ```sh
   sh tools/demo/fleet.sh enroll lab-laptop-01   # paste the credential JSON
   ```

5. Keep every enrolled endpoint reporting (every 30 s by default; set
   `DEMO_INTERVAL` to change it):

   ```sh
   sh tools/demo/fleet.sh run
   ```

   Endpoints enrolled while the runner is up start reporting in the next round.

## Stop

`sh tools/demo/down.sh` stops the containers and keeps the data.
`sh tools/demo/down.sh --purge` also deletes the database volume and the demo
directory.

## Network notes

The controller reaches the relay by its name over the private Compose network.
LAN endpoints get `endpoint-region.json`, which carries the host address. A
Windows endpoint on the LAN needs TCP 443 and the relay port (8444 by default)
open on the host's firewall.
