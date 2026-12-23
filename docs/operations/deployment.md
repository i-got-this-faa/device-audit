# Deploy the controller, database and relay

This guide starts one self-hosted Device Audit deployment on a single Linux
host with Docker Compose: the controller, PostgreSQL and the DERP relay. The
files are in [`infra/deploy`](../../infra/deploy). Evidence for what was and
was not tested is in [the OPS01 validation record](../validation/deployment-56.md).

This is a software package, not a production qualification. It does not
configure Windows endpoints, a signer service, a chain node, DNS or
firewalls, and it contains no secret.

## What it starts

| Service | Image | Network |
| --- | --- | --- |
| `postgres` | `postgres:17`, pinned by digest | Internal `backend` network only. No published port. |
| `controller` | Built from this repository on a digest-pinned Go and distroless base | `backend` and `edge`. Publishes HTTPS on `DEVICE_AUDIT_CONTROLLER_PORT` (default 443). |
| `relay` | Built from this repository on the same pinned base | `edge` only. Publishes DERP on `DEVICE_AUDIT_RELAY_PORT` (default 443). It has no database access and holds no application secret. |

The controller runs the mesh transport with TLS and the deployment ID set. Only
that mode binds beyond loopback, and its public listener omits the fixture
telemetry, evidence and device routes. Device telemetry uses the mesh.

## Set up a host with one command

On a Linux host with Docker, Compose, `openssl` and `curl`, run:

```sh
sh infra/deploy/setup.sh
```

Run it from a clean checkout of a release tag, such as
`git clone --branch vX.Y.Z https://github.com/i-got-this-faa/device-audit`, and
setup downloads that release's controller, console, relay and backup images
from `ghcr.io/i-got-this-faa`. The release workflow builds them from the tag's
commit and signs each one with cosign, keyless, naming that commit. Setup runs
a pinned cosign container to check each signature, the signing workflow and
the commit against your checkout. It then downloads the verified digest, not
the tag, so an image pushed later under the same tag is never run. Any other
checkout, a changed one, or a host that is not x86-64 builds the images on the
host instead, which takes 10 to 20 minutes on a 2-CPU host. Setup also builds
them when a download or signature check fails, and says why. Releases up to
v1.0.3 have no signed images, so setup builds those. To build from your own
checkout anyway, run `sh infra/deploy/setup.sh --build-images`.

The script asks for the controller address and the GitHub organization and
admin team, and shows the exact values to register for the GitHub OAuth app.
It generates everything else: the deployment ID, database password, signing
keys, mesh identity and relay key. It also creates a private CA for the
controller and relay certificates. The root (`ca/ca.pem`, the file endpoints
and browsers trust) signs one issuing CA and its private key is then deleted.
Both carry name constraints for this deployment's names. Some clients ignore
constraints on a trust anchor, but they enforce them on the issuing CA, so a
leaked `ca/issuing.key` can only vouch for this deployment's names and names
below them. The issuing CA is also limited to TLS server certificates; clients
that apply an intermediate CA's key usage, such as Go and Windows, reject code
signing or email certificates it signs. OpenSSL's code-signing check does not
apply that limit. Keep `ca/issuing.key` as private as the controller key.
To use your own controller certificate, set `DEVICE_AUDIT_TLS_CERT_FILE` and
`DEVICE_AUDIT_TLS_KEY_FILE`. The controller and relay default to distinct
ports (443 and 8444).

For a setup-issued controller certificate, trust the public `ca/ca.pem` in
your browser. Setup mounts only this public root from the CA directory into
the controller, read-only. Each installer includes it automatically. Saved
CA certificates are additional roots. The combined limit is 16 KiB after
deduplication. Rerun setup after replacing the root. Setup compares the
fingerprint with the previous run and warns when installers need replacing.
Renewing the controller certificate under the same CA keeps installers valid.

After setup, sign in as an administrator and open **Onboarding**. The first
device checklist folds completed steps away and disappears when every step is
done. Save the HTTPS addresses, confirm mesh delivery is configured, issue an
installer and run it on one Windows or Linux device. If mesh delivery stays
unconfigured while the controller runs with `--transport=mesh`, the controller
log line `mesh delivery for enrollment is not configured` gives the reason. Refresh to check for an endpoint-sourced latest report. Fixture
samples do not count. Issuance includes expired and revoked installers.
Saved addresses and mesh configuration cannot establish reachability from a
device. Test the pilot before distributing installers more widely.

Give each lab or area its own installer and set its **Group**, such as
`crie.lab-1`. Each device that installer enrolls joins that group, so the
fleet, insights and budget views can be read per group. To move devices that
are already enrolled, use **Move to group** on the Devices page. A group move
only changes the group; later hardware reports from the device still update its
inventory.

**Needs action → Recommendations** lists what to replace, repair or watch on
each device. Each action comes from the device's latest battery, drive, memory
and cooling readings and its age. You can filter the list by lab or vendor.
**Plan through** picks a financial year. A battery or drive whose daily wear
trend reaches its critical level before that year ends is planned for
replacement, and the list shows the date it gets there.
The **Budget** card, shown to administrators only because it includes saved
lifecycle costs, totals the planned work by priority, component, lab and
vendor in the chosen currency. A whole replacement or a cooling repair uses the
cost saved in the device's lifecycle inputs. A part uses its stored price from
**Part prices**, which is the retail part only. Work without a price is listed
as unpriced with what to do about it, so the total is then a known subtotal.
Set each device's acquisition year in its inventory so that the plan can count
age. The rules are in
[condition plan v1](../../packages/contracts/condition-plan-v1.md).

Before starting the stack, the script runs the controller's configuration
check. When the check finds a problem, setup stops and prints one fix per
problem. Rerunning resumes from the step that stopped and never overwrites a
key or certificate. Setup reads `.env` and `auth.env` as data, not as shell
commands, and stops on any line it did not write. Pass `--yes` to take every
answer from the environment; the script header lists the variables. Renew the
private-CA controller certificate within its 397-day validity with
`sh infra/deploy/setup.sh --renew-certificate`. Endpoints trust the root, so a
renewal needs no endpoint change. Renewal refuses to replace a certificate
that the setup CA did not issue.

Check a running or hand-made configuration at any time. The check never
listens, migrates or prints a secret:

```sh
docker compose -p device-audit -f infra/deploy/compose.yaml --env-file "$HOME/.local/share/device-audit/.env" \
  --env-file "$HOME/.local/share/device-audit/auth.env" stop controller
docker compose -p device-audit -f infra/deploy/compose.yaml --env-file "$HOME/.local/share/device-audit/.env" \
  --env-file "$HOME/.local/share/device-audit/auth.env" run --rm --no-deps -e DEVICE_AUDIT_CHECK_CONFIG=true controller
```

The controller must be stopped, because the running controller holds the mesh
state lock. Outside Compose, pass `--check-config` with the usual flags.

## Start a new host by hand

1. Install Docker with Compose, `openssl`, and a TLS certificate and key for
   the controller and a second pair for the relay hostname. Register a GitHub
   OAuth app (see [Console sign-in](#console-sign-in)), and choose the model
   publisher key and, only if you enable audit anchoring, the chain descriptor
   ([CHAIN01](../validation/chain-policy-47.md)) yourself. This guide does not
   choose them.
2. Copy `infra/deploy/.env.example` to `infra/deploy/.env` and fill every
   required value. Leave `DEVICE_AUDIT_CHAIN_DESCRIPTOR_FILE` and the
   `DEVICE_AUDIT_CHAIN_*_URL` settings empty unless you enable audit anchoring.
   Compose stops with the variable name when a required one is empty. Use a
   URL-safe database password, such as `openssl rand -hex 24`.
3. Create the three directories named in `.env`, then generate the node-local
   keys and generated configuration. The script refuses to overwrite any file.

   ```sh
   set -a; . infra/deploy/.env; set +a
   sh infra/deploy/bootstrap.sh
   ```

   It creates separate acknowledgement, audit-manifest and diagnostic Ed25519
   keys, the relay key, the controller mesh identity, the relay admission file
   and the DERP region file. Set `DEVICE_AUDIT_RELAY_CERT_NAME` first to pin a
   self-signed or private-CA relay certificate.
   It also creates `DEVICE_AUDIT_JOURNAL_DIR`, the revocation journal directory.
4. Add the files the script does not create.

   | Directory | File |
   | --- | --- |
   | Secrets | `controller.crt`, `controller.key`, `relay.crt`, `relay.key`, `model-publisher.pub` |
   | Config | `chain-descriptor.json` (an enabled descriptor), only with anchoring |

   All files must be readable by `DEVICE_AUDIT_UID`:`DEVICE_AUDIT_GID` (default
   65532). `relay-node.key` and the mesh state must stay private to that user.
5. Start it and read the logs.

   ```sh
   docker compose -f infra/deploy/compose.yaml --env-file infra/deploy/.env up -d --build
   docker compose -f infra/deploy/compose.yaml --env-file infra/deploy/.env logs controller
   ```

## Console sign-in

Operators sign in with GitHub. Active members of one GitHub team are the
console administrators; every other GitHub account is denied.

Open `/console` on the controller origin. The controller image builds the Next
standalone server and the controller proxies `/console`, `/console/*`,
`/_next/*` and `/favicon.ico` to it. A reverse proxy must pass those paths,
`/auth/*`, `/signed-out` and `/console/api/*` to the same controller origin.

1. In the organization's settings, open **Developer settings → OAuth Apps** and
   register an app. Set the callback URL to
   `$DEVICE_AUDIT_PUBLIC_ORIGIN/auth/callback`.
2. Set `DEVICE_AUDIT_GITHUB_CLIENT_ID`, `DEVICE_AUDIT_GITHUB_CLIENT_SECRET`,
   `DEVICE_AUDIT_GITHUB_ORG`, `DEVICE_AUDIT_GITHUB_ADMIN_TEAM` (the team slug)
   and `DEVICE_AUDIT_GITHUB_REDIRECT_URL` (the same callback URL) in `.env`.
3. If the organization restricts OAuth app access, approve the app for the
   organization. Until then GitHub hides team membership from the app and every
   sign-in is denied.

The app asks for `read:user` and `read:org`. The controller uses the PKCE S256
web flow, reads `GET /user` and the team membership at each sign-in, and keys
the session and role binding by the numeric GitHub user ID, not the login.

- **Two-factor authentication.** Sign-in is denied when `GET /user` does not
  report two-factor authentication. Set `DEVICE_AUDIT_GITHUB_REQUIRE_2FA=false`
  to allow it, for example in a demo organization.
- **Removing an administrator.** Remove the account from the team. Its next
  sign-in is denied and revokes its open sessions. A session that is never
  used again ends at the normal idle (15 minutes) or absolute (8 hours) limit.
- **Fresh administrator.** State-changing routes need a sign-in in the last 5
  minutes. GitHub re-authorizes an app it already trusts without a password
  prompt, so "fresh" means a fresh GitHub authorization, not a fresh password
  or second factor.

## Migrations, bootstrap and health

- **Migration.** The controller applies the embedded forward-only migrations
  under a database lock before it binds a listener. A failed migration, a
  renamed applied migration or an unreachable database stops the controller with
  the reason in its log. A restart applies nothing twice.
  `GET /healthz` reports `database=connected` and the `schema_version`.
- **Administrators.** There is no bootstrap administrator. An active member of
  the GitHub team `DEVICE_AUDIT_GITHUB_ORG`/`DEVICE_AUDIT_GITHUB_ADMIN_TEAM`
  becomes an administrator at sign-in. Enrollment tokens are then issued by that
  administrator.
- **Models.** `model-publisher.pub` is the trust root for model manifests. The
  controller refuses to start the registry without a deployment ID, a database
  and administrator sign-in.
- **Health predictions.** For every enrolled, active device that sends telemetry,
  the controller records health predictions asynchronously after accepted
  evidence commits and reconciles due devices on a bounded periodic sweep
  (`--prediction-sweep-interval`, default `5m`), respecting a per-device minimum
  interval (`--prediction-min-interval`, default `15m`; both must be positive
  and at most `1h`). Before a device delivers its first accepted telemetry
  sample and the first prediction commits, the console shows no recorded
  prediction rather than assuming the device is healthy. Without an approved
  active model, records are still written with deterministic hardware and fault
  assessment, explicit missing-signal coverage and `model_unavailable`. Revoked,
  retired and removed devices are skipped; fixture-sourced telemetry stays
  labelled as `fixture`. Predictions expire after `1h` without fresh telemetry.
- **Chain.** Anchoring is optional and off by default. Set
  `DEVICE_AUDIT_CHAIN_DESCRIPTOR_FILE=/config/chain-descriptor.json` to enable
  it; `DEVICE_AUDIT_CHAIN_RPC_URL` and `DEVICE_AUDIT_CHAIN_SIGNER_URL` are then
  required and must be distinct HTTPS addresses. An anchored deployment
  upgraded from a release that always passed the descriptor must add
  `DEVICE_AUDIT_CHAIN_DESCRIPTOR_FILE=/config/chain-descriptor.json` to its
  `.env` before recreating the controller. The controller refuses to start
  when any chain URL is set without a descriptor. It cannot detect a
  replaced `.env` that leaves the descriptor and every chain URL empty; that
  starts without anchoring. After any upgrade of an anchored deployment,
  check that `GET /healthz` reports an `audit_anchoring` evidence class, not
  `not_configured`. Without `DEVICE_AUDIT_CHAIN_INDEPENDENT_RPC_URL`, no receipt is
  reported finalized. Chain commitments stay separate from device signatures and
  from relay and mesh keys. Nothing on-chain contains raw logs or device IDs.
- **Health.** `GET /healthz` also reports `auth`, `mesh`, enrollment, model
  registry, audit manifests, diagnostics and `audit_anchoring`. With a durable
  database it checks live and returns `503` with `status=degraded` while a
  dependency fails; `GET /readyz` gives the strict readiness answer, and
  `--metrics-token-file` enables `/metrics`
  ([metrics and alerts](health-metrics.md)). Mesh deployments report
  `mode=production` and `sample_storage=postgresql` for signed evidence.
  Only loopback development enables the unsigned in-memory fixture store. Console and admin APIs return 401
  to an anonymous caller.

## After enrolling endpoints

The relay admits only the network public keys in `relay-admission.json`, and
bootstrap writes only the controller's key. **The controller now owns that
file** (`--relay-admission-file=/config/relay-admission.json`). It writes the
controller's own key plus the current network key of every enrolled device that
is not revoked or retired, at startup, right after each enrollment, network-key
rotation, revocation, retirement and removal, and every 30 seconds. A rotated
key replaces its predecessor. The relay still reads only the file on each client
admission, so it needs no database access and no application secret. Do not edit
the file by hand: the next publication overwrites it.

- The file is replaced atomically, so the relay never reads a partial file.
  `/config` is mounted writable for the controller (and read-only for the relay);
  the controller can therefore also change the other config files, which it does
  not. Keep the directory at the controller user's ownership.
- If the file cannot be written, the relay keeps the previous complete file, the
  `relay_admission` dependency fails, `/readyz` reports not ready and the
  critical `relay_admission_stale` alert fires ([health](health-metrics.md)). A
  device revoked meanwhile may keep opening relay sessions until the next
  successful publication; remove its key by hand in that case.
- A backup that runs while the controller republishes can fail with "config
  directory changed while it was backed up"; retry it.

## Operate

- Back up the database, the secrets, the config and the state directory
  together, and restore them on a clean host, with the procedure in
  [backup and restore](backup-restore.md). The mesh state holds the controller's
  network identity. Copying the PostgreSQL volume alone is not a consistent backup.
- The controller writes a revocation journal to `DEVICE_AUDIT_JOURNAL_DIR`
  (`--revocation-journal-dir`) before each revocation, retirement, removal and
  console role change commits. Keep it off the database volume and copy it off the
  host. A restore re-applies it; see
  [the journal section](backup-restore.md#the-revocation-journal).
- Replace a certificate by replacing its file and restarting the service.
- Compose passes the database password and GitHub client secret to the controller
  as environment variables, so anyone who can run `docker inspect` can read them.
  Restrict that access.
- Rotation of the acknowledgement, audit, diagnostic and relay keys is not
  implemented. The supported response to an exposed key is a new deployment and
  re-enrollment ([runbook section 3](runbooks.md),
  [decision](../validation/rotation-operator-313.md)). Device keys rotate with
  a `rotate_identity` request in the endpoint `service.json`.

The ordered operator procedures, including revocation, round, report and anchor
steps, are in [operator runbooks](runbooks.md).

## Check a host

`sh tools/deploy-smoke.sh` builds the images, generates throwaway secrets, starts
the stack on ports 18443 and 18444, and checks health and each failure path
listed in the validation record. It removes everything it creates.

### Optional fleet assistant

The console's fleet assistant is off by default. To enable the read-only fleet and device view, a deployment administrator must set these variables on the
**controller**, using the deployment's secret storage for the API key:

- `DEVICE_AUDIT_ASSISTANT_ENABLED=true`
- `DEVICE_AUDIT_ASSISTANT_API_KEY`: an OpenAI API key
- `DEVICE_AUDIT_ASSISTANT_MODEL`: a model supported by the Responses API

Review the provider's data processing terms before enabling. A user-submitted
question and the console's aggregate fleet counts are transmitted only when
the user submits a question. An optional previous question helps interpret
a follow-up. For a selected device, the provider can receive summaries of recent
readings, hardware category counts, recorded diagnostic states, sampled-day
fault counts and, for admins, a lifecycle recommendation label with the
administrator-entered age and repair, upgrade and replacement cost estimates
behind it. Operators can
also opt into aggregate reliability for the default Insights window. Administrators
can explicitly attach aggregate trends from up to eight recent peripheral surveys
with at least five responses. These trends contain no survey IDs or individual
answers and are self-reports, not detected failures. The console looks up a
selected device on the controller, not with the model. Requests require a valid console session. The provider request sets
`store: false`; this is not a promise about provider retention. The console
warns users not to enter sensitive information. The provider cannot execute
controller actions. Device identifiers and raw evidence are not included in
the provider payload. The feature must stay off if that transfer isn't
permitted by your deployment's policy.

### Optional online part prices

Pricing is off by default. Run `sh infra/deploy/setup.sh --part-prices`
to enter a SerpApi key at a hidden prompt. With `--yes`, supply
`DEVICE_AUDIT_PART_PRICES_API_KEY` through the secret environment.
Setup saves the settings alongside OAuth credentials in the owner-only
`auth.env` and keeps them on rerun. To replace a rejected key, rerun with
`--part-prices`; an empty answer keeps the saved key. Never paste keys into
command arguments.

Lookups run only when an admin asks, unless you turn on scheduled pricing.
It spends provider credits unattended, so it starts only when you name a
daily budget and a market:
`DEVICE_AUDIT_PART_PRICES_SCHEDULE_DAILY_BUDGET=50 DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET=US sh infra/deploy/setup.sh --part-prices`.
The budget (1 to 200) counts upstream provider attempts per UTC day. A rerun
without these variables keeps the saved schedule; setting only one changes
it and keeps the other. `DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED=false`
turns it off. The configuration check refuses a market the provider does not
serve.

For manual configuration set `DEVICE_AUDIT_PART_PRICES_ENABLED=true`,
`DEVICE_AUDIT_PART_PRICES_PROVIDER` and `DEVICE_AUDIT_PART_PRICES_API_KEY`.
Choose `serpapi` (default, Google Shopping), `firecrawl` (retailer pages)
or `ebay` (application credentials in `client_id:client_secret` form).
An optional `DEVICE_AUDIT_PART_PRICES_FALLBACK_PROVIDER` with
`DEVICE_AUDIT_PART_PRICES_FALLBACK_API_KEY` can receive the same search
if the primary fails or returns fewer than three listings.
The provider receives only the selected
market and the operator-confirmed public manufacturer/part number, not
device identifiers or measured telemetry. The confirmation does not verify
the operator entered a public part number; do not enter a serial number.

[Firecrawl Search](https://docs.firecrawl.dev/api-reference/endpoint/search)
loads up to four public pages per lookup in the selected country. Device Audit
reads publisher-provided Product/Offer structured data, and only returns exact
manufacturer and part-number matches with a numeric price in the market currency.
Pages without matching structured data do not produce an offer. Seller-reported
stock does not verify current checkout availability. SerpApi reports a
title match only. Neither provider verifies compatibility or installed cost.
The controller caches searches for six hours and saves results in PostgreSQL.
Reading estimates never contacts a provider. An administrator can confirm a
batch of up to six missing or 30-day-old searches on the part-price page.
[Check provider readiness](runbooks.md#optional-part-prices) there.

To opt into hourly fleet searches, set `DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED=true`
(default false), `DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET` to a supported code
(such as US) and `DEVICE_AUDIT_PART_PRICES_SCHEDULE_DAILY_BUDGET` to 1–200.
Online pricing and a PostgreSQL deployment are required. The first run is
one hour after startup. Each run checks up to six missing or 30-day-old
parts, most common first. Only maker, catalog part number and market leave
the fleet. Each scheduled provider attempt, including fallback, failures and
empty answers, spends one unit across replicas until midnight UTC. Manual
searches share the cache and rate limit but do not spend scheduled units.
A rejected key pauses searches until restart or a successful manual lookup.
Quota errors pause until midnight UTC. Other failures end the current run.

### Replacement planning with reviewed part quotes

In the administrator console, run **Replacement budget** to select the cohort
and compare replacing all devices with their current lifecycle recommendations.
Under **Reviewed part quotes**, add a verified installed price, exact replacement
part number, component ID, public supplier link and quote validity dates. Use
the same currency as the plan and verify fit using the device documentation or
supplier. A retail listing is not a verified compatibility check or an installed
price. Leave the full-job checkbox clear if any costs remain unknown.

A reviewed line applies only to a repair or upgrade within the active cohort.
It replaces, rather than adds to, the saved all-in repair or upgrade estimate.
Incomplete quotes contribute to the known subtotal but do not resolve the
device’s total. Links are shown and exported but never fetched by the controller.
The comparison does not store quotes or change device records. Export the CSV to
retain the result, entered system-cost override, disposal and resale assumptions,
and reviewed quote details. Saved per-device lifecycle records are maintained
separately.

## Inventory corrections

An administrator’s correction stays in effect until the endpoint reports a different nonempty component list from its previous report, ignoring component order.

On the first startup after migration 035, the controller restores component
inventory before opening its listener. Allow extra startup time for large
fleets and long fixture histories. Each transaction checks up to 16 reports
for one device. Restarting resumes from the last committed page.

### Manual SerpApi free-tier lookups

Set `DEVICE_AUDIT_PART_PRICES_FREE_TIER=true` in the Compose environment.
Use a dedicated free SerpApi account with scheduling and fallback disabled.
PostgreSQL reserves up to eight attempts per deployment per UTC day, including
refreshes and failed requests. Six-hour cache hits cost no attempts. This cap
does not cover other applications using the same key.
