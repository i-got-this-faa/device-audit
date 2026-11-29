# Reproducible controller, relay, database and chain deployment, OPS01 #56

This record covers [the Compose package in `infra/deploy`](../../infra/deploy)
and [its operating guide](../operations/deployment.md). It is a single-host
software package. It is not a production, availability, security or chain
qualification.

## Scope

- `Dockerfile` builds the controller and relay from a Go image and a distroless
  image, both pinned by digest, with `GOTOOLCHAIN=local` and `-trimpath`.
  PostgreSQL is pinned by digest.
- `compose.yaml` has no default for any secret, address, key path or identity.
  Missing values stop Compose by name. Secrets live in files outside the image.
- `bootstrap.sh` creates the node-local keys, mesh identity, relay admission
  file and DERP region file, and never overwrites a file.
- The controller change: `--listen` may bind a non-loopback literal IP only with
  `--transport mesh`, TLS and `--deployment-id` (`mesh.ListenPublic`).
  Every other mode keeps the loopback-only rule. Without it a container's
  published port could not reach the controller.

## Executed checks

`tools/deploy-smoke.sh`, 29 November 2026, Linux amd64, Docker with Compose 5.4:

| Check | Result |
| --- | --- |
| No secret default in `compose.yaml`; `.env.example` has no secret value | Pass |
| Removing each of the 14 required variables stops `docker compose config` and names the variable | Pass |
| `bootstrap.sh` creates keys, then refuses a second run | Pass |
| Controller `/healthz` over TLS: `status=ok`, `database=connected`, `schema_version` equal to the newest embedded migration (19), `auth=oidc`, `mesh=mesh`, enrollment, model registry, audit manifests, diagnostics and `audit_anchoring=local-test` | Pass |
| The controller reaches the relay by DNS name with a pinned certificate on the Compose network | Pass |
| Anonymous `/auth/session` and admin API return 401; `/v1/telemetry` returns 404 on the public listener; PostgreSQL has no published port | Pass |
| Relay completes TLS for its hostname on its published port | Pass |
| Controller restart keeps `schema_version` | Pass |
| Descriptor with a malformed contract address aborts: `chain descriptor: invalid address contract_address` | Pass |
| `http://` RPC address aborts: `chain RPC: JSON-RPC endpoints must use HTTPS or loopback` | Pass |
| Missing acknowledgement key aborts: `readable --ack-key-file required` | Pass |
| Tampered migration ledger aborts: `schema migration failed: migration 001 was applied as "tampered"...` | Pass |

Also run for the controller change: `go vet`, `go test -race` for
`./apps/controller` and `./networking/mesh` (new tests cover the binding rule).

## Not tested

- A live chain. The smoke uses a local-adapter descriptor and HTTPS names that
  do not resolve, so no anchoring, receipt or fee path ran. See
  [CHAIN03](chain-anchorer-52.md), [CHAIN05](chain-receipts-126.md) and
  [CHAIN06](chain-receipt-verification-127.md) for local-node evidence. No Base
  descriptor is enabled and no signer service is deployed.
- A real OIDC sign-in. The issuer is a name that does not resolve, so only the
  unauthenticated refusals were checked. Discovery happens on first login.
- The relay through its published port from another host, NAT, WAN, UDP-blocked
  paths, and any enrolled endpoint using the relay. The controller-to-relay
  check ran inside the Compose network.
- A Windows or physical endpoint, and a clean machine other than this host.
- Image reproducibility across hosts: base images are pinned, but two builds
  were not compared bit for bit.
- Key rotation, backup and restore, upgrade from an older schema, and PostgreSQL
  high availability.
