# Enroll an endpoint

SEC01 [#18](https://github.com/i-got-this-faa/device-audit/issues/18) implements
controller bootstrap admission over TLS. One transaction binds an authorized
opaque device ID to separate Ed25519 signing and X25519 network public keys.
Endpoint key storage and the explicit enrollment CLI are documented under
[#23](../../apps/endpoint-agent/README.md). The LocalService service host (#26)
enrolls under its own token from a one-use bootstrap file; see
[windows-service-26](../../docs/validation/windows-service-26.md). The endpoint
has no default mode; synthetic telemetry needs `--fixture`.

## Enable the controller routes

1. Configure PostgreSQL and the [administrator OIDC settings](../../apps/web-console/README.md#configure-authentication).
   Preprovision the first administrator subject. Register the exact HTTPS
   callback origin with the identity provider.
2. Provision a TLS certificate and private-key file readable by the controller.
   Set `DEVICE_AUDIT_TLS_CERT_FILE` and `DEVICE_AUDIT_TLS_KEY_FILE`, or use
   `--tls-cert-file` and `--tls-key-file`. The listener requires TLS 1.3.
3. Set `DEVICE_AUDIT_DEPLOYMENT_ID`, or `--deployment-id`, to the operator-owned
   opaque deployment ID. Set `DEVICE_AUDIT_PUBLIC_ORIGIN` to the HTTPS origin.
   A database already bound to another deployment cannot be reused.
4. Start the controller on its literal loopback listener. Missing database,
   administrator configuration, TLS files or HTTPS origin prevents enrollment
   startup. Omitting the deployment ID leaves enrollment routes absent.
5. Configure the public proxy to verify TLS on the upstream connection. Allow
   the authentication, console and intended administrator routes plus
   `POST /v1/enrollment/challenges` and `POST /v1/enrollment`. Keep the fixture
   telemetry and device routes private. Forwarded scheme or identity headers
   grant no authority and cannot enable enrollment over plaintext.

The proxy and real identity provider remain deployment qualification work.
The database, relay and bootstrap service have separate credentials. A network
binding does not start a mesh connection or grant a telemetry submission.

## Issue and redeem one credential

1. Sign in as an administrator. Obtain the CSRF value from `GET /auth/session`.
   Authentication must be no older than five minutes when issuing a token.
   Reauthenticate if the server rejects stale authentication.
2. Send `POST /admin/bootstrap-tokens` with the session cookie, exact configured
   `Origin`, `X-CSRF-Token` and JSON
   `{"schema_version":"device-audit.bootstrap-token-request.v1","device_id":"AUTHORIZED_OPAQUE_ID"}`.
   HTTP 201 returns the bootstrap token, deployment scope and ten-minute expiry.
   Deliver the token privately to its intended endpoint. Do not place it in
   URLs, logs, shell arguments or committed files. The server cannot retrieve it.
   If a token is disclosed, stop its use and wait for its expiry before issuing
   a replacement. TLS rejection does not invalidate a disclosed token.
3. Use an endpoint client that implements the [bootstrap contract](../../packages/contracts/bootstrap-v1.md).
   Send the bearer token only to the trusted HTTPS origin. Propose the signing
   and network public keys through the challenge route. Verify returned scope,
   fingerprints, network key and expiry before signing anything.
4. Decrypt the sealed challenge using the separate network private key. Sign
   enrollment v1 and the admission wrapper using the signing private key.
   Submit both proofs and the same bearer token to `POST /v1/enrollment`.
5. Treat HTTP 201 `enrollment-accepted.v1` as a committed admission. Verify its
   device, deployment, signing key and network key against the pending request.
   A lost response is uncertain. Retrying a consumed token is rejection and
   cannot establish that the earlier request committed. Authenticated receipt
   lookup for standalone administrator-issued tokens remains separate work.

Starting the same token/key tuple again returns its existing challenge.
Another key tuple cannot replace it. Neither a challenge nor an isolated
signing enrollment creates a network binding. A failed final admission leaves
the token, challenge and both identity records unchanged.

## Onboard many machines with an installer

Issuing and copying a token for each device does not scale. Installer
onboarding, defined in the [installer contract](../../packages/contracts/enrollment-installer-v1.md),
lets an administrator prepare one download that enrolls many machines.

1. Open **Onboarding** in the console as an administrator. Under
   **Controller addresses**, list every HTTPS origin an endpoint might reach,
   in priority order. For example: `https://localhost:8443`, then a LAN address
   such as `https://10.0.0.5:8443`, then a public name or tunnel such as
   `https://audit.example.org`. Each origin must present a certificate valid
   for that name or address. Paste a CA certificate only for a private or
   self-signed controller certificate. Save.
2. Under **Create installer**, choose a name, a device ID prefix, a device
   limit and a lifetime of at most 30 days. Copy the Linux/macOS command or
   download the Windows config. The key is shown only once.
3. On Windows, put `device-audit-enrollment.json` next to `DeviceAuditSetup.exe`
   and run Setup. On Linux or macOS, paste the command into a terminal as any
   user:

   ```sh
   curl -fsSL https://audit.example.org/i/K7QMR-4TXPD | sh
   ```

   The code works for 15 minutes, on as many machines as the installer allows,
   and stops working if the controller restarts. Letter case and the hyphen do
   not matter. Share it privately: anyone who has it can enroll a device until
   it expires. The address is the first one that is not `localhost` or another
   loopback address. To skip the name prompt, end the command with
   `| sh -s -- --automatic`.

   The longer command in Onboarding works until the installer expires. It
   tries every address in order and accepts `--automatic` at the end. It holds
   the installer key, which can remain in shell history. The
   controller renders the script for this installer. When the controller
   certificate comes from the pasted CA, each command also carries
   `-k --pinnedpubkey sha256//<pin>`, which pins the controller listener's key
   in place of a CA check. A proxy in front of an address must then present
   the same key; an address whose proxy presents another key fails the pin, and
   only the longer command moves to the next address. The script reruns itself through
   `sudo` when it is not root and passes `DEVICE_AUDIT_RELEASE_TAG` and
   `DEVICE_AUDIT_STATE_ROOT` across. An installer that has spent its last use
   still serves the script, so a machine that spent it can rerun the command
   to finish; new machines are refused at enrollment.
   **Download script** saves the same script as
   `device-audit-onboard-<prefix>.sh` for machines without the command; run
   it with `sh`.
   When prompted, press Enter or leave the ID blank for automatic numbering
   (`lab-a-001`, `lab-a-002`), or enter an ID such as `front-desk` to request
   `lab-a-front-desk`. Use 1 to 31 letters, digits or inner hyphens; Setup and
   the script lowercase what you type. If another device already has the name,
   the prompt asks again, and Setup sends you back to the name page. No
   installer use is spent. Unattended installs default to automatic numbering.
   For a custom ID use `/NAMESUFFIX=front-desk` in Setup or
   `--name-suffix front-desk` before any script archive or binary arguments.
   Use `--automatic` to skip the prompt, for example
   end the command with `| sh -s -- --automatic` on a machine with a terminal
   that no one is watching.

   On Linux the script downloads the endpoint agent from the controller
   (`GET /v1/enrollment/agents/endpoint-agent-<os>-<arch>`) and checks it
   against the SHA-256 rendered into the script. The controller image carries
   agents for Linux and macOS on amd64 and arm64. If the controller has no
   agent for the machine, or the download fails its check, the script uses the
   latest endpoint-agent release and checks it against the release's
   `SHA256SUMS`. It installs the agent as `/usr/local/bin/endpoint-agent`,
   enrolls into `/var/lib/device-audit/identity`, and starts
   `device-audit-endpoint.service`. It exits only after the controller accepts
   the first report, or with an error. Where `/etc/systemd/system` is
   read-only, as on NixOS, the units go in `/usr/local/lib/systemd/system`.

   The service runs as `device-audit`, a system user that the script creates
   with no login shell, home directory or capabilities. It can write only to
   the identity directory. Linux shows the system, board and memory serial
   numbers to root alone, so `device-audit-hardware.service` runs as root
   before the agent starts, writes them to
   `/run/device-audit/hardware-identity.json` and exits. It has no network
   access. The file is readable by root and the `device-audit` group.

   Rerun the script to upgrade the agent; the identity is kept, and an install
   that ran as root moves to the `device-audit` user. Set
   `DEVICE_AUDIT_RELEASE_TAG` to pin a GitHub release, or pass a local agent binary
   as the first argument. If GitHub release downloads are blocked, download the
   matching endpoint-agent archive and `SHA256SUMS` from the same official
   release on a different network and copy both to the endpoint with their
   original names. Run `sh device-audit-onboard-<prefix>.sh --archive <archive> <SHA256SUMS>`.
   The archive is checked before extraction. The endpoint still needs access
   to the controller and configured mesh/relay endpoints for reporting. On
   macOS the script enrolls only.

   To remove the agent from Linux or macOS, run
   `sudo device-audit-uninstall`. It asks before it removes the services, the
   agent, the identity and the user that the script created. Use `--yes` to
   skip the question and `--keep-identity` to let a later install resume as
   the same device. For an install that predates this command, run the
   downloaded onboarding script with `--uninstall`. Uninstalling does not
   revoke the device; do that in **Devices**.
   To rename a device after enrollment, select the pencil beside its name
   in **Devices** as a recently signed-in administrator.
4. Revoke the installer when the rollout ends. Revocation also expires any
   token it issued that has not been redeemed.

Expose `GET /v1/enrollment/discovery`, `POST /v1/enrollment/installer-tokens`,
`GET /v1/enrollment/mesh-delivery`, `GET /v1/enrollment/install.sh` and
`GET /v1/enrollment/agents/{file}` on the public proxy with the other enrollment routes. Treat installer files as
secrets: anyone who has one can enroll new devices until the installer is
revoked, used up or expired. They cannot reuse or claim an existing device ID.
Migration 028 adds `enrollment_settings` and `enrollment_installers`. Tokens
issued from an installer appear in `bootstrap_tokens` with issuer
`device-audit:installer` and the installer ID as subject.

Migration 031 adds a unique current reservation per deployment, installer and
full signing key ID. Upgrade the controller first. Preserve the
`X-Device-Audit-Capabilities` response header on discovery, admission, and
evidence responses through any proxy. New agents require
`installer_token_request_v2` in that header before exchanging installer
credentials. Earlier uses stay counted. Existing installer configs and admitted
devices need no replacement.

Migration 039 adds [device names](../../packages/contracts/device-name-v1.md).
Upgrade the controller first and deploy the updated Setup and agent builds.
Custom IDs require `installer_device_name_v1` on discovery. Forward the
`X-Device-Audit-Device-Name` header to show the confirmed name in installer
output. Existing devices keep their permanent IDs and can be named in Devices.

During rollout, legacy v1 agents spend one use per successful exchange,
including retries. Each successful exchange logs a deprecation warning and
increments `device_audit_deprecated_installer_redemptions_total` on the
authenticated metrics endpoint. Once the fleet has upgraded, start the
controller with `--refuse-legacy-installer-tokens`. Live tokens issued before
the switch or migration can still complete admission until expiry or revocation.

After an interrupted v2 installation, keep the keys and scope. Rerun with the
same live installer. A retry spends no extra use even at the device limit.
For a lost admission reply the controller verifies the committed challenge,
both keys and sequence 1 before returning a receipt. For 409 `device_name_taken`, choose another ID or leave it blank.
A 409 `enrollment_conflict` needs operator
reconciliation of the retained state against the existing device record.

## Inspect retained state

Migration 004 adds `bootstrap_tokens`, `enrollment_network_challenges` and
`device_network_bindings`. Tokens retain issuer/subject provenance and SHA-256
of their lowercase-hex ASCII encoding. Network challenges retain a sealed box
and SHA-256 of the decrypted random bytes. Plaintext tokens and decrypted
proofs are never stored. The network binding retains the public key and full
signed-admission request fingerprint; signed enrollment provenance stays in
the existing repository. There is no public binding lookup route.

Rows are deployment-scoped. Duplicate signing keys, network keys and device
bindings cannot replace existing identities. Old signing-only rows remain
signing-only after migration. Storage errors, cancellation and uncertain commits
fail closed. Only a committed `AdmitEnrollment` creates network admission state.
Future mesh/evidence consumers must retrieve the binding, authenticate the
actual network peer and apply device revocation independently. #90 adds the
administrator revocation route; see the [repository guide](../../internal/controller/repository.md).

Expiry does not delete rows. Cleanup, early bootstrap-token revocation,
rate limits, endpoint service qualification, key rotation/recovery,
standalone token reconciliation and off-host backup restore remain open.
Keep storage and proxy access restricted. All records remain off-chain.

## Reproduce the evidence

Use an isolated PostgreSQL 17 database with permission to create disposable
test databases, then run:

```sh
nix develop --command make contract-check check cross-build
TEST_DATABASE_URL='postgres://TEST_USER@127.0.0.1:TEST_PORT/postgres?sslmode=disable' \
  nix develop --command make database-check
nix develop --command make storage-crash-check
```

The database target covers real TLS HTTP handlers, PostgreSQL sessions and
token/proof persistence, denied authorization, strict parsing, expiry,
concurrent start/redemption, key conflicts, cancellation and rollback at every
admission write plus a deferred COMMIT failure. Session fixtures bypass the
external IdP; these tests do not qualify a real provider or browser login.

The crash target creates its own disposable cluster and abruptly restarts it.
It verifies that token/challenge consumption and both identity bindings survive
recovery, with `fsync` and `full_page_writes` enabled. It never restarts the
database named by `TEST_DATABASE_URL`. This target remains opt-in outside CI.
Passing these checks does not qualify a production deployment or physical endpoint.

The sealed-box implementation is pinned `golang.org/x/crypto/nacl/box` v0.58.0,
under the BSD-3-Clause license. Its [documented NaCl and libsodium interoperability](https://pkg.go.dev/golang.org/x/crypto/nacl/box)
avoids a custom encryption construction. Go's `crypto/ecdh` rejects low-order
X25519 inputs; the contract also rejects noncanonical key aliases. The dependency
adds `x/sys` and updates the versions of `x/sync` and `x/text` required by that
module. Review these dependencies through the existing Go module workflow.
