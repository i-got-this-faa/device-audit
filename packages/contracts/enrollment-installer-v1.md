# Installer onboarding v1

Installer onboarding lets an endpoint enroll without anyone copying a token to
it. It wraps [bootstrap admission v1](bootstrap-v1.md) and does not change it.
The endpoint still proves possession of its signing and network keys against a
one-use bootstrap token. Only the way it gets that token changes.

All routes require TLS and refuse query strings. Responses use
`Cache-Control: no-store`. Go types are in `enrollment_installer_v1.go`.

## Administrator routes

These need an administrator session. `PUT` and `POST` also need CSRF and Origin
checks and a sign-in from the last five minutes.

1. `PUT /admin/enrollment-settings` saves `enrollment-settings.v1`: an ordered
   list of 1 to 8 distinct controller origins and a nullable `ca_pem`. Each
   origin is exactly `https://host[:port]` in lowercase. `ca_pem` holds only PEM
   `CERTIFICATE` blocks separated by whitespace, up to 16 KiB (including any
   configured deployment root; larger bundles return 400 `ca_pem_too_large`); any other text,
   including an unterminated block, is refused. The controller stores and
   returns the certificates re-encoded without surrounding whitespace, so every
   installer config stays within the endpoint's 32 KiB limit. The endpoint tries
   the configured CA first and retries with system roots on unknown authority.
   `GET` returns the saved settings or defaults to a valid `--public-origin` as the
   sole origin with `ca_pem: null`. A PUT replaces this default.
   Without either source, GET returns 404
   `enrollment_settings_required`.
2. `POST /admin/enrollment-installers` takes
   `enrollment-installer-request.v1`: a label (1 to 64 characters, no control
   characters), a device prefix (`^[a-z0-9][a-z0-9-]{0,31}$`), `max_uses` (1 to
   10000), `lifetime_hours` (1 to 720) and an optional `group_id`, the lab or
   area its devices join at admission (see
   [group assignment](inventory-v1.md#group-assignment)). The 201
   `enrollment-installer-issued.v1` response returns the installer and its
   `enrollment-config.v1` exactly once. The controller stores the SHA-256 of
   the 256-bit `installer_key`, never the key. Issuance uses the same default
   and merges the deployment CA. Without saved settings or a valid default,
   the answer is 409 `enrollment_settings_required`. When the config carries a
   CA, the response also has optional `tls_pin_sha256`: the base64 SHA-256 of
   the controller certificate's public key. curl cannot use that CA before it
   downloads the onboarding script, so the console's command pins this key.
   `GET /v1/enrollment/install.sh` with the key as a bearer credential returns
   the Linux and macOS onboarding script for the installer. Reading it spends
   no use; a revoked, expired or used-up installer has no script.
   The response also has optional `install_code` (`XXXXX-XXXXX`, Crockford
   base 32) and `install_code_expires_at`, 15 minutes later. Until then
   `GET /i/<install_code>` returns the same script without a credential. The
   controller holds the code only in memory, so a restart ends it.
3. `GET /admin/enrollment-installers` returns `enrollment-installer-list.v1`,
   newest first, without keys. Each new signing-key reservation spends one
   use. Each successful legacy v1 exchange also spends one use.
4. `POST /admin/enrollment-installers/{id}/revocation` revokes the installer.
   Unconsumed bootstrap tokens it issued expire at the same moment, so
   revocation takes effect before those tokens would have expired. Revoking
   again keeps the first revocation time. The revocation is written to the
   revocation journal before it commits, so restoring an older backup cannot
   make the key usable again.

## Endpoint routes

1. `GET /v1/enrollment/discovery` needs no credential. It returns
   `enrollment-discovery.v1` with `deployment_sha256`, the lowercase hex
   SHA-256 of the deployment ID. The raw ID is never public. Controllers
   supporting signed redemption advertise the `installer_token_request_v2`
   token in the comma-separated `X-Device-Audit-Capabilities` response header.
   The JSON stays unchanged for strict v1 readers.
2. `POST /v1/enrollment/installer-tokens` takes `installer-token-request.v2`
   with `Authorization: Bearer <installer_key>`. The strict request requires
   `schema_version`, `deployment_id`, `installer_id` (32 lowercase hex digits),
   `device_id`, `public_key` (Ed25519), `network_public_key` (X25519) and
   `signature`. The keys follow enrollment-start.v1. When discovery advertises
   `installer_device_name_v1`, a custom [device name](device-name-v1.md)
   can be requested in the optional `device_name` field. Omit it for automatic
   numbering. Sign the first six fields in order, appending the device name
   as a seventh field only when present. Use the [envelope framing](envelopes-v1.md)
   and encode the Ed25519 signature as lowercase hex. The controller derives
   the full signing key ID from the verified public key. The permanent device ID is
   `<prefix>-<first 20 hex digits of the signing key ID>`.
   Missing or invalid proof fails the v2 request.

   The controller serializes reservations by installer. Each unique
   (deployment, installer, full signing key ID) pins the network key and
   reserves one use, even if the reply is lost. A 201 returns a one-use
   `bootstrap-token.v1` expiring in ten minutes or at installer expiry,
   whichever comes first. Its issuer is `device-audit:installer` and subject
   is the installer ID. While live, retries return the identical token and
   expiry. The controller reconstructs the token with HMAC-SHA-256 using
   the decoded installer secret as key. The input is the NUL-terminated
   ASCII fields `device-audit/installer-bootstrap/v2`, deployment ID, installer
   ID, full signing key ID, network public key and random row ID, in order.
   Only the token digest is stored. An expired, unused token is superseded
   atomically within the same reservation. The use limit only blocks new
   reservations.

   A retry after a committed admission returns 200 `enrollment-accepted.v1`
   only for the same consumed reservation, active signing and network binding,
   challenge and sequence 1. No second admission occurs. Other bindings or
   advanced sequence return 409 `enrollment_conflict`. A valid installer
   bearer is always required. Revoked, expired and exhausted installers
   return distinct 403 reasons `installer_revoked`, `installer_expired` and
   `installer_exhausted`. An unknown key or mismatched installer gets 403
   `bootstrap_invalid`, another deployment gets 403 `deployment_mismatch`,
   invalid proof gets 403 `invalid_signature` and malformed requests or
   incorrect device IDs get 400 `invalid_payload`. A name outside the installer
   prefix gets 400. A name already assigned or reserved gets 409 `device_name_taken`.

   During rollout the same route accepts the deprecated
   `installer-token-request.v1` with exactly `schema_version` and `device_id`
   and the same installer bearer. A successful exchange always issues a
   fresh 201 token and spends a use, including on retry. There is no v1
   receipt recovery. The installer lifetime, revocation and shared use
   limit still apply. With `--refuse-legacy-installer-tokens`, new v1
   requests get 400 `invalid_payload`. Existing tokens can finish admission.
3. `GET /v1/enrollment/mesh-delivery` takes the same installer bearer. It
   returns the `mesh_delivery` object that admission returns: the controller's
   mesh key and address, acknowledgement key and DERP region. The address holds
   the mesh PSK, which is why a key is required. A revoked or expired key gets
   403 `installer_revoked` or `installer_expired`. The request spends no use,
   so a used-up installer can still serve the devices it enrolled. A controller without a mesh
   server answers 404 `mesh_delivery_unavailable`.

`POST /v1/enrollment/challenges` checks the full signing key ID and
network key against the reservation for v2 installer tokens. All installer
tokens, including unbound v1 tokens issued before migration 031, require
the device ID derived from the presented signing key. A leaked installer
key therefore cannot enroll under a device ID chosen by the attacker, and it
cannot take over an existing device. It can still enroll new devices until the
installer is revoked, used up or expired. These bounds are why installers have
a use limit and a lifetime of at most 30 days.

## Endpoint procedure

The endpoint reads `enrollment-config.v1` and then:

1. Loads or creates its keys, derives its device ID and pins the scope before
   it uses the network. A retry after an outage resumes with the same keys and
   ID. An existing matching receipt skips to step 5.
2. Probes the origins in order, for up to 5 seconds each. It uses the first one
   that passes TLS 1.3 verification and answers discovery with the configured
   deployment's digest and advertises `installer_token_request_v2` in
   `X-Device-Audit-Capabilities`. If no compatible origin answers,
   upgrade the controller and ensure the proxy forwards `X-Device-Audit-Capabilities`.
   A previously admitted endpoint can still fetch mesh settings from an
   older controller serving the configured deployment.
3. Exchanges the key for a bootstrap token. It checks the returned deployment,
   device ID and expiry. On a recovered receipt it verifies both keys and
   scope and resumes local persistence without resetting sequence state.
4. Runs bootstrap admission v1 against the same origin, with the hardware
   profile it reads from firmware. A lost response can be reconciled by
   repeating step 3 with the retained keys and scope. A consumed-token
   rejection alone never proves admission. On `bootstrap_invalid`, the
   endpoint repeats step 3 once. If it receives a token it retries admission
   once with that token.
5. Saves the `mesh_delivery` files beside the identity. If admission returned
   none, or an earlier run ended with a receipt but without those files, it
   fetches them from `GET /v1/enrollment/mesh-delivery`. A file that already
   exists with other content is an error, never replaced. Failing to get them
   leaves the identity admitted; `--daemon` then refuses to start.

The config file contains a secret. The Windows service deletes it once
admission is confirmed, when the file is invalid, or when the controller
confirms expiry or revocation during redemption. The Linux
script writes it to a private temporary directory and removes it on exit.
