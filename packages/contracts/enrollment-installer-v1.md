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
   `CERTIFICATE` blocks separated by whitespace, up to 16 KiB; any other text,
   including an unterminated block, is refused. The controller stores and
   returns the certificates re-encoded without surrounding whitespace, so every
   installer config stays within the endpoint's 32 KiB limit. When it is set, the endpoint trusts only
   that CA for every origin. `GET` returns the saved settings, or 404
   `enrollment_settings_required` before the first save.
2. `POST /admin/enrollment-installers` takes
   `enrollment-installer-request.v1`: a label (1 to 64 characters, no control
   characters), a device prefix (`^[a-z0-9][a-z0-9-]{0,31}$`), `max_uses` (1 to
   10000) and `lifetime_hours` (1 to 720). The 201
   `enrollment-installer-issued.v1` response returns the installer and its
   `enrollment-config.v1` exactly once. The controller stores the SHA-256 of
   the 256-bit `installer_key`, never the key. Without saved settings the
   answer is 409 `enrollment_settings_required`.
3. `GET /admin/enrollment-installers` returns `enrollment-installer-list.v1`,
   newest first, without keys. `uses` counts tokens issued, not confirmed
   admissions.
4. `POST /admin/enrollment-installers/{id}/revocation` revokes the installer.
   Unconsumed bootstrap tokens it issued expire at the same moment, so
   revocation takes effect before those tokens would have expired. Revoking
   again keeps the first revocation time. The revocation is written to the
   revocation journal before it commits, so restoring an older backup cannot
   make the key usable again.

## Endpoint routes

1. `GET /v1/enrollment/discovery` needs no credential. It returns
   `enrollment-discovery.v1` with `deployment_sha256`, the lowercase hex
   SHA-256 of the deployment ID. The raw ID is never public.
2. `POST /v1/enrollment/installer-tokens` takes `installer-token-request.v1`
   with `Authorization: Bearer <installer_key>`. The `device_id` must be
   `<prefix>-<first 20 hex digits of the signing key ID>`. The response is an
   ordinary 201 `bootstrap-token.v1` for that device. Its issuer is
   `device-audit:installer` and its subject is the installer ID. The token
   expires after ten minutes or with the installer, whichever comes first.
   Each answer spends one use. An unknown, revoked, expired or used-up key gets
   the same 403 `bootstrap_invalid`. A device ID with the wrong shape gets 400.
   A device that is already enrolled gets 409 `enrollment_conflict`.
3. `GET /v1/enrollment/mesh-delivery` takes the same installer bearer. It
   returns the `mesh_delivery` object that admission returns: the controller's
   mesh key and address, acknowledgement key and DERP region. The address holds
   the mesh PSK, which is why a key is required. A revoked or expired key gets
   403 `bootstrap_invalid`. The request spends no use, so an installer that is
   used up can still serve the devices it enrolled. A controller without a mesh
   server answers 404 `mesh_delivery_unavailable`.

`POST /v1/enrollment/challenges` adds one check for installer tokens. The
proposed signing key must produce the token's device ID. A leaked installer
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
   deployment's digest. It sends the installer key only to that origin.
3. Exchanges the key for a bootstrap token. It checks the returned deployment,
   device ID and expiry.
4. Runs bootstrap admission v1 against the same origin, with the hardware
   profile it reads from firmware.
5. Saves the `mesh_delivery` files beside the identity. If admission returned
   none, or an earlier run ended with a receipt but without those files, it
   fetches them from `GET /v1/enrollment/mesh-delivery`. A file that already
   exists with other content is an error, never replaced. Failing to get them
   leaves the identity admitted; `--daemon` then refuses to start.

The config file contains a secret. The Windows service deletes it once
admission is confirmed, or at once if it is invalid or expired. The Linux
script writes it to a private temporary directory and removes it on exit.
