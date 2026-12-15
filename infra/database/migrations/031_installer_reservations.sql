-- The current bootstrap row is the reservation. Keep superseded rows for
-- challenge provenance. Legacy and administrator tokens have no key binding.
ALTER TABLE bootstrap_tokens
    ADD COLUMN installer_signing_key_id text CHECK (installer_signing_key_id ~ '^ed25519:[a-f0-9]{64}$'),
    ADD COLUMN installer_network_key bytea CHECK (octet_length(installer_network_key) = 32),
    ADD COLUMN superseded boolean NOT NULL DEFAULT false,
    ADD CHECK ((installer_signing_key_id IS NULL) = (installer_network_key IS NULL)),
    ADD CHECK (installer_signing_key_id IS NULL OR issued_by_issuer = 'device-audit:installer'),
    ADD CHECK (NOT superseded OR (installer_signing_key_id IS NOT NULL AND consumed_at IS NULL));

CREATE UNIQUE INDEX installer_current_reservation
    ON bootstrap_tokens (deployment_id, issued_by_subject, installer_signing_key_id)
    WHERE installer_signing_key_id IS NOT NULL AND NOT superseded;
