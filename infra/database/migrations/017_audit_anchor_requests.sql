-- CHAIN03 #52: durable submission of CHAIN07 commitments through the Anchorer
-- adapter. One logical request per adapter and CT09 commitment ID; signed
-- transactions are stored before broadcast and every attempt is appended.
-- Only opaque values are stored: the commitment ID, blinded digest B, the
-- domain-bound chain commitment C, random request and transaction references,
-- and the public signed transaction. No manifest, nonce, evidence, device
-- identifier, signer key, RPC URL or credential. Receipt states belong to #126.

CREATE TABLE audit_anchor_requests (
    deployment_id text NOT NULL,
    request_id text NOT NULL CHECK (request_id ~ '^anchor-req:[0-9a-f]{32}$'),
    adapter_id text NOT NULL CHECK (adapter_id ~ '^[a-z][a-z0-9-]{0,62}$'),
    commitment_id bytea NOT NULL CHECK (octet_length(commitment_id) = 32),
    commitment_sha256 bytea NOT NULL CHECK (octet_length(commitment_sha256) = 32),
    chain_id numeric(20, 0) NOT NULL CHECK (chain_id BETWEEN 1 AND 18446744073709551615),
    registry_address bytea NOT NULL CHECK (octet_length(registry_address) = 20),
    chain_commitment_sha256 bytea NOT NULL CHECK (octet_length(chain_commitment_sha256) = 32),
    created_at timestamptz NOT NULL,
    actor_issuer text NOT NULL CHECK (length(actor_issuer) BETWEEN 1 AND 2048),
    actor_subject text NOT NULL CHECK (length(actor_subject) BETWEEN 1 AND 255),
    PRIMARY KEY (deployment_id, request_id),
    -- One logical anchor request per commitment on one adapter.
    UNIQUE (deployment_id, adapter_id, commitment_id),
    -- Only a commitment of a stored signed manifest can be anchored.
    FOREIGN KEY (deployment_id, commitment_id)
        REFERENCES audit_manifests(deployment_id, commitment_id)
);

CREATE TABLE audit_anchor_transactions (
    deployment_id text NOT NULL,
    transaction_reference text NOT NULL CHECK (transaction_reference ~ '^evm-tx:[0-9a-f]{32}$'),
    request_id text NOT NULL,
    adapter_id text NOT NULL,
    writer_address bytea NOT NULL CHECK (octet_length(writer_address) = 20),
    nonce numeric(20, 0) NOT NULL CHECK (nonce BETWEEN 0 AND 18446744073709551615),
    transaction_hash bytea NOT NULL CHECK (octet_length(transaction_hash) = 32),
    signed_transaction bytea NOT NULL CHECK (octet_length(signed_transaction) BETWEEN 1 AND 4096),
    reserved_fee_wei numeric(78, 0) NOT NULL CHECK (reserved_fee_wei >= 0),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, transaction_reference),
    UNIQUE (deployment_id, transaction_hash),
    -- A writer nonce is spent by at most one stored transaction per adapter.
    UNIQUE (deployment_id, adapter_id, writer_address, nonce),
    -- Submission signs one transaction per request; replacement after a
    -- reconciled revert is #126's decision and needs its own migration.
    UNIQUE (deployment_id, request_id),
    FOREIGN KEY (deployment_id, request_id)
        REFERENCES audit_anchor_requests(deployment_id, request_id)
);

CREATE TABLE audit_anchor_attempts (
    deployment_id text NOT NULL,
    attempt_id bigint GENERATED ALWAYS AS IDENTITY,
    request_id text NOT NULL,
    transaction_reference text,
    outcome text NOT NULL CHECK (outcome IN ('signed', 'broadcast', 'broadcast_unknown', 'fee_ceiling_exceeded',
        'fee_budget_exceeded', 'fee_unavailable', 'signer_unavailable', 'signer_mismatch', 'chain_unavailable',
        'deployment_unverified', 'already_anchored', 'digest_conflict')),
    attempted_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, attempt_id),
    CHECK ((outcome IN ('signed', 'broadcast', 'broadcast_unknown')) = (transaction_reference IS NOT NULL)),
    FOREIGN KEY (deployment_id, request_id)
        REFERENCES audit_anchor_requests(deployment_id, request_id),
    FOREIGN KEY (deployment_id, transaction_reference)
        REFERENCES audit_anchor_transactions(deployment_id, transaction_reference)
);
CREATE INDEX audit_anchor_attempts_request ON audit_anchor_attempts (deployment_id, request_id, attempt_id);

CREATE FUNCTION audit_anchor_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% rows are immutable', TG_TABLE_NAME USING ERRCODE = 'integrity_constraint_violation';
END
$$;
CREATE TRIGGER audit_anchor_requests_immutable BEFORE UPDATE OR DELETE ON audit_anchor_requests
    FOR EACH ROW EXECUTE FUNCTION audit_anchor_immutable();
CREATE TRIGGER audit_anchor_transactions_immutable BEFORE UPDATE OR DELETE ON audit_anchor_transactions
    FOR EACH ROW EXECUTE FUNCTION audit_anchor_immutable();
CREATE TRIGGER audit_anchor_attempts_immutable BEFORE UPDATE OR DELETE ON audit_anchor_attempts
    FOR EACH ROW EXECUTE FUNCTION audit_anchor_immutable();
