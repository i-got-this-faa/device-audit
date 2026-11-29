-- CHAIN05 #126: append-only receipt observations for signed anchor
-- transactions. A row is appended only when the observed receipt state,
-- reason or inclusion block changes. Only public chain data is stored: the
-- inclusion block number and hash, the finalized head compared against and
-- the settled fee. No RPC URL, response body, signer output or evidence.

CREATE TABLE audit_anchor_receipts (
    deployment_id text NOT NULL,
    observation_id bigint GENERATED ALWAYS AS IDENTITY,
    transaction_reference text NOT NULL,
    state text NOT NULL CHECK (state IN ('pending', 'finalized', 'reverted', 'unverified')),
    reason text CHECK (reason ~ '^[a-z][a-z_]{0,63}$'),
    block_number numeric(20, 0) CHECK (block_number BETWEEN 0 AND 18446744073709551615),
    block_hash bytea CHECK (octet_length(block_hash) = 32),
    finalized_head numeric(20, 0) CHECK (finalized_head BETWEEN 0 AND 18446744073709551615),
    settled_fee_wei numeric(78, 0) CHECK (settled_fee_wei >= 0),
    observed_at timestamptz NOT NULL,
    PRIMARY KEY (deployment_id, observation_id),
    -- Only a finalized observation has no reason.
    CHECK ((state = 'finalized') = (reason IS NULL)),
    CHECK ((block_number IS NULL) = (block_hash IS NULL)),
    -- Finality names its inclusion block and a finalized head at or above it.
    CHECK (state <> 'finalized' OR (block_number IS NOT NULL AND finalized_head IS NOT NULL AND finalized_head >= block_number)),
    CHECK (state <> 'reverted' OR reason IN ('transaction_failed', 'reorganized', 'commitment_absent')),
    -- A fee is settled only by a finalized or a mined failed transaction.
    CHECK (settled_fee_wei IS NULL OR state = 'finalized' OR reason = 'transaction_failed'),
    FOREIGN KEY (deployment_id, transaction_reference)
        REFERENCES audit_anchor_transactions(deployment_id, transaction_reference)
);
CREATE INDEX audit_anchor_receipts_transaction ON audit_anchor_receipts (deployment_id, transaction_reference, observation_id);

CREATE TRIGGER audit_anchor_receipts_immutable BEFORE UPDATE OR DELETE ON audit_anchor_receipts
    FOR EACH ROW EXECUTE FUNCTION audit_anchor_immutable();
