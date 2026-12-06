ALTER TABLE audit_evidence
    DROP CONSTRAINT audit_evidence_deployment_id_kind_source_ref_key,
    ADD CONSTRAINT audit_evidence_device_source_key
        UNIQUE (deployment_id, device_id, kind, source_ref);
