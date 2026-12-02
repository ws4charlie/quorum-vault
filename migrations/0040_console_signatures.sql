-- The console's signature list (GET /console/v1/signatures) reads the audit chain's `gate.request` rows, newest first, by seq.
-- qv_core already reads audit_log (0030). These partial indexes keep the list and the lookups off the whole chain.
CREATE INDEX audit_log_gate_request_seq ON audit_log (seq) WHERE type = 'gate.request';
CREATE INDEX audit_log_gate_request_wallet ON audit_log ((payload ->> 'wallet_id'), seq) WHERE type = 'gate.request';
CREATE INDEX audit_log_gate_request_credential ON audit_log ((payload ->> 'credential_id')) WHERE type = 'gate.request';

-- A `gate.request` event is in the outbox until the chainer takes it (seconds). The console shows it with chained=false. qv_core may not read the outbox
-- (only three bookkeeping columns, 0038), so this view, owned by the migration role and so reading with its rights, hands out exactly those events:
-- the audit topic, not chained yet, of type gate.request. Nothing else of the outbox is reachable through it.
-- security_barrier: a caller's filter (a cast of the amount, say) runs only on rows the view lets through.
CREATE VIEW gate_request_pending WITH (security_barrier) AS
    SELECT seq, key, payload, created_at
    FROM outbox
    WHERE topic = 'qv.audit' AND chained_at IS NULL AND payload ->> 'type' = 'gate.request';
GRANT SELECT ON gate_request_pending TO qv_core;
