-- Change requests: a proposal by a console user that other people approve (V6). Nothing applies a change yet (the first real kinds come later);
-- V6 stores the proposal, its canonical bytes and the approvals, and shows them in the console's approvals queue.
--
-- `canonical` is what approvers sign over (internal/change: "qv-change-v1\n" and length-prefixed fields, id first), `hash` is its SHA-256. Both are
-- written once and never change: a trigger refuses to change them, the payload, the requester or the expiry, so only the status and the approvals move.
-- `status` is what was recorded; "expired" is derived at read time from expires_at (a pending change past its expiry is never shown as pending), and
-- the row is marked `expired` when someone tries to approve it late. `approvals` is [{actor, at, scheme, signature | webauthn}] (what withdrawals keep,
-- plus the time and the scheme); the console's list never shows the assertions.
-- One Vault serves one org; `org` is on the row from day one so a later multi-org Vault needs no migration.
CREATE TABLE change_requests (
    id              uuid        PRIMARY KEY,
    org             text        NOT NULL,
    kind            text        NOT NULL,
    payload         jsonb       NOT NULL,
    canonical       bytea       NOT NULL,
    hash            bytea       NOT NULL CHECK (octet_length(hash) = 32),
    requested_by    text        NOT NULL,
    status          text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'applied', 'rejected', 'expired', 'cancelled')),
    created_at      timestamptz NOT NULL,
    expires_at      timestamptz NOT NULL,
    approvals       jsonb       NOT NULL DEFAULT '[]'::jsonb,
    idempotency_key text        NOT NULL,
    request_hash    bytea       NOT NULL,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CHECK (expires_at > created_at),
    UNIQUE (requested_by, idempotency_key)
);

-- the approvals queue pages by (created_at, id) newest first
CREATE INDEX change_requests_queue ON change_requests (created_at DESC, id DESC);

CREATE FUNCTION change_requests_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.org IS DISTINCT FROM OLD.org OR NEW.kind IS DISTINCT FROM OLD.kind
       OR NEW.payload IS DISTINCT FROM OLD.payload OR NEW.canonical IS DISTINCT FROM OLD.canonical OR NEW.hash IS DISTINCT FROM OLD.hash
       OR NEW.requested_by IS DISTINCT FROM OLD.requested_by OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.expires_at IS DISTINCT FROM OLD.expires_at OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
       OR NEW.request_hash IS DISTINCT FROM OLD.request_hash THEN
        RAISE EXCEPTION 'change_requests: only status, approvals and updated_at may change';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER change_requests_immutable BEFORE UPDATE ON change_requests FOR EACH ROW EXECUTE FUNCTION change_requests_immutable();

-- Least privilege: the core creates, reads and moves them (create, approve, reject, expire); no other service, and no zone role, reads or writes the table,
-- and nobody deletes a row.
GRANT SELECT, INSERT, UPDATE ON change_requests TO qv_core;
