-- V14c fix1: a shard_activation change the core will never register, written by the CORE only. The zone applied the record (it cannot be undone), and the core refused it at registration
-- (its own checks, or the hook that registers a Gate onboarding's client and wallet): without a row here the flow that proposed it waits for the registry for ever, holds the "one shard flow at
-- a time" rule, and cancel is refused after the ceremony. With the row the flow's registry step fails with registration_refused and the reason, and the operators start a new flow.
-- The worker can read it (its steps fail from it) and cannot write it: a worker that could write it could fail another flow, and one that could not read it could not tell the flow.
CREATE TABLE shard_refusals (
    change_id  uuid PRIMARY KEY REFERENCES change_requests (id),
    org        text NOT NULL,
    source     text NOT NULL CHECK (source IN ('core', 'hook')), -- core: the core's checks refused the record; hook: the shard was registered and what hangs on it was refused
    reason     text NOT NULL CHECK (reason <> ''),
    created_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT ON shard_refusals TO qv_core, qv_worker;
GRANT INSERT ON shard_refusals TO qv_core;

CREATE FUNCTION shard_refusals_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NOT EXISTS (SELECT 1 FROM change_requests WHERE id = NEW.change_id AND kind = 'shard_activation' AND org = NEW.org) THEN
            RAISE EXCEPTION 'shard_refusals: change % is not a shard_activation change of org %', NEW.change_id, NEW.org;
        END IF;
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'shard_refusals: a refusal is never changed or deleted';
END $$;
CREATE TRIGGER shard_refusals_guard BEFORE INSERT OR UPDATE OR DELETE ON shard_refusals FOR EACH ROW EXECUTE FUNCTION shard_refusals_guard();
CREATE TRIGGER shard_refusals_no_truncate BEFORE TRUNCATE ON shard_refusals FOR EACH STATEMENT EXECUTE FUNCTION shard_refusals_guard();
