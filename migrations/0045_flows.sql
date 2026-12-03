-- The flow engine of the operator console (internal/flow; POST /console/v1/flows). A flow is a resumable, ordered list of steps that the worker runs;
-- the row is the record, so a crash or a restart loses nothing and the console only ever reads it.
--
-- flows.status: running | waiting | succeeded | failed | cancelled.
--   running   created, or a step was just finished or retried: the worker has work to do.
--   waiting   the current step waits for data (an approval quorum, a balance seen, a timer): the worker looks again every few seconds.
--   succeeded every step is done or skipped. Final.
--   failed    a step failed; an operator retries that step (POST .../steps/{name}/retry) or cancels the flow.
--   cancelled an operator cancelled it before any irreversible step started. Final.
-- Moves: running -> waiting | succeeded | failed | cancelled; waiting -> running | failed | cancelled; failed -> running (retry) | cancelled.
--
-- flow_steps.status: pending | running | waiting | done | failed | skipped. The steps of a flow are all written when it is created, in order.
-- A step is idempotent, keyed by (flow_id, name): a done step is never run again and its stored result is what later steps read.
CREATE TABLE flows (
    id              uuid        PRIMARY KEY,
    org             text        NOT NULL CHECK (org <> ''),
    kind            text        NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_]{0,62}$'),
    params          jsonb       NOT NULL,
    requested_by    text        NOT NULL CHECK (requested_by <> ''),
    status          text        NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'waiting', 'succeeded', 'failed', 'cancelled')),
    current_step    text,
    idempotency_key text        NOT NULL CHECK (idempotency_key <> ''),
    request_hash    bytea       NOT NULL, -- SHA-256 of the canonical request (kind and params): the same key with another body is a 409
    -- scheduling, written by the worker only: next_run_at is when the flow may be looked at again; a lease says one worker has it (a crashed
    -- worker's lease runs out and another takes over, and the step it was in is run again: steps are idempotent)
    next_run_at     timestamptz NOT NULL DEFAULT now(),
    lease_owner     text,
    lease_until     timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (requested_by, idempotency_key)
);
-- the console's list: one org, newest first, paged on (created_at, id)
CREATE INDEX flows_org_created ON flows (org, created_at DESC, id DESC);
-- the worker's pick
CREATE INDEX flows_runnable ON flows (next_run_at) WHERE status IN ('running', 'waiting');

CREATE TABLE flow_steps (
    flow_id      uuid        NOT NULL REFERENCES flows (id),
    seq          int         NOT NULL CHECK (seq >= 1),
    name         text        NOT NULL CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
    status       text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'waiting', 'done', 'failed', 'skipped')),
    irreversible boolean     NOT NULL DEFAULT false, -- once such a step has started the flow cannot be cancelled (what it did cannot be undone)
    attempt      int         NOT NULL DEFAULT 0,
    started_at   timestamptz,
    finished_at  timestamptz,
    result       jsonb,
    error_code   text,
    error_msg    text,
    PRIMARY KEY (flow_id, seq),
    UNIQUE (flow_id, name)
);

-- A finished flow does not move again (the grants already keep every service off the other columns).
CREATE FUNCTION flows_final() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status IN ('succeeded', 'cancelled') AND NEW.status IS DISTINCT FROM OLD.status THEN
        RAISE EXCEPTION 'flow % is % and cannot change', OLD.id, OLD.status USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER flows_final BEFORE UPDATE ON flows FOR EACH ROW EXECUTE FUNCTION flows_final();

-- The core creates a flow with its steps, and retries or cancels it (status and the step columns an operator's action changes); it never writes the
-- scheduling columns. The worker runs it: it changes status, the current step, the scheduling columns and the step's outcome, and creates nothing.
-- Neither deletes, and no other service sees the tables.
GRANT SELECT, INSERT ON flows, flow_steps TO qv_core;
GRANT UPDATE (status, current_step, next_run_at, updated_at) ON flows TO qv_core;
GRANT UPDATE (status, started_at, finished_at, error_code, error_msg) ON flow_steps TO qv_core;
GRANT SELECT ON flows, flow_steps TO qv_worker;
GRANT UPDATE (status, current_step, next_run_at, lease_owner, lease_until, updated_at) ON flows TO qv_worker;
GRANT UPDATE (status, attempt, started_at, finished_at, result, error_code, error_msg) ON flow_steps TO qv_worker;
