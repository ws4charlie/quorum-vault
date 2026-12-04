-- Assisted steps (V13b): a step that waits for a console-admin to confirm that something was done outside the Vault (a config applied and the pods restarted, an
-- IdP client made by hand). The step's definition says it is assisted (flow_steps.assisted, set when the flow is created); the console-admin's confirmation is a row of its own
-- that only the core writes and only for an assisted step (the trigger holds that whatever the code does). The step itself re-verifies what it can after the
-- confirmation: the row says an admin SAID it was done, never that it is.
ALTER TABLE flow_steps ADD COLUMN assisted boolean NOT NULL DEFAULT false;

CREATE TABLE flow_confirmations (
    flow_id      uuid        NOT NULL,
    step         text        NOT NULL,
    confirmed_by text        NOT NULL CHECK (confirmed_by <> ''),
    confirmed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (flow_id, step),
    FOREIGN KEY (flow_id, step) REFERENCES flow_steps (flow_id, name)
);

CREATE FUNCTION flow_confirmations_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE a boolean;
BEGIN
    SELECT assisted INTO a FROM flow_steps WHERE flow_id = NEW.flow_id AND name = NEW.step;
    IF a IS NOT TRUE THEN
        RAISE EXCEPTION 'step %/% is not an assisted step: nothing to confirm', NEW.flow_id, NEW.step USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER flow_confirmations_guard BEFORE INSERT ON flow_confirmations FOR EACH ROW EXECUTE FUNCTION flow_confirmations_guard();

-- Written by the core (a console-admin's call), read by the worker's step; neither changes or deletes one.
GRANT SELECT, INSERT ON flow_confirmations TO qv_core;
GRANT SELECT ON flow_confirmations TO qv_worker;
