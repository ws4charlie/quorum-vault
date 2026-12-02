-- The last reconcile result, for the console's health (GET /console/v1/health). Reconcile reads the chain and the whole ledger, so one core replica
-- (the one that takes a Postgres advisory lock) refreshes it on a timer and every replica reads this one row. It is informational: nothing decides from it.
CREATE TABLE console_reconcile (
    id        integer PRIMARY KEY CHECK (id = 1),
    chain     text NOT NULL,
    clean     boolean,                       -- null: the last run failed, so the state is unknown
    height    bigint,
    scan_lag  bigint,
    at        timestamptz NOT NULL           -- when the run ended
);
GRANT SELECT, INSERT, UPDATE ON console_reconcile TO qv_core;
