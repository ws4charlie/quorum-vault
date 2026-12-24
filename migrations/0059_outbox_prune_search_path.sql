-- outbox_prune (0025) is SECURITY DEFINER with `search_path = pg_catalog, public`: pg_temp is not listed, so Postgres searches it FIRST for relations, and a caller (the relay's role) could shadow
-- `outbox` with a temp table and have the function, running with the owner's rights, act on that. The house rule (0046 and later) is `pg_catalog, public, pg_temp`: pg_temp last.
-- 0025 stays as it was (migrations are immutable); this one pins the function. No other SECURITY DEFINER function breaks the rule (migrations/searchpath_test.go checks every one).
ALTER FUNCTION outbox_prune(interval, int) SET search_path = pg_catalog, public, pg_temp;
