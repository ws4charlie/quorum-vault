-- The console API's health (GET /console/v1/health) says how far the audit chain is behind the outbox: how many audit rows are not chained and
-- how old the oldest is (auditchain.Behind). It needs three columns of outbox that qv_core could not read (only id, for ON CONFLICT DO NOTHING).
-- Column level: the payload, key and published_at stay unreadable to the core, so it still cannot read what an event holds.
GRANT SELECT (topic, created_at, chained_at) ON outbox TO qv_core;
