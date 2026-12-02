-- The Gate clients the core has seen: for each client certificate name (spiffe://quorumvault/business/agentgate), when the certificate it presented
-- ends and when it last called the signing API. The core upserts a row on authenticated Gate calls (at most once a minute per client, off the request's
-- path); the console's health shows them with the days left; the worker serves qv_gate_cert_days_left from them and checks them every day, so an idle
-- Gate still alerts. A client that has not called for 14 days drops out of every view (health, the metric, the daily check). Informational: no decision reads it. No `org` column: one Vault serves one org.
CREATE TABLE gate_clients (
    name           text        PRIMARY KEY,
    cert_not_before timestamptz NOT NULL,
    cert_not_after timestamptz NOT NULL,
    first_seen_at  timestamptz NOT NULL DEFAULT now(),
    last_call_at   timestamptz NOT NULL
);
GRANT SELECT, INSERT, UPDATE ON gate_clients TO qv_core;
GRANT SELECT ON gate_clients TO qv_worker;
