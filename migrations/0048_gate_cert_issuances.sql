-- Gate client certificates issued from a CSR by the gate_cert flow (V12). One row per flow: the flow id is the key, so a flow that runs its issuing step twice (a crash, a lost lease)
-- finds the certificate the first run made and issues nothing again. The certificate and the issuing chain are PUBLIC; the CSR is kept only as a hash. No private key is ever
-- here: Gate makes its own and sends a CSR. The worker writes (it runs the flow); the core reads (the console shows it through the flow's result); nobody updates or deletes.
CREATE TABLE gate_cert_issuances (
    flow_id         uuid        PRIMARY KEY,
    client          text        NOT NULL CHECK (client ~ '^spiffe://quorumvault/business/agentgate-[a-z0-9-]{1,32}$'),
    serial          text        NOT NULL CHECK (serial <> ''),
    cert_not_before timestamptz NOT NULL,
    cert_not_after  timestamptz NOT NULL CHECK (cert_not_after > cert_not_before),
    cert_pem        text        NOT NULL CHECK (cert_pem LIKE '-----BEGIN CERTIFICATE-----%' AND cert_pem NOT LIKE '%PRIVATE KEY%'),
    ca_pem          text        NOT NULL,
    csr_sha256      bytea       NOT NULL CHECK (length(csr_sha256) = 32),
    requested_by    text        NOT NULL CHECK (requested_by <> ''),
    issued_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX gate_cert_issuances_client ON gate_cert_issuances (client, issued_at DESC);
GRANT SELECT, INSERT ON gate_cert_issuances TO qv_worker;
GRANT SELECT ON gate_cert_issuances TO qv_core;
-- the flow records the end of the certificate it issued against the client, so the expiry alert and metric (which read gate_clients) work before Gate's first call. The two
-- columns only: the registry columns stay the core's (gate_clients_guard), and the core's own observations keep using GREATEST.
GRANT UPDATE (cert_not_before, cert_not_after) ON gate_clients TO qv_worker;
