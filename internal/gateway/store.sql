-- Replay guard: the signing zone's own record of what it signed. Applied by the
-- gateway at start, in a database the business zone cannot reach. Idempotent.

-- One row per intent ID, written when its first signature is released. "claims" lists what the transaction consumes
-- (the codec decides: EVM one claim, sender plus nonce); sender is the account it belongs to. nonce is the EVM-only
-- column of the first schema: it stays for the rows already written and is no longer written.
CREATE TABLE IF NOT EXISTS signed_intents (
    intent_id   text PRIMARY KEY,
    intent_hash bytea NOT NULL,
    kind        text NOT NULL,
    chain       text NOT NULL,
    asset       text NOT NULL,
    amount      numeric(78,0) NOT NULL,
    sender      text NOT NULL,
    nonce       numeric(20,0),
    created_at  timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS signed_intents_window ON signed_intents (chain, kind, created_at);
ALTER TABLE signed_intents ALTER COLUMN nonce DROP NOT NULL;
ALTER TABLE signed_intents ADD COLUMN IF NOT EXISTS claims text[];
-- The state of the sender's keyset generation in this guard's own view when the intent was admitted (EVM): the bound of a compromised generation's cancels counts only
-- those admitted under that state.
ALTER TABLE signed_intents ADD COLUMN IF NOT EXISTS gen_state text;
-- The generation of the account key the intent's inputs are under (Bitcoin): the bound of a compromised generation's cancels is per generation.
ALTER TABLE signed_intents ADD COLUMN IF NOT EXISTS gen_ref text;

-- One row per transaction digest. Reserved first (signature NULL), finished after signing. A transaction with several
-- signatures has one row per digest, all with the same payload_hash; a replacement adds rows with another payload_hash
-- and higher fees. "fees" are the fee components the codec compares (EVM: fee cap, tip); tip, fee_cap and nonce are the
-- EVM-only columns of the first schema, kept for rows already written.
CREATE TABLE IF NOT EXISTS signed_digests (
    digest      bytea PRIMARY KEY,
    intent_id   text NOT NULL REFERENCES signed_intents (intent_id),
    nonce       numeric(20,0),
    tip         numeric(78,0),
    fee_cap     numeric(78,0),
    signature   bytea,                    -- NULL while reserved: caps and claims are taken, signer not done
    reserved_at timestamptz NOT NULL,
    signed_at   timestamptz
);
ALTER TABLE signed_digests ALTER COLUMN signature DROP NOT NULL;
ALTER TABLE signed_digests ALTER COLUMN nonce DROP NOT NULL;
ALTER TABLE signed_digests ALTER COLUMN tip DROP NOT NULL;
ALTER TABLE signed_digests ALTER COLUMN fee_cap DROP NOT NULL;
ALTER TABLE signed_digests ADD COLUMN IF NOT EXISTS fees numeric(78,0)[];
-- VB3b Z3: the claims a subset version of a cancel spends (the anchor first), NULL for every other digest. Written at the reservation, never changed.
ALTER TABLE signed_digests ADD COLUMN IF NOT EXISTS subset_claims text[];
ALTER TABLE signed_digests ADD COLUMN IF NOT EXISTS payload_hash bytea;

-- Which intent owns a claim on a chain. A cancel takes over the claims of what it frees.
CREATE TABLE IF NOT EXISTS exclusive_claims (
    chain     text NOT NULL,
    claim     text NOT NULL,
    intent_id text NOT NULL REFERENCES signed_intents (intent_id),
    kind      text NOT NULL,
    PRIMARY KEY (chain, claim)
);

-- A claim carries a pin: an opaque string the codec sets (Bitcoin: the value of the input the claim names; EVM: none, the empty
-- string). A different pin on a claim that exists is refused. tx_identity is the codec's identity of the transaction a digest
-- belongs to (Bitcoin: the txid, which does not commit to input values); one identity has one payload hash.
ALTER TABLE signed_intents ADD COLUMN IF NOT EXISTS partition_id text;
-- A batch (one Bitcoin transaction paying several withdrawals) is one row under its own id, which holds the claims and the digests. Each member
-- withdrawal gets a row of its own too (kind 'withdrawal', no claims, batch_id = the batch), written when the batch is first reserved: the rows count
-- towards the hourly rate and the daily cap like any withdrawal, and the primary key makes a withdrawal id usable once, in one batch.
ALTER TABLE signed_intents ADD COLUMN IF NOT EXISTS batch_id text;
ALTER TABLE exclusive_claims ADD COLUMN IF NOT EXISTS pin text NOT NULL DEFAULT '';
ALTER TABLE signed_digests ADD COLUMN IF NOT EXISTS tx_identity text;
CREATE INDEX IF NOT EXISTS signed_digests_identity ON signed_digests (tx_identity) WHERE tx_identity IS NOT NULL;

-- The change of a transaction the zone signed (Bitcoin), as the zone itself parsed it: the facts a CPFP child is judged against (its size and fee, which output is
-- the change and what it holds). One row per transaction identity; written when the transaction's first digest is reserved, only for the intents that keep a
-- change (a withdrawal, a hot-to-cold move, a batch).
CREATE TABLE IF NOT EXISTS signed_parents (
    chain        text NOT NULL,
    txid         text NOT NULL,
    intent_id    text NOT NULL REFERENCES signed_intents (intent_id),
    partition_id text NOT NULL,
    vsize        bigint NOT NULL,
    fee          bigint NOT NULL,
    change_vout  integer NOT NULL,
    change_value bigint NOT NULL,
    PRIMARY KEY (chain, txid)
);

-- Upgrade of a guard database written by the nonce-only schema. Idempotent, and a no-op on a fresh database.
-- An EVM claim is "<sender>#<nonce>", the sender in the form the codec reports (checksum case).
UPDATE signed_intents SET claims = ARRAY[sender || '#' || nonce::text] WHERE claims IS NULL AND nonce IS NOT NULL;
UPDATE signed_digests SET fees = ARRAY[fee_cap, tip] WHERE fees IS NULL AND tip IS NOT NULL AND fee_cap IS NOT NULL;
DO $upgrade$
BEGIN
    IF to_regclass('nonce_claims') IS NOT NULL THEN
        INSERT INTO exclusive_claims (chain, claim, intent_id, kind)
            SELECT chain, sender || '#' || nonce::text, intent_id, kind FROM nonce_claims
            ON CONFLICT DO NOTHING;
        DROP TABLE nonce_claims;
    END IF;
END
$upgrade$;

-- The anchor of an intent (Bitcoin, VB3): the claim of input 0 of its first digest, when that digest asked for the anchor rule (the payload's anchor_rule).
-- A later digest of the intent must spend it as input 0 and may take claims nobody holds; a cancel of the intent must spend it and may leave out claims.
-- NULL: an intent recorded before the upgrade, or one that did not ask: it keeps the same-set rule. Written once, with the row.
ALTER TABLE signed_intents ADD COLUMN IF NOT EXISTS anchor text;

-- What the zone signed is never rewritten (VB3). A signed_intents row may change in two ways only: a batch member moving to the batch that resends it
-- (batch_id, on a withdrawal row), and claims written once over NULL (the upgrade of the nonce-only schema, above). An exclusive_claims row changes only
-- when a cancel takes it from the intent that held it (intent_id and kind, to a cancel; once). No row of either is deleted or truncated.
CREATE OR REPLACE FUNCTION signed_intents_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'signed_intents is never deleted or truncated';
    END IF;
    IF (to_jsonb(NEW) - 'batch_id' - 'claims') IS DISTINCT FROM (to_jsonb(OLD) - 'batch_id' - 'claims')
        OR (NEW.batch_id IS DISTINCT FROM OLD.batch_id AND OLD.kind <> 'withdrawal')
        OR (NEW.claims IS DISTINCT FROM OLD.claims AND OLD.claims IS NOT NULL) THEN
        RAISE EXCEPTION 'signed_intents %: a signed intent is not rewritten (only the batch of a withdrawal row, and claims once over NULL)', OLD.intent_id;
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER signed_intents_no_rewrite
    BEFORE UPDATE OR DELETE ON signed_intents
    FOR EACH ROW EXECUTE FUNCTION signed_intents_immutable();

CREATE OR REPLACE TRIGGER signed_intents_no_truncate
    BEFORE TRUNCATE ON signed_intents
    FOR EACH STATEMENT EXECUTE FUNCTION signed_intents_immutable();

CREATE OR REPLACE FUNCTION exclusive_claims_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'exclusive_claims is never deleted or truncated';
    END IF;
    IF (to_jsonb(NEW) - 'intent_id' - 'kind') IS DISTINCT FROM (to_jsonb(OLD) - 'intent_id' - 'kind') THEN
        RAISE EXCEPTION 'exclusive_claims %: only the holder and the kind of a claim change', OLD.claim;
    END IF;
    -- A cancel takes a claim from the intent that holds it.
    IF NEW.kind = 'cancel' AND OLD.kind NOT IN ('cancel', 'released') AND NEW.intent_id <> OLD.intent_id THEN
        RETURN NEW;
    END IF;
    -- VB3b: a claim of an anchored intent is released once a cancel holds that intent's anchor. Deliberately not "once the cancel's signature is
    -- recorded": a cosigner never records its own signature and releases at its Decide admit of the cancel. That is safe because every version of the
    -- intent and the cancel spend the anchor, so at most one of them confirms, and the gateway (party A) takes part in every signing of the cancel.
    IF NEW.kind = 'released' AND OLD.kind NOT IN ('cancel', 'released') AND NEW.intent_id = OLD.intent_id AND EXISTS (
        SELECT 1 FROM signed_intents x JOIN exclusive_claims a ON a.chain = OLD.chain AND a.claim = x.anchor AND a.kind = 'cancel'
        WHERE x.intent_id = OLD.intent_id AND x.anchor IS NOT NULL) THEN
        RETURN NEW;
    END IF;
    -- VB3b Z3: a cancel's own claim is released, under the cancel, once a subset version of it is signed, only when that cancel holds an anchored
    -- intent's anchor and the claim is not that anchor.
    IF OLD.kind = 'cancel' AND NEW.kind = 'released' AND NEW.intent_id = OLD.intent_id AND EXISTS (
        SELECT 1 FROM signed_intents x JOIN exclusive_claims a ON a.chain = x.chain AND a.claim = x.anchor AND a.kind = 'cancel' AND a.intent_id = OLD.intent_id
        WHERE x.chain = OLD.chain AND x.anchor IS NOT NULL AND x.anchor <> OLD.claim) THEN
        RETURN NEW;
    END IF;
    -- A released claim is free: another intent takes it, a cancel included (VB3b-fix1 P3-4: a compromised generation's cancel whose inputs are all
    -- released takes them as it would take never-claimed ones; the decider admits it as a cancel with no claims).
    IF OLD.kind = 'released' AND NEW.kind <> 'released' AND NEW.intent_id <> OLD.intent_id THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'exclusive_claims %: the only changes of a claim are a cancel taking it, its release after the cancel of its anchored intent, the release of a non-anchor claim of such a cancel after its subset version, and an intent or a cancel taking a released claim', OLD.claim;
END;
$$;

CREATE OR REPLACE TRIGGER exclusive_claims_no_rewrite
    BEFORE UPDATE OR DELETE ON exclusive_claims
    FOR EACH ROW EXECUTE FUNCTION exclusive_claims_immutable();

CREATE OR REPLACE TRIGGER exclusive_claims_no_truncate
    BEFORE TRUNCATE ON exclusive_claims
    FOR EACH STATEMENT EXECUTE FUNCTION exclusive_claims_immutable();

-- A signed digest's facts never change: its intent, fees, payload hash and transaction identity are what later digests are judged against (the
-- fee of every anchored replacement must be higher than every earlier one). The only updates: reserved_at refreshed while the digest is unsigned,
-- the signature (and signed_at) written once, and fees written once over NULL (the nonce upgrade above). The parent record of a child (CPFP) is
-- written once. These guard against a bug of this code; the guard role owns its tables, so they do not stop a party whose role is taken over.
CREATE OR REPLACE FUNCTION signed_digests_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP <> 'UPDATE' THEN
        RAISE EXCEPTION 'signed_digests is never deleted or truncated';
    END IF;
    IF (to_jsonb(NEW) - 'reserved_at' - 'signature' - 'signed_at' - 'fees') IS DISTINCT FROM (to_jsonb(OLD) - 'reserved_at' - 'signature' - 'signed_at' - 'fees')
        OR (NEW.reserved_at IS DISTINCT FROM OLD.reserved_at AND OLD.signature IS NOT NULL)
        OR ((NEW.signature IS DISTINCT FROM OLD.signature OR NEW.signed_at IS DISTINCT FROM OLD.signed_at) AND OLD.signature IS NOT NULL)
        OR (NEW.fees IS DISTINCT FROM OLD.fees AND OLD.fees IS NOT NULL) THEN
        RAISE EXCEPTION 'signed_digests %: a signed digest is not rewritten (only reserved_at while unsigned, the signature once, fees once over NULL)', encode(OLD.digest, 'hex');
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER signed_digests_no_rewrite
    BEFORE UPDATE OR DELETE ON signed_digests
    FOR EACH ROW EXECUTE FUNCTION signed_digests_immutable();

CREATE OR REPLACE TRIGGER signed_digests_no_truncate
    BEFORE TRUNCATE ON signed_digests
    FOR EACH STATEMENT EXECUTE FUNCTION signed_digests_immutable();

CREATE OR REPLACE FUNCTION signed_parents_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'signed_parents is written once: never updated, deleted or truncated';
END;
$$;

CREATE OR REPLACE TRIGGER signed_parents_no_rewrite
    BEFORE UPDATE OR DELETE ON signed_parents
    FOR EACH ROW EXECUTE FUNCTION signed_parents_immutable();

CREATE OR REPLACE TRIGGER signed_parents_no_truncate
    BEFORE TRUNCATE ON signed_parents
    FOR EACH STATEMENT EXECUTE FUNCTION signed_parents_immutable();

-- The zone's own hash-chained audit log (same shape as the business database's, see internal/audit): every decision, signed or
-- refused, in this database, so it does not depend on the business zone being up or honest. Append-only by trigger.
CREATE TABLE IF NOT EXISTS audit_log (
    seq        bigserial PRIMARY KEY,
    at         timestamptz NOT NULL,
    actor      text NOT NULL,
    type       text NOT NULL,
    request_id uuid,
    wallet_id  uuid,
    key_id     uuid,
    payload    jsonb,
    prev_hash  bytea NOT NULL,
    hash       bytea NOT NULL,
    source_id  uuid UNIQUE
);
-- The write-off verifier looks up the last verdict of each pending change every round (writeoff.go PriorWriteoffVerdict): a partial index keeps it off the
-- whole chain.
CREATE INDEX IF NOT EXISTS audit_log_writeoff_verdict ON audit_log ((payload ->> 'change_id'), seq) WHERE type IN ('writeoff.verified', 'writeoff.refused');
CREATE INDEX IF NOT EXISTS audit_log_parked_verdict ON audit_log ((payload ->> 'change_id'), seq) WHERE type IN ('parked.verified', 'parked.refused');

CREATE OR REPLACE FUNCTION audit_log_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END;
$$;

CREATE OR REPLACE TRIGGER audit_log_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();

CREATE OR REPLACE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();

-- The operators' preferred signing pair for the 2-of-3 keysets (see route.go). Every row carries the signatures of configured, enabled approvers
-- over (pair, seq, signed_at); the gateway checks them again every time it reads a row, so a row written by anyone else is ignored. Append-only.
CREATE TABLE IF NOT EXISTS mpc_route_changes (
    seq        bigint PRIMARY KEY,
    pair       text NOT NULL,
    signed_at  bigint NOT NULL,
    signatures jsonb NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE OR REPLACE TRIGGER mpc_route_changes_no_update_delete
    BEFORE UPDATE OR DELETE ON mpc_route_changes
    FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();

-- Signed changes of the Bitcoin fee caps (see internal/chain/btc/feecaps.go). Every row carries the signatures of configured approvers over
-- (chain, caps, seq, signed_at); the zone checks them again every time it reads a row, so a row written by anyone else is ignored. Append-only.
CREATE TABLE IF NOT EXISTS btc_fee_cap_changes (
    chain           text   NOT NULL,
    seq             bigint NOT NULL CHECK (seq >= 1),
    max_tx_fee_sats bigint NOT NULL CHECK (max_tx_fee_sats > 0),
    max_fee_rate    bigint NOT NULL CHECK (max_fee_rate > 0),
    signed_at       bigint NOT NULL,
    signatures      jsonb  NOT NULL,
    applied_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (chain, seq)
);

CREATE OR REPLACE TRIGGER btc_fee_cap_changes_no_update_delete
    BEFORE UPDATE OR DELETE ON btc_fee_cap_changes
    FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();

-- Signed changes of the approver set (see approvers.go). Every row carries the signatures of configured operators over (action, name, the approver
-- entry of an enrolment, seq, signed_at); the zone checks them again every time it reads the log, so a row written by anyone else is ignored. The
-- gateway and every cosigner keep their own copy. Append-only; seq is not unique on purpose, so a forged row cannot take a sequence number from a
-- real change.
CREATE TABLE IF NOT EXISTS approver_changes (
    id         bigserial PRIMARY KEY,
    seq        bigint NOT NULL CHECK (seq >= 1),
    action     text   NOT NULL,
    name       text   NOT NULL,
    approver   jsonb,
    signed_at  bigint NOT NULL,
    signatures jsonb  NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE OR REPLACE TRIGGER approver_changes_no_update_delete
    BEFORE UPDATE OR DELETE ON approver_changes
    FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();

CREATE OR REPLACE TRIGGER approver_changes_no_truncate
    BEFORE TRUNCATE ON approver_changes
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();

-- Signed changes of the keyset states of the hot shards (see keysets.go). Every row carries the signatures of configured operators over (action,
-- shard, generation, address, successor, caps, seq, signed_at); the zone checks them again every time it reads the log, so a row written by anyone
-- else is ignored. The gateway and every cosigner keep their own copy. Append-only; seq is not unique on purpose, so a forged row cannot take a
-- sequence number from a real change.
CREATE TABLE IF NOT EXISTS keyset_changes (
    id         bigserial PRIMARY KEY,
    seq        bigint NOT NULL CHECK (seq >= 1),
    action     text   NOT NULL,
    shard      text   NOT NULL,
    generation integer NOT NULL,
    address    text   NOT NULL DEFAULT '',
    successor  integer NOT NULL DEFAULT 0,
    caps       jsonb,
    signed_at  bigint NOT NULL,
    signatures jsonb  NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);

-- How to sign with a candidate generation (see KeysetChange): empty when the change names none.
ALTER TABLE keyset_changes ADD COLUMN IF NOT EXISTS key_ref text NOT NULL DEFAULT '';
ALTER TABLE keyset_changes ADD COLUMN IF NOT EXISTS public_key text NOT NULL DEFAULT '';
ALTER TABLE keyset_changes ADD COLUMN IF NOT EXISTS window_seconds bigint NOT NULL DEFAULT 0;

CREATE OR REPLACE TRIGGER keyset_changes_no_update_delete
    BEFORE UPDATE OR DELETE ON keyset_changes
    FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();

CREATE OR REPLACE TRIGGER keyset_changes_no_truncate
    BEFORE TRUNCATE ON keyset_changes
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();

-- Signed versions of the Gate setting (see gate.go): which wallets pay only with a Gate credential, the Gate keys, the audience, the clock limits and
-- the fast-lane limits. Every row carries the signatures of configured operators over (version, signed_at, setting); the zone checks them again every
-- time it reads the log, so a row written by anyone else is ignored. The gateway and every cosigner keep their own copy. Append-only; version is not
-- unique on purpose, so a forged row cannot take a version number from a real change.
CREATE TABLE IF NOT EXISTS gate_setting_changes (
    id         bigserial PRIMARY KEY,
    version    bigint NOT NULL CHECK (version >= 1),
    setting    jsonb  NOT NULL,
    signed_at  bigint NOT NULL,
    signatures jsonb  NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);

-- A version that arrived as a change envelope (gate_envelope.go): the console's change request, its canonical bytes and the operators' approvals. Then
-- setting and signed_at repeat what the bytes say (ordering only: the zone reads the bytes) and signatures is empty.
ALTER TABLE gate_setting_changes ADD COLUMN IF NOT EXISTS envelope jsonb;

CREATE OR REPLACE TRIGGER gate_setting_changes_no_update_delete
    BEFORE UPDATE OR DELETE ON gate_setting_changes
    FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();

CREATE OR REPLACE TRIGGER gate_setting_changes_no_truncate
    BEFORE TRUNCATE ON gate_setting_changes
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();

-- The shard records this checker accepted (shards.go, V14a): the console's shard_activation change as an envelope (the bytes and the operators' approvals). The zone reads the BYTES at every
-- read (verified, folded in version order), so a row written by anyone else is ignored. Append-only, like gate_setting_changes; version is not unique on purpose.
CREATE TABLE IF NOT EXISTS shard_changes (
    id         bigserial PRIMARY KEY,
    version    bigint NOT NULL CHECK (version >= 1),
    envelope   jsonb  NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT now()
);

-- what the checker recorded at apply (V14a fix2): the approver quorum it required and the approver log's sequence it judged by. The fold holds a stored record to these, not to today's approvers or tiers.
ALTER TABLE shard_changes ADD COLUMN IF NOT EXISTS quorum int;
ALTER TABLE shard_changes ADD COLUMN IF NOT EXISTS approver_seq bigint;

CREATE OR REPLACE TRIGGER shard_changes_no_update_delete
    BEFORE UPDATE OR DELETE ON shard_changes
    FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();

CREATE OR REPLACE TRIGGER shard_changes_no_truncate
    BEFORE TRUNCATE ON shard_changes
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();

-- The Gate credentials this checker accepted (see gaterule.go): one row per credential_id, written in the guard transaction that reserves the payment, so
-- it commits or rolls back with the claim. A second use of the id is refused (replayed); the same payload again (a retry of the same digest) writes
-- nothing. Only accepted credentials are written: a refusal is in the audit log, so a forged credential cannot burn a real credential_id. The rows are
-- also the fast-lane counts (amount per wallet and asset over the last hour and day, at signing time). Pruned when keep_until has passed (expires_at +
-- skew + 1 day, and never sooner than a day after signing).
CREATE TABLE IF NOT EXISTS gate_credentials_used (
    credential_id  text PRIMARY KEY,
    payload_digest bytea NOT NULL,
    intent_id      text NOT NULL,
    wallet_id      text NOT NULL,
    chain          text NOT NULL,          -- CAIP-2, as in the credential
    asset          text NOT NULL,          -- "native" or the token address, as in the credential
    asset_symbol   text NOT NULL,          -- the zone's name of the asset (the fast-lane limits are per symbol)
    payee          text NOT NULL,
    amount         numeric(78,0) NOT NULL,
    decision       text NOT NULL,          -- 'accepted'
    checker        text NOT NULL,          -- qv-gateway or qv-cosigner
    expires_at     bigint NOT NULL,        -- the credential's, unix seconds
    signed_at      timestamptz NOT NULL,
    keep_until     timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS gate_credentials_used_lane ON gate_credentials_used (wallet_id, asset_symbol, signed_at);
CREATE INDEX IF NOT EXISTS gate_credentials_used_keep ON gate_credentials_used (keep_until);
