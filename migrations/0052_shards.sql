-- The core's registry of hot shards the signing zone added by a signed record (V14b). The zone applies a shard_activation change (0051); once the gateway, both cosigners and every live gateway
-- replica report it (shard_change_in_force), the CORE registers the shard here, after checking the change's bytes itself. The core's flows (withdrawals, refills, reconcile) then read the shards of
-- the configuration PLUS this table.
--
-- Only the core writes it, and the database holds the rule the core's code also checks: a row can be inserted only for a shard_activation change that is in force, and it must say what the change's
-- payload says (chain, index, use, keyset, public key, address, partitions, version). The worker can read it and nothing else: it has no INSERT, and a row is never updated or deleted (retiring a
-- shard is a later step). The worker can write the cosigners' zone_status rows, so the in-force rule itself requires the gateway's rows and the core's own chain hash (0051).
CREATE TABLE shards (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org        text   NOT NULL,
    chain      text   NOT NULL,
    idx        int    NOT NULL CHECK (idx >= 1),
    use        text   NOT NULL CHECK (use IN ('withdrawals', 'gate')),
    keyset_id  text   NOT NULL,
    public_key text   NOT NULL,
    address    text   NOT NULL,
    partitions text[] NOT NULL CHECK (cardinality(partitions) >= 1),
    version    bigint NOT NULL CHECK (version >= 1),
    status     text   NOT NULL DEFAULT 'active' CHECK (status IN ('active')),
    change_id  uuid   NOT NULL UNIQUE REFERENCES change_requests (id),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org, chain, idx),
    UNIQUE (org, chain, address),
    UNIQUE (org, chain, keyset_id),
    UNIQUE (org, chain, version)
);
GRANT SELECT ON shards TO qv_core, qv_worker;
GRANT INSERT ON shards TO qv_core;

CREATE FUNCTION shards_insert_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE c change_requests%ROWTYPE; p jsonb;
BEGIN
    SELECT * INTO c FROM change_requests WHERE id = NEW.change_id;
    IF NOT FOUND OR c.kind <> 'shard_activation' THEN
        RAISE EXCEPTION 'shards: change % is not a shard_activation change', NEW.change_id;
    END IF;
    IF c.org <> NEW.org THEN RAISE EXCEPTION 'shards: the change is of another org'; END IF;
    IF NOT COALESCE(shard_change_in_force(NEW.change_id), false) THEN
        RAISE EXCEPTION 'shards: the zone does not report change % in force (the gateway, both cosigners and every live gateway replica)', NEW.change_id;
    END IF;
    p := c.payload -> 'shard';
    IF (c.payload ->> 'version')::bigint <> NEW.version OR p ->> 'chain' <> NEW.chain OR (p ->> 'index')::int <> NEW.idx OR p ->> 'use' <> NEW.use
       OR p ->> 'keyset_id' <> NEW.keyset_id OR lower(p ->> 'public_key') <> lower(NEW.public_key) OR lower(p ->> 'address') <> lower(NEW.address) THEN
        RAISE EXCEPTION 'shards: the row does not say what the change''s payload says';
    END IF;
    IF (SELECT coalesce(array_agg(x ORDER BY x), '{}') FROM jsonb_array_elements_text(p -> 'partitions') x) <> (SELECT coalesce(array_agg(x ORDER BY x), '{}') FROM unnest(NEW.partitions) x) THEN
        RAISE EXCEPTION 'shards: the partitions are not the change''s';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER shards_insert_guard BEFORE INSERT ON shards FOR EACH ROW EXECUTE FUNCTION shards_insert_guard();

CREATE FUNCTION shards_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'shards: a registered shard is never changed or deleted'; END $$;
CREATE TRIGGER shards_no_update_delete BEFORE UPDATE OR DELETE ON shards FOR EACH ROW EXECUTE FUNCTION shards_immutable();
CREATE TRIGGER shards_no_truncate BEFORE TRUNCATE ON shards FOR EACH STATEMENT EXECUTE FUNCTION shards_immutable();
