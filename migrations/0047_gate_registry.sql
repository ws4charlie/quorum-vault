-- The Gate registry (V10, D3 part 1 and D4): which Gate clients exist and which wallets each may use, in the database instead of the core's config.
--
-- gate_clients (0042) keeps what the core has SEEN of a client certificate; it now also says which clients are REGISTERED: a row with registered_at set is a known
-- client of an org, `active` or `disabled`. A certificate that is not a registered, active client is refused by the signing API whatever else is true. A row that was
-- only observed (registered_at NULL) counts for nothing. A client registered before it ever called has no certificate to show yet: its certificate columns hold the
-- epoch and its last call is the epoch (it drops out of the health view and the alerts until it calls, as an idle client does).
--
-- gate_wallets: one row per Gate-governed wallet: its id (a UUIDv4 AgentGate mints), a name, the chain, the hot partition that pays, the address (unknown until the
-- keyset exists: NULL, then set once), `active` or `disabled`, and the one client that may use it (gate_client). No row is ever deleted; the status moves between
-- active and disabled only, and nothing else of a row changes except the address, once. Only the core writes these tables.
ALTER TABLE gate_clients ADD COLUMN org text;
ALTER TABLE gate_clients ADD COLUMN status text CHECK (status IN ('active', 'disabled'));
ALTER TABLE gate_clients ADD COLUMN registered_at timestamptz;
ALTER TABLE gate_clients ADD COLUMN registered_by text;
ALTER TABLE gate_clients ADD CONSTRAINT gate_clients_registered CHECK ((registered_at IS NULL) = (org IS NULL) AND (registered_at IS NULL) = (status IS NULL) AND (registered_at IS NULL) = (registered_by IS NULL));

CREATE TABLE gate_wallets (
    wallet_id   text        PRIMARY KEY CHECK (wallet_id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
    org         text        NOT NULL CHECK (org <> ''),
    name        text        NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,63}$'),
    chain       text        NOT NULL CHECK (chain <> ''),
    partition   text        NOT NULL CHECK (partition <> ''),
    address     text        CHECK (address IS NULL OR address ~ '^0x[0-9a-f]{40}$'),
    status      text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    gate_client text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    created_by  text        NOT NULL CHECK (created_by <> ''),
    UNIQUE (org, name),
    UNIQUE (org, partition)
);
-- one address, one wallet, per chain
CREATE UNIQUE INDEX gate_wallets_address ON gate_wallets (chain, address) WHERE address IS NOT NULL;
CREATE INDEX gate_wallets_client ON gate_wallets (gate_client);
CREATE INDEX gate_wallets_page ON gate_wallets (org, created_at DESC, wallet_id DESC);

-- A wallet is bound to a REGISTERED client of its own org, which is checked when the row is written.
CREATE FUNCTION gate_wallets_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'active' THEN RAISE EXCEPTION 'gate_wallets: a wallet starts active'; END IF;
        IF NOT EXISTS (SELECT 1 FROM gate_clients c WHERE c.name = NEW.gate_client AND c.registered_at IS NOT NULL AND c.org = NEW.org) THEN
            RAISE EXCEPTION 'gate_wallets: the client % is not a registered client of org %', NEW.gate_client, NEW.org;
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.wallet_id IS DISTINCT FROM OLD.wallet_id OR NEW.org IS DISTINCT FROM OLD.org OR NEW.name IS DISTINCT FROM OLD.name OR NEW.chain IS DISTINCT FROM OLD.chain
       OR NEW.partition IS DISTINCT FROM OLD.partition OR NEW.gate_client IS DISTINCT FROM OLD.gate_client OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.created_by IS DISTINCT FROM OLD.created_by THEN
        RAISE EXCEPTION 'gate_wallets: only the status (active <-> disabled) and, once, the address may change';
    END IF;
    IF NEW.address IS DISTINCT FROM OLD.address AND OLD.address IS NOT NULL THEN
        RAISE EXCEPTION 'gate_wallets: the address is set once';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER gate_wallets_guard BEFORE INSERT OR UPDATE ON gate_wallets FOR EACH ROW EXECUTE FUNCTION gate_wallets_guard();

CREATE FUNCTION gate_registry_no_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '%: nothing is deleted from the Gate registry; disable it', TG_TABLE_NAME;
END $$;
CREATE TRIGGER gate_wallets_no_delete BEFORE DELETE ON gate_wallets FOR EACH ROW EXECUTE FUNCTION gate_registry_no_delete();
CREATE TRIGGER gate_clients_no_delete BEFORE DELETE ON gate_clients FOR EACH ROW EXECUTE FUNCTION gate_registry_no_delete();
CREATE TRIGGER gate_wallets_no_truncate BEFORE TRUNCATE ON gate_wallets FOR EACH STATEMENT EXECUTE FUNCTION gate_registry_no_delete();

-- The registry columns of gate_clients: written once at registration, then only the status moves (active <-> disabled).
CREATE FUNCTION gate_clients_guard() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF OLD.registered_at IS NULL THEN
        RETURN NEW; -- an observation row, or its registration
    END IF;
    IF NEW.org IS DISTINCT FROM OLD.org OR NEW.registered_at IS DISTINCT FROM OLD.registered_at OR NEW.registered_by IS DISTINCT FROM OLD.registered_by THEN
        RAISE EXCEPTION 'gate_clients: a registered client keeps its org and its registration';
    END IF;
    IF NEW.status IS NULL THEN
        RAISE EXCEPTION 'gate_clients: a registered client is active or disabled';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER gate_clients_guard BEFORE UPDATE ON gate_clients FOR EACH ROW EXECUTE FUNCTION gate_clients_guard();

-- Least privilege: the core writes the registry (the signing API reads it on every call; the console's reads run in the core); the worker only reads (its metric
-- and daily check); nobody else sees it, and nobody deletes.
GRANT SELECT, INSERT ON gate_wallets TO qv_core;
GRANT UPDATE (status, address) ON gate_wallets TO qv_core;
GRANT SELECT ON gate_wallets TO qv_worker;
-- (the core already holds UPDATE on gate_clients from 0042; a column grant would add nothing, so there is none: the registry columns are protected by gate_clients_guard)

-- A Gate request row now names the client that made it: its stored answer (or the wait on its job) is read again only by that client, whatever the registry says
-- later (a wallet disabled after the request does not turn a retry into a refusal), and never by another client. NULL: a row from before V10, which was the legacy
-- client's.
ALTER TABLE gate_requests ADD COLUMN gate_client text;
