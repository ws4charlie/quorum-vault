-- The balance cache of the console's wallet list (GET /console/v1/wallets). The worker reads the chain every 30-60 s for every hot, Gate and cold
-- address and writes the result here; the core only reads it, so a page never waits for the node. One row per address and asset (the asset's symbol in
-- the business config). as_of_block is the safe head the balance was read at. Informational: nothing decides from it.
CREATE TABLE wallet_balances (
    address     text        NOT NULL,
    asset       text        NOT NULL,
    amount      numeric(78,0) NOT NULL CHECK (amount >= 0),
    as_of_block bigint      NOT NULL CHECK (as_of_block >= 0),
    polled_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (address, asset)
);
GRANT SELECT ON wallet_balances TO qv_core;
GRANT SELECT, INSERT, UPDATE, DELETE ON wallet_balances TO qv_worker;
