package btc

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/chain"
)

// PC0: BatchGone proves a cancelled batch can have paid nobody only from the chain: its cancel buried at Confirmations (not SpendConfirmations), and
// an input in common with every version (attempts and the send track's sign jobs). Anything else, or a node that cannot answer, fails closed.
func TestBatchGone(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name   string
		prep   func(e *wEnv, version, cancel, other string)
		ok     bool
		node   bool   // the node is down
		reason string // in the error
	}{
		{"cancel at depth", func(e *wEnv, v, k, _ string) { e.node.txs[k] = int64(e.a.cfg.Confirmations) }, true, false, ""},
		{"cancel below depth", func(e *wEnv, v, k, _ string) { e.node.txs[k] = int64(e.a.cfg.Confirmations) - 1 }, false, false, "confirmations"},
		{"cancel in the mempool", func(e *wEnv, v, k, _ string) { e.node.txs[k] = 0 }, false, false, "mempool"},
		{"cancel missing", func(e *wEnv, v, k, _ string) {}, false, false, "not known to the node"},
		{"a version mined", func(e *wEnv, v, k, _ string) { e.node.txs[v] = 3 }, false, false, "btc-deep-reorg"},
		{"cancel at depth, the version also in a sign job per input (a1, a1.1)", func(e *wEnv, v, k, _ string) {
			e.node.txs[k] = int64(e.a.cfg.Confirmations)
			for _, q := range []string{
				`INSERT INTO assets (chain, symbol, decimals) VALUES ('btc-t','BTC',8) ON CONFLICT DO NOTHING`,
				`INSERT INTO partitions (id, entity, chain, asset, tier, pool, shard) VALUES ('` + wPart + `','qv-us','btc-t','BTC','hot','omnibus',0) ON CONFLICT DO NOTHING`,
				`INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status) SELECT 'batch:B1:' || j, '` + wPart + `', '1/0', 'btc-t', '{}', '\x01', payload, 'rejected'
					FROM btc_attempts, unnest(ARRAY['a1', 'a1.1']) j WHERE txid = '` + v + `'`,
			} {
				if _, err := e.a.pool.Exec(context.Background(), q); err != nil {
					e.t.Fatal(q, err)
				}
			}
		}, true, false, ""},
		{"a version mined, also in a sign job per input", func(e *wEnv, v, k, _ string) {
			e.node.txs[v] = 3
			if _, err := e.a.pool.Exec(context.Background(), `INSERT INTO assets (chain, symbol, decimals) VALUES ('btc-t','BTC',8) ON CONFLICT DO NOTHING;
				INSERT INTO partitions (id, entity, chain, asset, tier, pool, shard) VALUES ('`+wPart+`','qv-us','btc-t','BTC','hot','omnibus',0) ON CONFLICT DO NOTHING;
				INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status) SELECT 'batch:B1:' || j, '`+wPart+`', '1/0', 'btc-t', '{}', '\x01', payload, 'rejected'
					FROM btc_attempts, unnest(ARRAY['a1', 'a1.1']) j WHERE txid = '`+v+`'`); err != nil {
				e.t.Fatal(err)
			}
		}, false, false, "btc-deep-reorg"},
		{"node down", func(e *wEnv, v, k, _ string) { e.node.srv.Close() }, false, true, ""},
		{"a version (sign job only) shares no input with the cancel", func(e *wEnv, v, k, other string) {
			e.node.txs[k] = int64(e.a.cfg.Confirmations)
			for _, q := range []string{
				`INSERT INTO assets (chain, symbol, decimals) VALUES ('btc-t','BTC',8) ON CONFLICT DO NOTHING`,
				`INSERT INTO partitions (id, entity, chain, asset, tier, pool, shard) VALUES ('` + wPart + `','qv-us','btc-t','BTC','hot','omnibus',0) ON CONFLICT DO NOTHING`,
			} {
				if _, err := e.a.pool.Exec(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := e.a.pool.Exec(ctx, `INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status)
				VALUES ('batch:B1:a2', $1, '1/0', $2, '{}', '\x01', $3::jsonb, 'rejected')`, wPart, e.cfg.Chain, other); err != nil {
				t.Fatal(err)
			}
		}, false, false, "shares no input"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newWEnv(t)
			e.fund(100_000)
			e.fund(100_000)
			e.fund(100_000)
			u1, err := e.build("w1", 150_000, true)
			if err != nil {
				t.Fatal(err)
			}
			v1 := mustTxID(t, e, u1)
			if _, err := e.a.pool.Exec(ctx, `UPDATE btc_attempts SET owner_kind='batch', owner_id='B1' WHERE txid=$1`, v1); err != nil {
				t.Fatal(err)
			}
			p1 := e.payload(u1)
			cancel, _ := json.Marshal(Payload{Inputs: p1.Inputs[:1]})
			e.attemptRow("batch", "cancel1", "B1", "cancel", string(cancel))
			u2, err := e.build("w2", 50_000, false) // spends the third output only: none of the cancel's
			if err != nil {
				t.Fatal(err)
			}
			c.prep(e, v1, "cancel1", string(u2.Payload))
			err = e.a.BatchGone(ctx, "B1", "cancel1")
			switch {
			case c.ok && err != nil:
				t.Fatalf("want proven, got %v", err)
			case c.node && !errors.Is(err, chain.ErrNodeUnavailable):
				t.Fatalf("want ErrNodeUnavailable, got %v", err)
			case !c.ok && !c.node && (!errors.Is(err, chain.ErrBatchMayHavePaid) || !strings.Contains(err.Error(), c.reason)):
				t.Fatalf("want ErrBatchMayHavePaid (%q), got %v", c.reason, err)
			}
		})
	}
}

// The send track the adapter reads for a batch's versions is the core's (custody.OwnerTrack of a batch is "batch:<id>").
func TestBatchJobPrefix(t *testing.T) {
	if got := batchJobPrefix("B1"); got != "batch:B1:" {
		t.Fatal(got)
	}
}

// PC2 (Gate, B1): BatchGone's versions are the batch's SEND track only. The cancel's own sign job (cancel:batch:<id>:a1) is not a version: with it counted,
// the buried cancel would be "a version in the chain" and every PC0 reject would answer "may have paid".
func TestBatchGoneCountsTheSendTrackOnly(t *testing.T) {
	ctx := context.Background()
	e := newWEnv(t)
	e.fund(100_000)
	e.fund(100_000)
	u1, err := e.build("w1", 150_000, true)
	if err != nil {
		t.Fatal(err)
	}
	v1 := mustTxID(t, e, u1)
	if _, err := e.a.pool.Exec(ctx, `UPDATE btc_attempts SET owner_kind='batch', owner_id='B1' WHERE txid=$1`, v1); err != nil {
		t.Fatal(err)
	}
	p1 := e.payload(u1)
	cp := Payload{Version: PayloadVersion, Inputs: p1.Inputs[:1], Outputs: []PayloadOutput{{Address: p1.Outputs[len(p1.Outputs)-1].Address, Value: p1.Inputs[0].Value - 1000}}}
	built, err := BuildUnsigned(cp, e.a.acct)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(cp)
	e.attemptRow("batch", built.TxID, "B1", "cancel", string(raw))
	e.node.txs[built.TxID] = int64(e.a.cfg.Confirmations)
	for _, q := range []string{
		`INSERT INTO assets (chain, symbol, decimals) VALUES ('btc-t','BTC',8) ON CONFLICT DO NOTHING`,
		`INSERT INTO partitions (id, entity, chain, asset, tier, pool, shard) VALUES ('` + wPart + `','qv-us','btc-t','BTC','hot','omnibus',0) ON CONFLICT DO NOTHING`,
	} {
		if _, err := e.a.pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.a.pool.Exec(ctx, `INSERT INTO sign_jobs (id, partition_id, key_ref, chain, intent, digest, payload, status)
		VALUES ('cancel:batch:B1:a1', $1, '1/0', $2, '{}', '\x01', $3::jsonb, 'done')`, wPart, e.cfg.Chain, string(raw)); err != nil {
		t.Fatal(err)
	}
	if err := e.a.BatchGone(ctx, "B1", built.TxID); err != nil {
		t.Fatalf("the buried cancel with its own sign job: %v, want proven", err)
	}
}
