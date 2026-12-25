package gateway

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/db"
	"github.com/ws4charlie/quorum-vault/internal/db/dbtest"
	"github.com/ws4charlie/quorum-vault/internal/pki"
	"github.com/ws4charlie/quorum-vault/internal/pki/pkitest"
)

// What a zone party signed is not rewritten (VB3), in each party's own guard database under its own role: an intent's anchor and the rest of its row
// never change (only the batch of a withdrawal row, and claims once over NULL), and a claim changes only when a cancel takes it, once. Nothing is
// deleted or truncated.
func TestGuardRecordsAreImmutable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, _, ca := pkitest.Files(pki.ZoneSigning, "admin")
	for _, party := range []struct{ name, role string }{
		{"gateway", dbtest.RoleGatewayGuard}, {"cosigner-b", dbtest.RoleCosignerBGuard}, {"cosigner-c", dbtest.RoleCosignerCGuard},
	} {
		t.Run(party.name, func(t *testing.T) {
			c, k, _ := pkitest.Files(pki.ZoneSigning, party.name)
			p, err := pgxpool.New(ctx, db.WithClientCert(dbtest.GuardDSN(t, dbtest.CreateGuardDB(t, "qv_guard_"), party.role), c, k, ca))
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if _, err := OpenGuard(ctx, p); err != nil {
				t.Fatal(err)
			}
			for _, q := range []string{
				`INSERT INTO signed_intents (intent_id, intent_hash, kind, chain, asset, amount, sender, claims, created_at, anchor) VALUES ('w1', '\x01', 'withdrawal', 'btc', 'BTC', 1, '1/0', '{a:0,b:0}', now(), 'a:0')`,
				`INSERT INTO signed_intents (intent_id, intent_hash, kind, chain, asset, amount, sender, claims, created_at) VALUES ('b1', '\x02', 'batch', 'btc', 'BTC', 1, '1/0', '{c:0}', now())`,
				`INSERT INTO signed_intents (intent_id, intent_hash, kind, chain, asset, amount, sender, claims, created_at) VALUES ('k1', '\x03', 'cancel', 'btc', 'BTC', 0, '1/0', '{a:0}', now())`,
				`INSERT INTO signed_intents (intent_id, intent_hash, kind, chain, asset, amount, sender, claims, created_at) VALUES ('k2', '\x04', 'cancel', 'btc', 'BTC', 0, '1/0', '{a:0}', now())`,
				`INSERT INTO signed_intents (intent_id, intent_hash, kind, chain, asset, amount, sender, created_at) VALUES ('e1', '\x04', 'withdrawal', 'eth', 'ETH', 1, '0xa', now())`,
				`INSERT INTO exclusive_claims (chain, claim, intent_id, kind, pin) VALUES ('btc', 'a:0', 'w1', 'withdrawal', '5'), ('btc', 'b:0', 'w1', 'withdrawal', '5')`,
			} {
				if _, err := p.Exec(ctx, q); err != nil {
					t.Fatalf("%s: %v", q, err)
				}
			}
			for _, q := range []string{
				`UPDATE signed_intents SET anchor = 'b:0' WHERE intent_id = 'w1'`,
				`UPDATE signed_intents SET anchor = NULL WHERE intent_id = 'w1'`,
				`UPDATE signed_intents SET amount = 2 WHERE intent_id = 'w1'`,
				`UPDATE signed_intents SET claims = '{a:0}' WHERE intent_id = 'w1'`,
				`UPDATE signed_intents SET batch_id = 'x' WHERE intent_id = 'b1'`, // only a withdrawal row moves to a batch
				`DELETE FROM signed_intents WHERE intent_id = 'e1'`,
				`TRUNCATE signed_intents CASCADE`,
				`UPDATE exclusive_claims SET pin = '6' WHERE claim = 'a:0'`,
				`UPDATE exclusive_claims SET intent_id = 'b1', kind = 'batch' WHERE claim = 'a:0'`, // only a cancel takes a claim
				`UPDATE exclusive_claims SET kind = 'released' WHERE claim = 'b:0'`,                // VB3b: no release while no cancel holds w1's anchor
				`DELETE FROM exclusive_claims WHERE claim = 'b:0'`,
				`TRUNCATE exclusive_claims`,
			} {
				if _, err := p.Exec(ctx, q); err == nil {
					t.Errorf("%s: allowed", q)
				}
			}
			for _, q := range []string{
				`UPDATE signed_intents SET batch_id = 'b1' WHERE intent_id = 'w1'`,                  // a batch member moving to the batch that resends it
				`UPDATE signed_intents SET claims = '{0xa#1}' WHERE intent_id = 'e1'`,               // claims once over NULL (the nonce upgrade)
				`UPDATE exclusive_claims SET intent_id = 'k1', kind = 'cancel' WHERE claim = 'a:0'`, // the cancel take
			} {
				if _, err := p.Exec(ctx, q); err != nil {
					t.Errorf("%s: %v", q, err)
				}
			}
			for _, q := range []string{
				`UPDATE signed_intents SET claims = '{0xa#2}' WHERE intent_id = 'e1'`,                   // claims are written once
				`UPDATE exclusive_claims SET intent_id = 'w1', kind = 'withdrawal' WHERE claim = 'a:0'`, // never back from a cancel
				`UPDATE exclusive_claims SET intent_id = 'k2', kind = 'cancel' WHERE claim = 'a:0'`,     // a cancel's claim is not taken by another
			} {
				if _, err := p.Exec(ctx, q); err == nil {
					t.Errorf("%s: allowed", q)
				}
			}
			// VB3b Z1: once the cancel k1 holds w1's anchor, w1's other claim is released (under w1), then another intent takes it, or a cancel
			// (VB3b-fix1 P3-4: a released claim is free); a released claim is never released under another holder, and the cancel's own claim is never released.
			for _, q := range []string{
				`UPDATE exclusive_claims SET kind = 'released' WHERE claim = 'b:0'`,
				`UPDATE exclusive_claims SET intent_id = 'b1', kind = 'batch' WHERE claim = 'b:0'`,
			} {
				if _, err := p.Exec(ctx, q); err != nil {
					t.Errorf("%s: %v", q, err)
				}
			}
			for _, q := range []string{
				`INSERT INTO exclusive_claims (chain, claim, intent_id, kind, pin) VALUES ('btc', 'd:0', 'w1', 'released', '5')`,
				`INSERT INTO exclusive_claims (chain, claim, intent_id, kind, pin) VALUES ('btc', 'e:0', 'w1', 'released', '5')`,
				`UPDATE exclusive_claims SET intent_id = 'k2', kind = 'cancel' WHERE claim = 'e:0'`, // a cancel takes a released claim
			} {
				if _, err := p.Exec(ctx, q); err != nil {
					t.Fatalf("%s: %v", q, err)
				}
			}
			for _, q := range []string{
				`UPDATE exclusive_claims SET intent_id = 'b1', kind = 'released' WHERE claim = 'd:0'`,   // released stays under its holder
				`UPDATE exclusive_claims SET intent_id = 'w1', kind = 'withdrawal' WHERE claim = 'd:0'`, // not taken back by its own holder
				`UPDATE exclusive_claims SET kind = 'released' WHERE claim = 'a:0'`,                     // the cancel's claim is not released
			} {
				if _, err := p.Exec(ctx, q); err == nil {
					t.Errorf("%s: allowed", q)
				}
			}
			// VB3b Z3: a non-anchor claim of a cancel that holds an anchored intent's anchor (k1 holds w1's a:0) is released under it; the anchor's own
			// claim never is (above), nor a claim of a cancel that holds no anchor (k2).
			for _, q := range []string{
				`INSERT INTO exclusive_claims (chain, claim, intent_id, kind, pin) VALUES ('btc', 'f:0', 'k1', 'cancel', '5'), ('btc', 'g:0', 'k2', 'cancel', '5')`,
				`UPDATE exclusive_claims SET kind = 'released' WHERE claim = 'f:0'`,
			} {
				if _, err := p.Exec(ctx, q); err != nil {
					t.Errorf("%s: %v", q, err)
				}
			}
			for _, q := range []string{
				`UPDATE exclusive_claims SET kind = 'released' WHERE claim = 'g:0'`,                   // k2 holds no anchor
				`UPDATE exclusive_claims SET intent_id = 'w1', kind = 'released' WHERE claim = 'g:0'`, // never under another holder
			} {
				if _, err := p.Exec(ctx, q); err == nil {
					t.Errorf("%s: allowed", q)
				}
			}
			// signed_digests and signed_parents (VB3-fix1): a digest's fees, payload and identity never change; reserved_at only while unsigned,
			// the signature once, fees once over NULL. A parent record is written once.
			for _, q := range []string{
				`INSERT INTO signed_digests (digest, intent_id, fees, payload_hash, reserved_at) VALUES ('\xd1', 'w1', NULL, '\xaa', now())`,
				`INSERT INTO signed_digests (digest, intent_id, fees, payload_hash, signature, reserved_at, signed_at) VALUES ('\xd2', 'w1', '{10}', '\xbb', '\x51', now(), now())`,
				`INSERT INTO signed_parents (chain, txid, intent_id, partition_id, vsize, fee, change_vout, change_value) VALUES ('btc', 't1', 'w1', 'p', 100, 10, 1, 5)`,
			} {
				if _, err := p.Exec(ctx, q); err != nil {
					t.Fatalf("%s: %v", q, err)
				}
			}
			for _, q := range []string{
				`UPDATE signed_digests SET fees = '{11}' WHERE digest = '\xd2'`,
				`UPDATE signed_digests SET payload_hash = '\xcc' WHERE digest = '\xd1'`,
				`UPDATE signed_digests SET intent_id = 'b1' WHERE digest = '\xd1'`,
				`UPDATE signed_digests SET signature = '\x52' WHERE digest = '\xd2'`,
				`UPDATE signed_digests SET signature = NULL, signed_at = NULL WHERE digest = '\xd2'`,
				`UPDATE signed_digests SET reserved_at = now() + interval '1 hour' WHERE digest = '\xd2'`,
				`DELETE FROM signed_digests WHERE digest = '\xd1'`,
				`TRUNCATE signed_digests`,
				`UPDATE signed_parents SET fee = 11`,
				`DELETE FROM signed_parents`,
				`TRUNCATE signed_parents`,
			} {
				if _, err := p.Exec(ctx, q); err == nil {
					t.Errorf("%s: allowed", q)
				}
			}
			for _, q := range []string{
				`UPDATE signed_digests SET reserved_at = now() + interval '1 hour' WHERE digest = '\xd1'`, // a stale reservation refreshed
				`UPDATE signed_digests SET fees = '{7}' WHERE digest = '\xd1'`,                            // fees once over NULL
				`UPDATE signed_digests SET signature = '\x53', signed_at = now() WHERE digest = '\xd1'`,   // the signature once
			} {
				if _, err := p.Exec(ctx, q); err != nil {
					t.Errorf("%s: %v", q, err)
				}
			}
			if _, err := p.Exec(ctx, `UPDATE signed_digests SET fees = '{8}' WHERE digest = '\xd1'`); err == nil {
				t.Error("fees rewritten after the write over NULL")
			}
			if _, err := OpenGuard(ctx, p); err != nil { // a restart re-applies the schema over the triggers
				t.Fatalf("second OpenGuard: %v", err)
			}
		})
	}
}
