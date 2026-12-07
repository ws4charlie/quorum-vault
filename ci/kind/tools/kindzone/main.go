// Command kindzone drives the signing zone directly for the kind lane's shard-record case (V14a), where the core does not know the new shard yet (its registry is V14b):
//
//	kindzone job  -signing signing.json -seed auto-approver.seed -partition P -from ADDR -to ADDR -amount WEI -id ID -dsn DSN
//	    puts one ETH withdrawal job for partition P in the business database's sign queue, exactly as the core would: the intent, the transaction built from ADDR (the shard's hot address),
//	    and the approval of the lane's "auto" approver. The partition's row is made if it is not there (the registry the core keeps; V14b makes the core do it).
//	kindzone approve -change ID -seed auto-approver.seed -actor auto -dsn DSN
//	    an APPROVER of withdrawals (the zone's approver set, not an operator) approves a change: it signs the change's hash with the lane's approver seed and adds the approval to the change as the
//	    core's role would. The lane's dev realm has no approver user apart from bob and carol, who are the zone's operators (the two sets of people are separate), so the approval page's route
//	    (POST /v2/changes/{id}/approvals, which takes a console identity) cannot carry this one; the zone verifies the signature itself, whoever stored it.
//	kindzone shards -dsn DSN                     prints the core's shard registry (JSON rows: idx, use, address, keyset, change)
//	kindzone wdpart -id WITHDRAWAL -dsn DSN      prints the partition a withdrawal was pinned to
//	kindzone balance -rpc URL -addr ADDR         prints the address's balance in wei
//	kindzone next -dsn DSN                       prints the version the next shard record should carry (shard_next_version)
//	kindzone status -dsn DSN [-change ID]        prints the zone_status rows (name, shard_version) and, for a change, where it stands (JSON, one line each)
//	kindzone wait -id ID -from ADDR -dsn DSN [-timeout 2m]
//	    waits for the gateway's decision; on a signature it recovers the signer from the digest and checks it is ADDR. Prints "signed <address>" or the rejection; exit 1 otherwise.
//
// It reads the same configuration the gateway reads (so the chain id and chain name are the zone's) and signs nothing but the approval with the lane's throwaway approver seed. Mock mode only.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/internal/chain/eth"
	"github.com/ws4charlie/quorum-vault/internal/chain/evm"
	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/partition"
	"github.com/ws4charlie/quorum-vault/internal/signjob"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: kindzone job|wait ...")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "job":
		err = job(os.Args[2:])
	case "wait":
		err = wait(os.Args[2:])
	case "approve":
		err = approve(os.Args[2:])
	case "shards":
		err = shardsCmd(os.Args[2:])
	case "keyset":
		err = keysetCmd(os.Args[2:])
	case "wdpart":
		err = wdPart(os.Args[2:])
	case "balance":
		err = balance(os.Args[2:])
	case "next":
		err = next(os.Args[2:])
	case "status":
		err = status(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kindzone:", err)
		os.Exit(1)
	}
}

func job(args []string) error {
	fs := flag.NewFlagSet("job", flag.ExitOnError)
	signing := fs.String("signing", "", "the zone's signing.json")
	seedFile := fs.String("seed", "", "the lane's auto approver seed (hex)")
	part := fs.String("partition", "", "the partition to sign for")
	from := fs.String("from", "", "the shard's hot address")
	to := fs.String("to", "", "the destination")
	amount := fs.String("amount", "1000000000000000", "wei to send")
	id := fs.String("id", "", "the job id")
	nonce := fs.Uint64("nonce", 0, "the transaction's nonce (the zone signs a nonce of an address once)")
	dsn := fs.String("dsn", "", "business database DSN of the core's role")
	fs.Parse(args)
	raw, err := os.ReadFile(*signing)
	if err != nil {
		return err
	}
	cfg, err := gateway.ParseConfig(raw)
	if err != nil {
		return err
	}
	pk, err := partition.Parse(*part)
	if err != nil {
		return err
	}
	cc := cfg.Chains[pk.Chain]
	if cc == nil || cc.Family != gateway.FamilyEVM {
		return fmt.Errorf("chain %q is not an EVM chain of %s", pk.Chain, *signing)
	}
	seedHex, err := os.ReadFile(*seedFile)
	if err != nil {
		return err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(seedHex)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return fmt.Errorf("%s: not a 32-byte hex seed", *seedFile)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	amt, ok := new(big.Int).SetString(*amount, 10)
	if !ok {
		return fmt.Errorf("amount %q", *amount)
	}
	chainID := cc.EVM.ChainID
	tip, feeCap := big.NewInt(1e9), big.NewInt(3e9)
	dest := common.HexToAddress(*to)
	_, digest, err := eth.BuildTx(eth.TxParams{ChainID: new(big.Int).SetUint64(chainID), Nonce: *nonce, To: dest, Value: amt, Data: nil, Gas: 21000, GasTipCap: tip, GasFeeCap: feeCap})
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(evm.Payload{ChainID: chainID, From: common.HexToAddress(*from).Hex(), Nonce: *nonce, To: dest.Hex(), Value: amt.String(), Data: hexutil.Encode(nil), Gas: 21000, Tip: tip.String(), FeeCap: feeCap.String()})
	in := signjob.Intent{Kind: "withdrawal", ID: "w-" + *id, PartitionID: *part, Chain: pk.Chain, Asset: pk.Asset, To: dest.Hex(), Amount: amt.String(), NotAfter: time.Now().Add(30 * time.Minute).Unix(), RequestedBy: "kind-shard-record"}
	h := in.Hash()
	j := signjob.Job{ID: *id, PartitionID: *part, KeyRef: "m/0", Chain: pk.Chain, Intent: mustJSON(in), Digest: digest[:], Payload: payload,
		Approvals: []signjob.Approval{{Actor: "auto", Signature: ed25519.Sign(priv, h[:])}}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	pool, err := pgxpool.New(ctx, *dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	// the partition row (the core's registry; V14b makes the core write it when a record is applied): the sign queue refers to it
	if _, err := pool.Exec(ctx, `INSERT INTO partitions (id, entity, chain, asset, tier, pool, shard) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (id) DO NOTHING`,
		*part, pk.Entity, pk.Chain, pk.Asset, string(pk.Tier), string(pk.Pool), pk.Shard); err != nil {
		return fmt.Errorf("partition row: %w", err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := signjob.Enqueue(ctx, tx, j); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	fmt.Printf("queued %s: %s wei from %s (%s) to %s, digest %x\n", *id, amt, *from, *part, dest.Hex(), digest)
	return nil
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func wait(args []string) error {
	fs := flag.NewFlagSet("wait", flag.ExitOnError)
	id := fs.String("id", "", "the job id")
	from := fs.String("from", "", "the address the signature must recover to")
	dsn := fs.String("dsn", "", "business database DSN of the core's role")
	timeout := fs.Duration("timeout", 2*time.Minute, "how long to wait")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	pool, err := pgxpool.New(ctx, *dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	for {
		var status string
		var sig, digest []byte
		var reason *string
		err := pool.QueryRow(ctx, `SELECT status, signature, digest, reject_reason FROM sign_jobs WHERE id=$1`, *id).Scan(&status, &sig, &digest, &reason)
		if err != nil && err != pgx.ErrNoRows {
			return err
		}
		switch status {
		case signjob.StatusDone:
			return verify(digest, sig, *from)
		case signjob.StatusRejected, signjob.StatusFailed:
			r := ""
			if reason != nil {
				r = *reason
			}
			return fmt.Errorf("the gateway ended the job as %s: %s", status, r)
		}
		select {
		case <-ctx.Done():
			fmt.Fprintf(os.Stderr, "kindzone: job %s is still %q after %s\n", *id, status, *timeout)
			os.Exit(3) // not final: the caller asks again
		case <-time.After(2 * time.Second):
		}
	}
}

// verify recovers the signer of digest from sig (r||s||v, v as 0/1 or 27/28, or r||s with either v) and checks it is want.
func verify(digest, sig []byte, want string) error {
	var tries [][]byte
	switch len(sig) {
	case 65:
		s := append([]byte(nil), sig...)
		if s[64] >= 27 {
			s[64] -= 27
		}
		tries = append(tries, s)
	case 64:
		tries = append(tries, append(append([]byte(nil), sig...), 0), append(append([]byte(nil), sig...), 1))
	default:
		return fmt.Errorf("a signature of %d bytes", len(sig))
	}
	for _, s := range tries {
		pub, err := crypto.SigToPub(digest, s)
		if err != nil {
			continue
		}
		if got := crypto.PubkeyToAddress(*pub); strings.EqualFold(got.Hex(), want) {
			fmt.Printf("signed %s\n", got.Hex())
			return nil
		}
	}
	return fmt.Errorf("the signature does not recover to %s", want)
}

func connect(dsn string) (*pgxpool.Pool, context.Context, context.CancelFunc, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		cancel()
		return nil, nil, nil, err
	}
	return pool, ctx, cancel, nil
}

func next(args []string) error {
	fs := flag.NewFlagSet("next", flag.ExitOnError)
	dsn := fs.String("dsn", "", "business database DSN of the core's role")
	fs.Parse(args)
	pool, ctx, cancel, err := connect(*dsn)
	if err != nil {
		return err
	}
	defer cancel()
	defer pool.Close()
	var v int64
	if err := pool.QueryRow(ctx, `SELECT shard_next_version()`).Scan(&v); err != nil {
		return err
	}
	fmt.Println(v)
	return nil
}

func status(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	dsn := fs.String("dsn", "", "business database DSN of the core's role")
	change := fs.String("change", "", "a change id")
	fs.Parse(args)
	pool, ctx, cancel, err := connect(*dsn)
	if err != nil {
		return err
	}
	defer cancel()
	defer pool.Close()
	rows, err := pool.Query(ctx, `SELECT name, coalesce(shard_version, 0) FROM zone_status WHERE name IN ('gateway','cosigner-b','cosigner-c') ORDER BY name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	zs := map[string]int64{}
	for rows.Next() {
		var n string
		var v int64
		if err := rows.Scan(&n, &v); err != nil {
			return err
		}
		zs[n] = v
	}
	out := map[string]any{"zone_status": zs}
	// every row with the inputs of shard_change_in_force (age of the heartbeat, version, whether the hash is the core's chain hash at that version): what says why a record is not in force
	rr, err := pool.Query(ctx, `SELECT name, round(extract(epoch FROM now() - heartbeat))::bigint, coalesce(shard_version, -1), coalesce(shard_hash = shard_chain_hash(shard_version), false) FROM zone_status ORDER BY name`)
	if err != nil {
		return err
	}
	defer rr.Close()
	var all []map[string]any
	for rr.Next() {
		var n string
		var age, v int64
		var ok bool
		if err := rr.Scan(&n, &age, &v, &ok); err != nil {
			return err
		}
		all = append(all, map[string]any{"name": n, "age_s": age, "shard_version": v, "hash_ok": ok})
	}
	if err := rr.Err(); err != nil {
		return err
	}
	out["rows"] = all
	if *change != "" {
		var st string
		var handed, inForce bool
		var apErr *string
		if err := pool.QueryRow(ctx, `SELECT status, zone_applied_at IS NOT NULL, coalesce(shard_change_in_force(id), false), apply_error FROM change_requests WHERE id=$1 AND kind='shard_activation'`, *change).Scan(&st, &handed, &inForce, &apErr); err != nil {
			return err
		}
		out["change"] = map[string]any{"status": st, "handed_over": handed, "in_force": inForce, "apply_error": apErr}
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	return nil
}

func approve(args []string) error {
	fs := flag.NewFlagSet("approve", flag.ExitOnError)
	change := fs.String("change", "", "the change id")
	seedFile := fs.String("seed", "", "the lane's approver seed (hex)")
	actor := fs.String("actor", "auto", "the approver's identity in the zone's config")
	dsn := fs.String("dsn", "", "business database DSN of the core's role")
	fs.Parse(args)
	seedHex, err := os.ReadFile(*seedFile)
	if err != nil {
		return err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(seedHex)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return fmt.Errorf("%s: not a 32-byte hex seed", *seedFile)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pool, ctx, cancel, err := connect(*dsn)
	if err != nil {
		return err
	}
	defer cancel()
	defer pool.Close()
	var hash []byte
	var status string
	if err := pool.QueryRow(ctx, `SELECT hash, status FROM change_requests WHERE id = $1 AND kind = 'shard_activation'`, *change).Scan(&hash, &status); err != nil {
		return err
	}
	if status != "pending" {
		return fmt.Errorf("the change is %s, not pending", status)
	}
	ap, _ := json.Marshal([]map[string]any{{"actor": *actor, "at": time.Now().UTC().Truncate(time.Second), "scheme": "ed25519", "signature": ed25519.Sign(priv, hash)}})
	// the core moves a change to approved when the approvals reach the quorum; the lane's approver is the last one asked, so this one completes it
	tag, err := pool.Exec(ctx, `UPDATE change_requests SET approvals = approvals || $2::jsonb, status = 'approved', updated_at = now() WHERE id = $1 AND status = 'pending'`, *change, string(ap))
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("the change was not updated")
	}
	fmt.Printf("%s approved %s as an approver\n", *actor, *change)
	return nil
}

func shardsCmd(args []string) error {
	fs := flag.NewFlagSet("shards", flag.ExitOnError)
	dsn := fs.String("dsn", "", "business database DSN of the core's role")
	fs.Parse(args)
	pool, ctx, cancel, err := connect(*dsn)
	if err != nil {
		return err
	}
	defer cancel()
	defer pool.Close()
	rows, err := pool.Query(ctx, `SELECT idx, use, address, keyset_id, change_id::text, version FROM shards ORDER BY idx`)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var idx int
		var use, addr, ks, ch string
		var v int64
		if err := rows.Scan(&idx, &use, &addr, &ks, &ch, &v); err != nil {
			return err
		}
		out = append(out, map[string]any{"idx": idx, "use": use, "address": addr, "keyset": ks, "change": ch, "version": v})
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	return rows.Err()
}

// keysetCmd prints the active address the keyset registry holds for a shard ("" when it holds none).
func keysetCmd(args []string) error {
	fs := flag.NewFlagSet("keyset", flag.ExitOnError)
	shard := fs.String("shard", "", "the shard id (entity/chain/pool/index)")
	dsn := fs.String("dsn", "", "business database DSN of the core's role")
	fs.Parse(args)
	pool, ctx, cancel, err := connect(*dsn)
	if err != nil {
		return err
	}
	defer cancel()
	defer pool.Close()
	var a string
	if err := pool.QueryRow(ctx, `SELECT coalesce(max(address), '') FROM keysets WHERE shard_id = $1`, *shard).Scan(&a); err != nil {
		return err
	}
	if a != "" {
		fmt.Println(a)
	}
	return nil
}

func wdPart(args []string) error {
	fs := flag.NewFlagSet("wdpart", flag.ExitOnError)
	id := fs.String("id", "", "the withdrawal id")
	dsn := fs.String("dsn", "", "business database DSN of the core's role")
	fs.Parse(args)
	pool, ctx, cancel, err := connect(*dsn)
	if err != nil {
		return err
	}
	defer cancel()
	defer pool.Close()
	var p string
	if err := pool.QueryRow(ctx, `SELECT partition_id FROM withdrawals WHERE id = $1`, *id).Scan(&p); err != nil {
		return err
	}
	fmt.Println(p)
	return nil
}

func balance(args []string) error {
	fs := flag.NewFlagSet("balance", flag.ExitOnError)
	rpcURL := fs.String("rpc", "", "the chain's RPC address")
	addr := fs.String("addr", "", "the address")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := ethclient.DialContext(ctx, *rpcURL)
	if err != nil {
		return err
	}
	defer c.Close()
	b, err := c.BalanceAt(ctx, common.HexToAddress(*addr), nil)
	if err != nil {
		return err
	}
	fmt.Println(b.String())
	return nil
}
