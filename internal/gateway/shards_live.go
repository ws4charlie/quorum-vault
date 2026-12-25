package gateway

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/mpcsigner"
	"github.com/ws4charlie/quorum-vault/internal/signer"
)

// ReloadShards takes the shard records the guard holds into the RUNNING gateway, with no restart: it folds the records (shards.go), opens a signer for every partition a record added (the
// parties come from the config's own template), checks that each hot address is the signer's, rebuilds the chain codecs and the decider on the configuration with the records added, and swaps
// the four in one step. A job in flight keeps the view it started with. Nothing changes when the guard's records are the ones already taken; nothing changes either when a signer cannot be
// opened (the zone keeps what it had, with an error for the caller to log and retry). base is the configuration file's own Config, never the effective one. router is the signing router of
// the 2-of-3 signers (nil: the legacy order).
func (g *Gateway) ReloadShards(ctx context.Context, base *Config, router *mpcsigner.Router, log *slog.Logger) error {
	g.reloadMu.Lock() // one reload at a time: the applier, the reloader and a restart's first pass may all ask; a second one finds the version already taken and does nothing
	defer g.reloadMu.Unlock()
	eff, set, err := g.guard.EffectiveShards(ctx, base)
	if err != nil {
		return err
	}
	g.viewMu.RLock()
	_, head := set.ShardHead()
	same := set.Version == g.shardVersion && head == g.shardHash // the version AND the hash: another record at the same version is a change
	have := g.signers
	g.viewMu.RUnlock()
	if same {
		return nil
	}
	only := *eff
	only.Signers = map[string]SignerFile{}
	for _, id := range set.ShardPartitions() {
		if _, ok := have[id]; !ok {
			only.Signers[id] = eff.Signers[id]
		}
	}
	added := map[string]signer.Signer{}
	closeNew := func() {}
	if len(only.Signers) > 0 {
		var err error
		if added, closeNew, err = MPCSignersRouted(&only, router); err != nil {
			return fmt.Errorf("shard records: opening the new signers: %w", err)
		}
	}
	merged := make(map[string]signer.Signer, len(have)+len(added))
	for k, v := range have {
		merged[k] = v
	}
	for k, v := range added {
		merged[k] = v
	}
	if err := CheckSigners(eff, merged); err != nil {
		closeNew()
		return fmt.Errorf("shard records: %w", err)
	}
	codecs, err := NewCodecs(eff)
	if err != nil {
		closeNew()
		return err
	}
	dec := NewDecider(eff, codecs, g.guard, ModeGateway, g.opt.Now)
	dec.SetPaymentRule(g.opt.PaymentRule)
	dec.SetChainCheck(g.opt.ChainCheck)
	g.viewMu.Lock()
	g.cfg, g.codecs, g.signers, g.dec, g.shardVersion = eff, codecs, merged, dec, set.Version
	_, g.shardHash = set.ShardHead()
	g.shardClosers = append(g.shardClosers, closeNew)
	g.viewMu.Unlock()
	log.Info("gateway: shard records taken into the running configuration", "version", set.Version, "records", len(set.Records), "new_signers", len(added), "ignored", set.Ignored)
	for _, c := range set.Conflicts {
		log.Error("ALERT a shard record is ignored: " + c)
	}
	return nil
}

// CloseShardSigners closes the signers ReloadShards opened (at shutdown).
func (g *Gateway) CloseShardSigners() {
	g.viewMu.Lock()
	cl := g.shardClosers
	g.shardClosers = nil
	g.viewMu.Unlock()
	for _, c := range cl {
		c()
	}
}

// RunShardReloader keeps the running gateway on the guard's shard records: it reloads when asked (kick) and every interval, so a record applied by another gateway replica, a record the
// reload could not take at once (a party down) and a restart that came up behind the guard are all caught up without anyone's action.
func (g *Gateway) RunShardReloader(ctx context.Context, base *Config, router *mpcsigner.Router, every time.Duration, kick <-chan struct{}, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := g.ReloadShards(ctx, base, router, log); err != nil && ctx.Err() == nil {
			log.Error("ALERT shard records could not be taken into the running gateway; trying again", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-kick:
		case <-t.C:
		}
	}
}
