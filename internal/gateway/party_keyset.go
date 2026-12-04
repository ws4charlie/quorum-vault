package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/ws4charlie/quorum-vault/internal/partition"
	wire "github.com/ws4charlie/quorum-vault/mpc-party/api/cosigner"
	pb "github.com/ws4charlie/quorum-vault/mpc-party/api/mpcparty/v1"
)

// PartyKeysetCheck is the gateway's KeysetChecker (shards.go): it asks party A, the coordinator the config's own signers name, whether it reports the keyset resolved with the record's
// public key (party A's Health, the call a gateway's pinned caller certificate may make). A keyset party A does not report, or reports with another key, is ErrShardKeysetMismatch (a
// final refusal of the record); a party that cannot be asked is a plain error (transient: the record is tried again). The party is the first coordinator of any 2-of-3 signer of the config.
func PartyKeysetCheck(cfg *Config) KeysetChecker {
	return func(ctx context.Context, def ShardDef) error {
		// party A by its ROLE for the record's asset: the coordinator named "A" of the signer the record's first partition copies its parties from (the first coordinator when none is named A)
		pk, err := partition.Parse(def.Partitions[0])
		if err != nil {
			return err
		}
		tpl, ok := cfg.shardTemplate(def.Chain, pk)
		if !ok || len(tpl.Coordinators) == 0 {
			return errors.New("shard record: the config has no 2-of-3 signer of the record's asset to find party A by")
		}
		coord := tpl.Coordinators[0]
		for _, c := range tpl.Coordinators {
			if c.Name == "A" {
				coord = c
				break
			}
		}
		cert, err := tls.LoadX509KeyPair(coord.CertFile, coord.KeyFile)
		if err != nil {
			return fmt.Errorf("shard record: the gateway's party certificate: %w", err)
		}
		pin, err := wire.ParsePin(coord.ServerPin)
		if err != nil {
			return fmt.Errorf("shard record: server_pin: %w", err)
		}
		cc, err := grpc.NewClient(coord.Address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
			InsecureSkipVerify: true, VerifyPeerCertificate: wire.VerifyPinned(map[wire.Pin]bool{pin: true}, time.Now)}))) //nolint:gosec // the pin is the check
		if err != nil {
			return err
		}
		defer cc.Close()
		x, cancel := context.WithTimeout(ctx, shardPartyTimeout)
		defer cancel()
		h, err := pb.NewMpcPartyClient(cc).Health(x, &pb.HealthRequest{})
		if err != nil {
			return fmt.Errorf("shard record: party A could not be asked: %w", err)
		}
		return keysetInHealth(h, def.KeysetID, def.PublicKey)
	}
}

// shardPartyTimeout bounds the dial and the Health call: a party that does not answer holds the applier for this long, not for ever (the record then waits with an ALERT).
const shardPartyTimeout = 5 * time.Second

// keysetInHealth compares a party's Health with the record: the keyset is listed, resolved, an ECDSA 2-of-3 keyset, and its public key (compressed as the party reports it) is the record's.
func keysetInHealth(h *pb.HealthResponse, keysetID, publicKeyHex string) error {
	want, err := hex.DecodeString(publicKeyHex)
	if err != nil {
		return fmt.Errorf("%w: the record's public key is not hex", ErrShardKeysetMismatch)
	}
	k, err := crypto.UnmarshalPubkey(want)
	if err != nil {
		return fmt.Errorf("%w: the record's public key is not a secp256k1 point", ErrShardKeysetMismatch)
	}
	want = crypto.CompressPubkey(k)
	for _, ks := range h.Keysets {
		if ks.KeysetId != keysetID {
			continue
		}
		switch {
		case ks.Scheme != pb.Scheme_SCHEME_ECDSA_2OF3:
			return fmt.Errorf("%w: party A holds %s with another scheme", ErrShardKeysetMismatch, keysetID)
		case !ks.Resolved:
			return fmt.Errorf("party A reports %s as not resolved yet", keysetID) // transient
		case !bytes.Equal(ks.PublicKey, want):
			return fmt.Errorf("%w: party A reports another public key for %s", ErrShardKeysetMismatch, keysetID)
		}
		return nil
	}
	return fmt.Errorf("party A does not report the keyset %s yet", keysetID) // transient: the keyset may still be being made, or a party's report is behind. Only ANOTHER key for the id is final
}
