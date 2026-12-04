package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	wire "github.com/ws4charlie/quorum-vault/mpc-party/api/cosigner"
	pb "github.com/ws4charlie/quorum-vault/mpc-party/api/mpcparty/v1"
)

// PartyKeysetCheck is the gateway's KeysetChecker (shards.go): it asks party A, the coordinator the config's own signers name, whether it reports the keyset resolved with the record's
// public key (party A's Health, the call a gateway's pinned caller certificate may make). A keyset party A does not report, or reports with another key, is ErrShardKeysetMismatch (a
// final refusal of the record); a party that cannot be asked is a plain error (transient: the record is tried again). The party is the first coordinator of any 2-of-3 signer of the config.
func PartyKeysetCheck(cfg *Config) KeysetChecker {
	return func(ctx context.Context, keysetID, publicKeyHex string) error {
		var coord MPCSignerFile
		ids := make([]string, 0, len(cfg.Signers))
		for id := range cfg.Signers {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			if sf := cfg.Signers[id]; sf.Backend == "mpc" && sf.Scheme == shardSchemeECDSA2of3 && len(sf.Coordinators) > 0 {
				coord = sf.Coordinators[0]
				break
			}
		}
		if coord.Address == "" {
			return errors.New("shard record: the config has no 2-of-3 signer to find party A by")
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
		x, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		h, err := pb.NewMpcPartyClient(cc).Health(x, &pb.HealthRequest{})
		if err != nil {
			return fmt.Errorf("shard record: party A could not be asked: %w", err)
		}
		return keysetInHealth(h, keysetID, publicKeyHex)
	}
}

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
	return fmt.Errorf("%w: party A does not report the keyset %s", ErrShardKeysetMismatch, keysetID)
}
