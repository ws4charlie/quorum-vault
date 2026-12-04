package gateway

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/ws4charlie/quorum-vault/internal/signer"
	wire "github.com/ws4charlie/quorum-vault/mpc-party/api/cosigner"
	pb "github.com/ws4charlie/quorum-vault/mpc-party/api/mpcparty/v1"
)

// A party over mutual TLS with pinned certificates, as the gateway reaches the real one: the test's own certificates, a Health that reports the keysets it was given, and a Sign that records
// which keyset it was asked for.

type testCert struct {
	cert     tls.Certificate
	pin      string
	certFile string
	keyFile  string
}

func newTestCert(t *testing.T, name string) testCert {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	dir := t.TempDir()
	tc := testCert{cert: c, pin: wire.PinOfCert(leaf).String(), certFile: filepath.Join(dir, name+".crt"), keyFile: filepath.Join(dir, name+".key")}
	os.WriteFile(tc.certFile, certPEM, 0o600)
	os.WriteFile(tc.keyFile, keyPEM, 0o600)
	return tc
}

type fakeParty struct {
	pb.UnimplementedMpcPartyServer
	addr     string
	mu       sync.Mutex
	keysets  []*pb.KeysetStatus
	signedBy []string // the keyset ids Sign was asked for
	hang     bool     // Health never answers
	der      []byte
}

func (f *fakeParty) Health(ctx context.Context, _ *pb.HealthRequest) (*pb.HealthResponse, error) {
	if f.hang {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return &pb.HealthResponse{Keysets: f.keysets}, nil
}

func (f *fakeParty) Sign(_ context.Context, r *pb.SignRequest) (*pb.SignResponse, error) {
	f.mu.Lock()
	f.signedBy = append(f.signedBy, r.KeyId)
	f.mu.Unlock()
	return &pb.SignResponse{Signature: f.der}, nil
}

func (f *fakeParty) asked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.signedBy...)
}

// startParty serves on a free port; only the gateway's client key (clientPin) is let in.
func startParty(t *testing.T, server testCert, clientPin string) *fakeParty {
	t.Helper()
	pins, err := wire.ParsePins([]string{clientPin})
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	n := crypto.S256().Params().N
	der, _ := asn1.Marshal(struct{ R, S *big.Int }{big.NewInt(77), new(big.Int).Sub(n, big.NewInt(9))})
	f := &fakeParty{addr: lis.Addr().String(), der: der}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{server.cert}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert,
		VerifyPeerCertificate: wire.VerifyPinned(pins, time.Now)})))
	pb.RegisterMpcPartyServer(srv, f)
	go srv.Serve(lis)
	t.Cleanup(srv.Stop)
	return f
}

func ks(id string, key []byte) *pb.KeysetStatus {
	return &pb.KeysetStatus{KeysetId: id, Scheme: pb.Scheme_SCHEME_ECDSA_2OF3, Resolved: true, PublicKey: key}
}

// pointAt makes the rig's 2-of-3 template signers reach the party at addr with the gateway's client certificate and the server's pin.
func (r *shardRig) pointAt(addr string, client, server testCert) {
	for id, sf := range r.cfg.Signers {
		sf.Coordinators = []MPCSignerFile{
			{Name: "A", Address: addr, CertFile: client.certFile, KeyFile: client.keyFile, ServerPin: server.pin},
			{Name: "B", Address: addr, CertFile: client.certFile, KeyFile: client.keyFile, ServerPin: server.pin},
		}
		r.cfg.Signers[id] = sf
	}
}

// asDef is the record a check is asked about: keyset ks with public key pub, one partition of the first template asset.
func asDef(ks, pub string) ShardDef {
	return ShardDef{Chain: testChain, Use: ShardUseWithdrawals, Index: si(1), KeysetID: ks, Scheme: "ecdsa-2of3", PublicKey: pub, Partitions: []string{shardPart("ETH", 1)}}
}

// Guard (zone): the gateway's check of a record against party A, over real mutual TLS with pinned certificates: the keyset with that key passes; another key or no keyset is a final mismatch; a
// party behind another certificate than the pin, a party that does not let the gateway's certificate in, and a party that is not there are plain errors (the record is tried again, not refused);
// a party that never answers is cut off at 5 s (or the caller's deadline) and does not hang the applier. A keyset party A does not report yet waits; only ANOTHER key for the id is final.
func TestPartyKeysetCheckOverPinnedTLS(t *testing.T) {
	r := newShardRig(t)
	server, client := newTestCert(t, "party-a"), newTestCert(t, "gateway")
	k := newShardKey(t)
	party := startParty(t, server, client.pin)
	party.keysets = []*pb.KeysetStatus{ks("ks-1", crypto.CompressPubkey(&k.priv.PublicKey))}
	r.pointAt(party.addr, client, server)
	check := PartyKeysetCheck(r.cfg)
	ctx := context.Background()

	if err := check(ctx, asDef("ks-1", k.pub)); err != nil {
		t.Fatalf("the keyset party A holds: %v", err)
	}
	if err := check(ctx, asDef("ks-1", newShardKey(t).pub)); !errors.Is(err, ErrShardKeysetMismatch) {
		t.Errorf("another key: %v", err)
	}
	if err := check(ctx, asDef("ks-9", k.pub)); err == nil || errors.Is(err, ErrShardKeysetMismatch) {
		t.Errorf("a keyset the party does not report YET must wait (a plain error), not be refused: %v", err)
	}

	transient := func(name string, err error) {
		t.Helper()
		if err == nil || errors.Is(err, ErrShardKeysetMismatch) {
			t.Errorf("%s: want a plain (transient) error, got %v", name, err)
		}
	}
	other := newTestCert(t, "impostor")
	r.pointAt(party.addr, client, other) // the pin is of another key than the server's
	transient("a server whose certificate is not the pin", PartyKeysetCheck(r.cfg)(ctx, asDef("ks-1", k.pub)))
	r.pointAt(party.addr, other, server) // the gateway's certificate is not the one the party lets in
	transient("a party that refuses the gateway's certificate", PartyKeysetCheck(r.cfg)(ctx, asDef("ks-1", k.pub)))
	lis, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := lis.Addr().String()
	lis.Close()
	r.pointAt(dead, client, server)
	transient("a party that is not there", PartyKeysetCheck(r.cfg)(ctx, asDef("ks-1", k.pub)))

	hung := startParty(t, server, client.pin)
	hung.hang = true
	r.pointAt(hung.addr, client, server)
	x, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := PartyKeysetCheck(r.cfg)(x, asDef("ks-1", k.pub))
	transient("a party that never answers", err)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the check hung for %s past the caller's deadline", d)
	}
	// no 2-of-3 signer in the config: nobody to ask
	if err := PartyKeysetCheck(&Config{})(ctx, asDef("ks-1", k.pub)); err == nil || errors.Is(err, ErrShardKeysetMismatch) {
		t.Errorf("a config with no signer: %v", err)
	}
}

// Guard (zone): the applier with an unreachable party. The record is neither applied nor refused: ApplyPending returns the error, marks nothing, forwards nothing, logs an ALERT once for the
// same trouble, and the next round, with the party back, applies and forwards it.
func TestApplierWaitsForAnUnreachablePartyWithAnAlert(t *testing.T) {
	r := newShardRig(t)
	server, client := newTestCert(t, "party-a"), newTestCert(t, "gateway")
	k := newShardKey(t)
	party := startParty(t, server, client.pin)
	lis, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := lis.Addr().String()
	lis.Close()
	r.pointAt(dead, client, server)
	env := r.rec(1, r.def(k, 1), envOpt{})
	src := &fakeSource{pending: []PendingChange{{ID: "c1", Envelope: env}}, marks: map[string]string{}}
	fwd := &fakeForwarder{}
	var logs strings.Builder
	log := slog.New(slog.NewTextHandler(&logs, nil))
	check := WithKeysetCheck(PartyKeysetCheck(r.cfg))
	for i := 0; i < 2; i++ {
		n, err := ApplyPending(context.Background(), src, r.guard, r.cfg, fwd, r.clock(), log, check)
		if err == nil || n != 0 {
			t.Fatalf("round %d with the party down: handed %d, err %v", i, n, err)
		}
	}
	if len(src.marks) != 0 || len(fwd.sent) != 0 {
		t.Fatalf("marked %v, forwarded %d while the party was down", src.marks, len(fwd.sent))
	}
	if c := strings.Count(logs.String(), "ALERT shard record not applied yet"); c != 1 {
		t.Errorf("%d ALERTs for the same trouble in two rounds, want 1:\n%s", c, logs.String())
	}
	if v, _ := r.guard.ShardVersion(context.Background(), r.cfg); v != 0 {
		t.Fatalf("stored while the party was down: %d", v)
	}
	party.keysets = []*pb.KeysetStatus{ks("ks-1", crypto.CompressPubkey(&k.priv.PublicKey))}
	r.pointAt(party.addr, client, server)
	check = WithKeysetCheck(PartyKeysetCheck(r.cfg))
	if n, err := ApplyPending(context.Background(), src, r.guard, r.cfg, fwd, r.clock(), log, check); err != nil || n != 1 {
		t.Fatalf("with the party back: handed %d, err %v", n, err)
	}
	if src.marks["c1"] != "applied" || len(fwd.sent) != 1 {
		t.Errorf("marks %v, forwarded %d", src.marks, len(fwd.sent))
	}
}

// Guard (zone): ReloadShards opens a REAL threshold signer (gRPC over mutual TLS, pinned) for a new record's partition with no restart: before the reload the gateway has no signer and no hot address
// for it; after it, a signature for that partition is asked of the parties under the record's keyset id; a second reload with nothing new changes nothing; a record whose parties cannot be
// built (a missing client certificate) leaves the running view as it was.
func TestReloadShardsOpensARealSignerWithoutARestart(t *testing.T) {
	r := newShardRig(t)
	server, client := newTestCert(t, "party-a"), newTestCert(t, "gateway")
	party := startParty(t, server, client.pin)
	r.pointAt(party.addr, client, server)
	// the harness gateway holds a signer for the config's own hot partitions only through its constructor; give it one for each, as a real one has
	r.gw.viewMu.Lock()
	for _, cc := range r.cfg.Chains {
		for id := range cc.EVM.HotAddresses {
			if r.gw.signers[id] == nil {
				r.gw.signers[id] = r.signer
			}
		}
	}
	r.gw.viewMu.Unlock()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()
	k := newShardKey(t)
	part := shardPart("ETH", 1)

	if err := r.gw.ReloadShards(ctx, r.cfg, nil, log); err != nil {
		t.Fatal(err)
	}
	if r.gw.curSigners()[part] != nil {
		t.Fatal("a signer for a partition no record added")
	}
	if err := r.guard.ApplyShardEnvelope(ctx, r.cfg, r.rec(1, r.def(k, 1), envOpt{}), r.clock(), "gateway", nil); err != nil {
		t.Fatal(err)
	}
	if _, has := r.gw.curCfg().Chains[testChain].EVM.HotAddresses[part]; has {
		t.Fatal("the running gateway knew the record before it reloaded")
	}
	oldDec := r.gw.curDec()
	if err := r.gw.ReloadShards(ctx, r.cfg, nil, log); err != nil {
		t.Fatal(err)
	}
	s := r.gw.curSigners()[part]
	if s == nil {
		t.Fatal("no signer for the new partition after the reload")
	}
	if r.gw.curDec() == oldDec {
		t.Error("the decider was not rebuilt")
	}
	if got := r.gw.curCfg().Chains[testChain].EVM.HotAddresses[part].Hex(); got != k.addr {
		t.Errorf("the hot address of the new partition: %s, want %s", got, k.addr)
	}
	if _, has := r.cfg.Chains[testChain].EVM.HotAddresses[part]; has {
		t.Error("the base config was changed")
	}
	if _, err := s.SignDigest(ctx, [32]byte{7}, signer.SignOptions{JobID: "job-1", IntentPackage: []byte("pkg")}); err != nil {
		t.Fatalf("signing through the live signer: %v", err)
	}
	if got := party.asked(); len(got) == 0 || got[0] != "ks-1" {
		t.Errorf("the parties were asked for keysets %v, want ks-1", got)
	}
	// nothing new: no change
	before := r.gw.curDec()
	if err := r.gw.ReloadShards(ctx, r.cfg, nil, log); err != nil || r.gw.curDec() != before {
		t.Errorf("a reload with no new record changed the view (err %v)", err)
	}
	// a second record whose signer cannot be built leaves the view alone, and a later reload with the certificate back succeeds
	for id, sf := range r.cfg.Signers {
		sf.Coordinators = []MPCSignerFile{{Name: "A", Address: party.addr, CertFile: "/nonexistent.crt", KeyFile: "/nonexistent.key", ServerPin: server.pin},
			{Name: "B", Address: party.addr, CertFile: "/nonexistent.crt", KeyFile: "/nonexistent.key", ServerPin: server.pin}}
		r.cfg.Signers[id] = sf
	}
	k2 := newShardKey(t)
	if err := r.guard.ApplyShardEnvelope(ctx, r.cfg, r.rec(2, r.def(k2, 2), envOpt{}), r.clock(), "gateway", nil); err != nil {
		t.Fatal(err)
	}
	if err := r.gw.ReloadShards(ctx, r.cfg, nil, log); err == nil {
		t.Fatal("a signer that cannot be built was taken")
	}
	if r.gw.curDec() != before || r.gw.curSigners()[shardPart("ETH", 2)] != nil {
		t.Error("a failed reload changed the running view")
	}
	r.pointAt(party.addr, client, server)
	if err := r.gw.ReloadShards(ctx, r.cfg, nil, log); err != nil || r.gw.curSigners()[shardPart("ETH", 2)] == nil {
		t.Errorf("the retry with the certificate back: %v", err)
	}
	r.gw.CloseShardSigners()
}
