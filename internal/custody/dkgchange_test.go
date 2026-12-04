package custody

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ws4charlie/quorum-vault/internal/ceremony"
)

func dkgSvc(t *testing.T, threshold int) (*Service, []ed25519.PrivateKey) {
	t.Helper()
	ceremony.RegisterChangeKinds()
	s := changeSvc(t, false)
	var keys []ed25519.PrivateKey
	var pubs [][]byte
	for i := 0; i < 3; i++ {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		keys, pubs = append(keys, priv), append(pubs, pub)
	}
	s.ChangeCfg.DKG = DKGSettings{AdminKeys: pubs, Threshold: threshold, Domain: "prod", MaxWindow: time.Hour, Identities: map[string]string{hex.EncodeToString(pubs[2]): "carol"}}
	return s, keys
}

func mkDKG(t *testing.T, s *Service, requester, keyset string, window time.Duration) (Change, ceremony.Payload) {
	t.Helper()
	p, err := ceremony.NewPayload(keyset, "ecdsa-2of3", "", "prod", s.Now(), window, func(b []byte) error { _, e := rand.Read(b); return e })
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(p)
	c, _, err := s.CreateChange(context.Background(), ChangeRequest{Kind: ceremony.ChangeKind, Payload: raw, RequestedBy: requester, IdempotencyKey: "k-" + keyset})
	if err != nil {
		t.Fatal(err)
	}
	return c, p
}

func sign(t *testing.T, p ceremony.Payload, k ed25519.PrivateKey) ([]byte, []byte) {
	t.Helper()
	msg, err := ceremony.Message(p)
	if err != nil {
		t.Fatal(err)
	}
	return k.Public().(ed25519.PublicKey), ed25519.Sign(k, msg)
}

// Guard: the core stores party-admin signatures and counts distinct ones; M of them approve the change; a key twice counts once; an unknown key, a bad signature, a window that has
// passed, a person's approval and a change of another kind are refused; the requester's own admin key (when the core knows whose it is) is refused.
func TestPartySignaturesApproveAtM(t *testing.T) {
	ctx := context.Background()
	s, keys := dkgSvc(t, 2)
	c, p := mkDKG(t, s, "alice", "ks-one", 30*time.Minute)
	if got := s.ChangeApprovalsRequiredFor(ceremony.ChangeKind); got != 2 {
		t.Fatalf("required %d", got)
	}
	pub0, sig0 := sign(t, p, keys[0])
	got, err := s.AddPartySignature(ctx, c.ID, pub0, sig0)
	if err != nil || got.Status != ChangePending {
		t.Fatalf("first signature: %v %s", err, got.Status)
	}
	if got, err = s.AddPartySignature(ctx, c.ID, pub0, sig0); err != nil || got.Status != ChangePending || len(got.Approvals) != 1 {
		t.Fatalf("the same key again: %v %s %d approvals", err, got.Status, len(got.Approvals))
	}
	// refusals
	outsider, osig := func() ([]byte, []byte) {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		msg, _ := ceremony.Message(p)
		return pub, ed25519.Sign(priv, msg)
	}()
	if _, err := s.AddPartySignature(ctx, c.ID, outsider, osig); !errors.Is(err, ErrInvalid) {
		t.Errorf("an unknown admin key: %v", err)
	}
	pub1, sig1 := sign(t, p, keys[1])
	bad := append([]byte(nil), sig1...)
	bad[0] ^= 0xff
	if _, err := s.AddPartySignature(ctx, c.ID, pub1, bad); !errors.Is(err, ErrInvalid) {
		t.Errorf("a bad signature: %v", err)
	}
	if _, err := s.AddPartySignature(ctx, c.ID, pub1, sig0); !errors.Is(err, ErrInvalid) { // another admin's signature under this key
		t.Errorf("another key's signature: %v", err)
	}
	pub2, sig2 := sign(t, p, keys[2]) // carol's key; carol is not the requester here, alice is: fine
	_ = pub2
	_ = sig2
	if _, err := s.AddChangeApproval(ctx, c.ID, ChangeApproval{Actor: "bob", Signature: make([]byte, 64)}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a person's approval of a dkg change: %v", err)
	}
	if got, err = s.AddPartySignature(ctx, c.ID, pub1, sig1); err != nil || got.Status != ChangeApproved {
		t.Fatalf("the second distinct admin: %v %s", err, got.Status)
	}
	if _, err := s.AddPartySignature(ctx, c.ID, pub2, sig2); !errors.Is(err, ErrChangeNotPending) {
		t.Errorf("a signature after approval: %v", err)
	}
	// the requester cannot sign with their own admin key
	c2, p2 := mkDKG(t, s, "carol", "ks-two", 30*time.Minute)
	pubC, sigC := sign(t, p2, keys[2])
	if _, err := s.AddPartySignature(ctx, c2.ID, pubC, sigC); !errors.Is(err, ErrSelfApproval) {
		t.Errorf("the requester's own key: %v", err)
	}
	// the request window has passed (the change itself has not expired)
	c3, p3 := mkDKG(t, s, "alice", "ks-three", 2*time.Minute)
	real := s.Now
	s.Now = func() time.Time { return real().Add(5 * time.Minute) }
	pubW, sigW := sign(t, p3, keys[0])
	if _, err := s.AddPartySignature(ctx, c3.ID, pubW, sigW); !errors.Is(err, ErrDKGWindow) {
		t.Errorf("after the request window: %v", err)
	}
	s.Now = real
	// a change of another kind
	other := mkChange(t, s, "alice", "other")
	if _, err := s.AddPartySignature(ctx, other.ID, pub0, sig0); !errors.Is(err, ErrInvalid) {
		t.Errorf("a noop change: %v", err)
	}
	// off when no admin set is configured
	s.ChangeCfg.DKG = DKGSettings{}
	if _, err := s.AddPartySignature(ctx, c3.ID, pub0, sig0); !errors.Is(err, ErrDKGOff) {
		t.Errorf("not configured: %v", err)
	}
}

// Guard: a keyset id is never reused: a second dkg_authorization change with the same id is refused by the database, whoever asks and whatever became of the first.
func TestKeysetIDIsNeverReused(t *testing.T) {
	s, _ := dkgSvc(t, 2)
	ctx := context.Background()
	mkDKG(t, s, "alice", "ks-same", 30*time.Minute)
	p, _ := ceremony.NewPayload("ks-same", "ecdsa-2of3", "", "prod", s.Now(), 30*time.Minute, func(b []byte) error { _, e := rand.Read(b); return e })
	raw, _ := json.Marshal(p)
	if _, _, err := s.CreateChange(ctx, ChangeRequest{Kind: ceremony.ChangeKind, Payload: raw, RequestedBy: "bob", IdempotencyKey: "another-key"}); err == nil {
		t.Fatal("a second change for the same keyset id was stored")
	}
}
