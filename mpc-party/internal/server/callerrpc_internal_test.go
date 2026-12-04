package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"math/big"
	"testing"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"

	wire "github.com/ws4charlie/quorum-vault/mpc-party/api/cosigner"
)

// Matching is on the full method path: a restricted pin is allowed the real method and refused a method with the same NAME on another service.
func TestCallerAllowListMatchesFullMethodPaths(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "c"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pin := wire.PinOfCert(cert)
	rules, err := parseCallerRPCs(map[string][]string{pin.String(): {"Health"}}, []string{pin.String()})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: &Config{Role: "A"}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}}})
	if err := s.callerAllowed(ctx, "/qv.mpcparty.v1.MpcParty/Health", rules); err != nil {
		t.Errorf("the real Health: %v", err)
	}
	for _, m := range []string{"/other.v1.Other/Health", "/qv.mpcparty.v1.Other/Health", "Health", "/qv.mpcparty.v1.MpcParty/Sign"} {
		if err := s.callerAllowed(ctx, m, rules); err == nil {
			t.Errorf("%s was allowed", m)
		}
	}
}
