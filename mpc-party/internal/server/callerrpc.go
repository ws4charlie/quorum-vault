package server

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	wire "github.com/ws4charlie/quorum-vault/mpc-party/api/cosigner"
	pb "github.com/ws4charlie/quorum-vault/mpc-party/api/mpcparty/v1"
)

// Per-caller RPC allow-list on the caller port (config caller_rpcs). A pin that is a key of caller_rpcs may call only the RPCs listed for it; a pin that is
// not (the plain form of caller_pins, the gateway) may call everything the port serves, as before. The check runs before the handler, on the certificate the TLS
// layer already verified against caller_pins.

// callerMethods maps each RPC name caller_rpcs may list to its full gRPC method path. Matching is on the full path, so a method of the same name on another service is never allowed.
var callerMethods = map[string]string{
	"DKG": pb.MpcParty_DKG_FullMethodName, "Node": pb.MpcParty_Node_FullMethodName, "Derive": pb.MpcParty_Derive_FullMethodName, "Sign": pb.MpcParty_Sign_FullMethodName,
	"Refresh": pb.MpcParty_Refresh_FullMethodName, "Health": pb.MpcParty_Health_FullMethodName, "Unfreeze": pb.MpcParty_Unfreeze_FullMethodName,
	"AdminSet": pb.MpcParty_AdminSet_FullMethodName, "RecoveryKey": pb.MpcParty_RecoveryKey_FullMethodName,
}

func callerRPCNames() map[string]bool {
	m := map[string]bool{}
	for n := range callerMethods {
		m[n] = true
	}
	return m
}

// parseCallerRPCs checks caller_rpcs against caller_pins and the service's method names.
func parseCallerRPCs(rules map[string][]string, callerPins []string) (map[Pin]map[string]bool, error) {
	out := map[Pin]map[string]bool{} // pin -> allowed FULL method paths
	if len(rules) == 0 {
		return out, nil
	}
	listed := map[Pin]bool{}
	for _, s := range callerPins {
		p, err := ParsePin(s)
		if err != nil {
			return nil, err
		}
		listed[p] = true
	}
	known := callerRPCNames()
	for k, rpcs := range rules {
		p, err := ParsePin(k)
		if err != nil {
			return nil, fmt.Errorf("caller_rpcs: %w", err)
		}
		if _, dup := out[p]; dup {
			return nil, fmt.Errorf("caller_rpcs: %s appears twice (two spellings of one pin): refused", k)
		}
		if !listed[p] {
			return nil, fmt.Errorf("caller_rpcs: %s is not one of caller_pins", k)
		}
		if len(rpcs) == 0 {
			return nil, fmt.Errorf("caller_rpcs: %s lists no RPC (remove the pin from caller_pins instead)", k)
		}
		set := map[string]bool{}
		for _, r := range rpcs {
			if !known[r] {
				names := make([]string, 0, len(known))
				for n := range known {
					names = append(names, n)
				}
				sort.Strings(names)
				return nil, fmt.Errorf("caller_rpcs: %s: unknown RPC %q (one of %s)", k, r, strings.Join(names, ", "))
			}
			set[callerMethods[r]] = true
		}
		out[p] = set
	}
	return out, nil
}

// callerAllowed reports whether the certificate behind ctx may call method ("/pkg.Service/Name"). Fails closed when the peer has no verified certificate.
func (s *Server) callerAllowed(ctx context.Context, method string, rules map[Pin]map[string]bool) error {
	if len(rules) == 0 {
		return nil
	}
	p, ok := peer.FromContext(ctx)
	if !ok {
		return status.Error(codes.PermissionDenied, "no peer")
	}
	ti, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(ti.State.PeerCertificates) == 0 {
		return status.Error(codes.PermissionDenied, "no client certificate")
	}
	pin := wire.PinOfCert(ti.State.PeerCertificates[0])
	allowed, restricted := rules[pin]
	if !restricted {
		return nil
	}
	if allowed[method] { // the full path, "/qv.mpcparty.v1.MpcParty/Sign"
		return nil
	}
	name := method[strings.LastIndex(method, "/")+1:]
	s.log.Warn("caller_refused", "role", s.cfg.Role, "pin", pin.String(), "rpc", name, "reason", "not in caller_rpcs for this pin")
	return status.Errorf(codes.PermissionDenied, "this caller certificate may not call %s on this party", name)
}

func (s *Server) callerUnary(rules map[Pin]map[string]bool) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		if err := s.callerAllowed(ctx, info.FullMethod, rules); err != nil {
			return nil, err
		}
		return h(ctx, req)
	}
}

func (s *Server) callerStream(rules map[Pin]map[string]bool) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) error {
		if err := s.callerAllowed(ss.Context(), info.FullMethod, rules); err != nil {
			return err
		}
		return h(srv, ss)
	}
}
