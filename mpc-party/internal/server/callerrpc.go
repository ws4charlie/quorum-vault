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

// callerRPCNames are the RPCs of the caller service: the only names caller_rpcs may list.
func callerRPCNames() map[string]bool {
	m := map[string]bool{}
	for _, md := range pb.MpcParty_ServiceDesc.Methods {
		m[md.MethodName] = true
	}
	for _, sd := range pb.MpcParty_ServiceDesc.Streams {
		m[sd.StreamName] = true
	}
	return m
}

// parseCallerRPCs checks caller_rpcs against caller_pins and the service's method names.
func parseCallerRPCs(rules map[string][]string, callerPins []string) (map[Pin]map[string]bool, error) {
	out := map[Pin]map[string]bool{}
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
			set[r] = true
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
	name := method[strings.LastIndex(method, "/")+1:]
	if allowed[name] {
		return nil
	}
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
