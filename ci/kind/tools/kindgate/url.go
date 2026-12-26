package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	neturl "net/url"
	"os"
	"strings"
)

// scrubURL returns err with every form of the RPC URL in its text replaced by <rpc-url>: go-ethereum wraps url.Error, which prints the whole URL on a
// timeout, a DNS or a TLS failure, and the URL may carry an API key (in its path, query or user part). nil stays nil.
func scrubURL(err error, raw string) error {
	if err == nil || raw == "" {
		return err
	}
	msg := err.Error()
	forms := []string{raw, strings.TrimRight(raw, "/")}
	if u, perr := neturl.Parse(raw); perr == nil {
		forms = append(forms, u.String(), u.Redacted())
		if p := u.EscapedPath(); len(p) > 1 {
			forms = append(forms, p, u.Path)
		}
		if u.RawQuery != "" {
			forms = append(forms, u.RawQuery)
		}
		if u.User != nil {
			forms = append(forms, u.User.String())
		}
	}
	for _, f := range forms {
		if len(f) > 1 {
			msg = strings.ReplaceAll(msg, f, "<rpc-url>")
		}
	}
	return errors.New(msg)
}

// urlInfo is what urlinfo prints about an RPC URL: where its node is, and whether it is a node inside the cluster that stands in for the chain.
type urlInfo struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	StandIn bool   `json:"stand_in"`
}

// parseRPCURL accepts https://<host>[:port][/path][?query] (the real chain) and http://<svc>.<ns>.svc[.cluster.local][:port][/path] (a stand-in in the
// cluster). It refuses a user part (user:password@: a key goes in the path or the query), any other scheme, and plain http to anything else.
func parseRPCURL(raw string) (urlInfo, error) {
	u, err := neturl.Parse(raw)
	if err != nil {
		return urlInfo{}, errors.New("the RPC URL does not parse") // not err: it quotes the URL
	}
	if u.User != nil {
		return urlInfo{}, errors.New("the RPC URL has a user part (user:password@): refused; put a key in the path or the query")
	}
	host := u.Hostname()
	if host == "" || u.Opaque != "" {
		return urlInfo{}, errors.New("the RPC URL has no host")
	}
	port := 0
	if p := u.Port(); p != "" {
		if _, err := fmt.Sscan(p, &port); err != nil || port < 1 || port > 65535 {
			return urlInfo{}, errors.New("the RPC URL's port is not a port")
		}
	}
	switch u.Scheme {
	case "https":
		if port == 0 {
			port = 443
		}
		if parts := strings.Split(host, "."); strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".svc.cluster.local") || len(parts) < 2 {
			return urlInfo{}, errors.New("an https RPC URL must name a public host (the real chain)")
		}
		return urlInfo{Host: host, Port: port}, nil
	case "http":
		if port == 0 {
			port = 80
		}
		name := strings.TrimSuffix(strings.TrimSuffix(host, ".cluster.local"), ".svc")
		if (strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".svc.cluster.local")) && len(strings.Split(name, ".")) == 2 {
			return urlInfo{Host: host, Port: port, StandIn: true}, nil
		}
	}
	return urlInfo{}, errors.New("the RPC URL must be https://... (the real chain) or http://<service>.<namespace>.svc[:port] (a stand-in in this cluster)")
}

// urlinfo -file F: parses the RPC URL in F (never an argument: it may carry a key) and prints {"host","port","stand_in"}.
func urlinfo(args []string) error {
	fs := flag.NewFlagSet("urlinfo", flag.ExitOnError)
	file := fs.String("file", "", "file with the RPC URL")
	chain := chainFlag(fs)
	fs.Parse(args)
	ch, err := chain()
	if err != nil {
		return err
	}
	raw, err := readURL(*file)
	if err != nil {
		return err
	}
	info, err := parseRPCURL(raw)
	if err != nil {
		return err
	}
	if err := ch.checkURL(info); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(info)
}
