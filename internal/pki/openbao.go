package pki

//go:generate go run ./gen -plan -o ../../deploy/openbao/pki-plan.json

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// The OpenBao (or Vault) PKI the certificates come from, in every environment. One mount per zone; under each mount the roles below. The
// roles and the table in deploy/helm/qv-certs/README.md ("Vault roles") are made from the catalog, never by hand: Plan() is the one source,
// deploy/openbao/pki-plan.json its generated copy (a test fails when they differ), and the setup scripts read the copy.

// The PKI mounts.
const (
	MountBusiness = "pki-business"
	MountSigning  = "pki-signing"
)

// Mount is the PKI mount of a zone.
func Mount(zone string) string {
	if zone == ZoneSigning {
		return MountSigning
	}
	return MountBusiness
}

// Role-name rules: a cluster's role is named like the cluster (business: business-cluster); a link role is link-<cluster>; operators have roles of
// their own, so a cluster's cert-manager can never ask for an owner-level name.
const (
	RoleBusinessCluster = "business-cluster"
	RoleAgentGate       = "agentgate"
	// the ceremony runner's two identities (V13a) each have a role of their own: whoever can sign `admin` must not be able to sign them, nor the reverse
	RoleCeremonyLink = "ceremony-link"
	RoleCeremony     = "ceremony"
	// RoleGateClient signs the CSRs of the per-Gate client certificates business/agentgate-<slug> (V12): the one role with a glob, because the names are made at run time. Only
	// the worker's narrow token (policy: sign on this role) may use it.
	RoleGateClient    = "gate-client"
	RoleAdminBusiness = "admin-business"
	RoleAdminSigning  = "admin-signing"
	// CloudNativePG's replication client certificate (CN streaming_replica) has roles of its own: whoever can sign `admin` must not be able to sign it, nor the reverse
	RoleReplicationBusiness = "postgres-replication-business"
	RoleReplicationSigning  = "postgres-replication-signing"
)

// PinnedTTL is the lifetime of a pinned identity (one year); every other identity lives DefaultTTL by default.
const (
	PinnedTTL  = "8760h"
	DefaultTTL = "72h"
	RoleMaxTTL = "720h" // MaxLeafTTL
	// GateClientTTL is the lifetime of a Gate client certificate (30 days) and the role's maximum: see internal/pki/csr.go.
	GateClientTTL = "720h"
)

// PlanRole is one OpenBao PKI role.
type PlanRole struct {
	Name           string   `json:"name"`
	Zone           string   `json:"zone"`
	Mount          string   `json:"mount"`
	Cluster        string   `json:"cluster,omitempty"`   // the cluster whose cert-manager may use it; empty for the operator roles
	AllowedURISANs []string `json:"allowedUriSans"`      // exactly the URI SANs of its names
	AllowedDomains []string `json:"allowedDomains"`      // CNs and DNS names a production certificate may carry
	DevDomains     []string `json:"devDomains"`          // loopback names, added only in dev, CI and kind
	AllowGlob      bool     `json:"allowGlob,omitempty"` // allowedDomains and allowedUriSans hold ONE glob (the Gate client role); every other role lists exact names
	AllowIPSans    bool     `json:"allowIpSans"`         // some name of the role carries an IP address in production; otherwise the role refuses IP SANs (dev adds loopback)
	ServerFlag     bool     `json:"serverFlag"`          // the union of its names' usages: the flag is the role's, not the request's
	ClientFlag     bool     `json:"clientFlag"`
	TTL            string   `json:"ttl"`
	MaxTTL         string   `json:"maxTtl"`
}

// PlanEntry says which role issues one identity and how.
type PlanEntry struct {
	Zone    string   `json:"zone"`
	Service string   `json:"service"`
	URI     string   `json:"uri"`
	CN      string   `json:"cn"`
	DNS     []string `json:"dnsNames"`
	IPs     []string `json:"ipAddresses"`
	Role    string   `json:"role"`
	Mount   string   `json:"mount"`
	TTL     string   `json:"ttl"`
	Pinned  bool     `json:"pinned"` // its key stays across renewals: the issuer SIGNS a CSR for the kept key, it does not issue a new one
}

// PlanDoc is the whole plan.
type PlanDoc struct {
	GeneratedFrom string      `json:"generatedFrom"`
	Mounts        []string    `json:"mounts"`
	Roles         []PlanRole  `json:"roles"`
	Entries       []PlanEntry `json:"entries"`
}

func roleFor(e Entry, cluster string) string {
	switch {
	case e.Service == "postgres-replication" && e.Zone == ZoneBusiness:
		return RoleReplicationBusiness
	case e.Service == "postgres-replication":
		return RoleReplicationSigning
	case e.Service == "agentgate" && e.Zone == ZoneBusiness:
		return RoleAgentGate
	case e.Service == "ceremony-link" && e.Zone == ZoneBusiness:
		return RoleCeremonyLink
	case e.Service == "ceremony" && e.Zone == ZoneSigning:
		return RoleCeremony
	case e.Operator && e.Zone == ZoneBusiness:
		return RoleAdminBusiness
	case e.Operator:
		return RoleAdminSigning
	case cluster == ClusterBusiness && e.Zone == ZoneBusiness:
		return RoleBusinessCluster
	case e.Zone == ZoneBusiness: // a link: business names in a signing cluster
		return "link-" + cluster
	default:
		return cluster
	}
}

// Plan is the OpenBao PKI plan made from the catalog. A name that several clusters hold (signing-db, admin, cosigner-socket) is allowed in each
// of those clusters' roles (one role per cluster), and the dev scripts use the first role in catalog order.
func Plan() PlanDoc {
	roles := map[string]*PlanRole{}
	var order []string
	add := func(name string, e Entry, cluster string) {
		r := roles[name]
		if r == nil {
			r = &PlanRole{Name: name, Zone: e.Zone, Mount: Mount(e.Zone), Cluster: cluster, TTL: DefaultTTL, MaxTTL: RoleMaxTTL,
				AllowedURISANs: []string{}, AllowedDomains: []string{}, DevDomains: []string{}}
			if e.Operator {
				r.Cluster = ""
			}
			roles[name] = r
			order = append(order, name)
		}
		r.AllowedURISANs = appendNew(r.AllowedURISANs, ID(e.Zone, e.Service))
		cn := e.CN
		if cn == "" {
			cn = e.Service
		}
		prodDNS, devDNS := splitLoopback(e.DNS)
		prodIP, devIP := splitLoopback(e.IPs)
		r.AllowedDomains = appendNew(r.AllowedDomains, append(append([]string{cn}, prodDNS...), prodIP...)...)
		r.DevDomains = appendNew(r.DevDomains, append(devDNS, devIP...)...)
		r.AllowIPSans = r.AllowIPSans || len(prodIP) > 0
		r.ServerFlag = r.ServerFlag || e.Usage&Server != 0
		r.ClientFlag = r.ClientFlag || e.Usage&Client != 0
		if e.Pinned {
			r.MaxTTL = PinnedTTL
		}
	}
	var entries []PlanEntry
	for _, e := range Catalog {
		first := ""
		for _, c := range e.Clusters {
			name := roleFor(e, c)
			if e.Operator {
				// an operator name is made for people and tools, not for a cluster: one role per zone (agentgate: its own)
				c = ""
			}
			if first == "" {
				first = name
			}
			add(name, e, c)
		}
		cn := e.CN
		if cn == "" {
			cn = e.Service
		}
		ttl := DefaultTTL
		if e.Pinned {
			ttl = PinnedTTL
		}
		entries = append(entries, PlanEntry{Zone: e.Zone, Service: e.Service, URI: ID(e.Zone, e.Service), CN: cn, DNS: nz(e.DNS), IPs: nz(e.IPs),
			Role: first, Mount: Mount(e.Zone), TTL: ttl, Pinned: e.Pinned})
	}
	// the Gate client role: not a catalog identity (the names do not exist until a Gate is registered), so it is added here, with its glob. Client use only; 30 days at most.
	gc := PlanRole{Name: RoleGateClient, Zone: ZoneBusiness, Mount: Mount(ZoneBusiness), AllowedURISANs: []string{ID(ZoneBusiness, "agentgate-*")}, AllowedDomains: []string{"agentgate-*"},
		DevDomains: []string{}, AllowGlob: true, ClientFlag: true, TTL: GateClientTTL, MaxTTL: GateClientTTL}
	order = append(order, gc.Name)
	roles[gc.Name] = &gc
	doc := PlanDoc{GeneratedFrom: "internal/pki/catalog.go (go generate ./internal/pki): do not edit", Mounts: []string{MountBusiness, MountSigning}, Entries: entries}
	for _, n := range order {
		r := roles[n]
		sort.Strings(r.AllowedURISANs)
		sort.Strings(r.AllowedDomains)
		sort.Strings(r.DevDomains)
		doc.Roles = append(doc.Roles, *r)
	}
	return doc
}

func nz(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func appendNew(dst []string, add ...string) []string {
	for _, a := range add {
		found := false
		for _, d := range dst {
			if d == a {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, a)
		}
	}
	return dst
}

// PlanJSON is the exact content of deploy/openbao/pki-plan.json: one role and one entry per line.
func PlanJSON() ([]byte, error) {
	p := Plan()
	var b strings.Builder
	line := func(v any) (string, error) { x, err := json.Marshal(v); return string(x), err }
	b.WriteString("{\n  \"generatedFrom\": " + fmt.Sprintf("%q", p.GeneratedFrom) + ",\n")
	m, _ := line(p.Mounts)
	b.WriteString("  \"mounts\": " + m + ",\n  \"roles\": [\n")
	for i, r := range p.Roles {
		l, err := line(r)
		if err != nil {
			return nil, err
		}
		b.WriteString("    " + l)
		if i < len(p.Roles)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("  ],\n  \"entries\": [\n")
	for i, e := range p.Entries {
		l, err := line(e)
		if err != nil {
			return nil, err
		}
		b.WriteString("    " + l)
		if i < len(p.Entries)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("  ]\n}\n")
	return []byte(b.String()), nil
}
