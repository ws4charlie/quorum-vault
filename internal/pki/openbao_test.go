package pki_test

import (
	"os"
	"strings"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/pki"
)

const planFile = "../../deploy/openbao/pki-plan.json"

// The OpenBao roles are made from the catalog; a hand edit of either side fails here. Fix: go generate ./internal/pki
func TestPlanIsInSyncWithTheCatalog(t *testing.T) {
	want, err := pki.PlanJSON()
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(planFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatal("deploy/openbao/pki-plan.json differs from internal/pki/catalog.go: run `go generate ./internal/pki` and commit the result")
	}
}

// A role can sign only names of its own mount's zone, except the link roles (business names, for signing clusters), and never a name another role
// of the other kind owns: this is the rule "a role that can sign a business CN must never be usable by a signing cluster" (Postgres and Kafka read the CN).
func TestPlanRolesKeepTheZonesApart(t *testing.T) {
	p := pki.Plan()
	for _, r := range p.Roles {
		if r.Mount != pki.Mount(r.Zone) {
			t.Errorf("role %s: mount %s for zone %s", r.Name, r.Mount, r.Zone)
		}
		for _, u := range r.AllowedURISANs {
			z, _, err := pki.ParseID(u)
			if err != nil || z != r.Zone {
				t.Errorf("role %s of zone %s allows %s", r.Name, r.Zone, u)
			}
		}
		if strings.HasPrefix(r.Name, "link-") && len(r.AllowedURISANs) != 1 {
			t.Errorf("link role %s allows %v: exactly its cluster's own link name", r.Name, r.AllowedURISANs)
		}
	}
	// a business CN reachable by a role bound to a signing cluster must be that cluster's own link name only
	linkOf := map[string]string{"signing-core": "gateway-link", "party-b": "cosigner-link-b", "party-c": "cosigner-link-c"}
	for _, r := range p.Roles {
		if r.Zone != pki.ZoneBusiness || r.Cluster == "" || r.Cluster == pki.ClusterBusiness {
			continue
		}
		if len(r.AllowedDomains) != 1 || r.AllowedDomains[0] != linkOf[r.Cluster] {
			t.Errorf("role %s (a signing cluster) can sign %v: want only %s", r.Name, r.AllowedDomains, linkOf[r.Cluster])
		}
	}
}

// Operators and AgentGate have roles of their own: no cluster's role signs an operator name.
func TestPlanOperatorNamesAreNotInClusterRoles(t *testing.T) {
	op := map[string]bool{}
	for _, e := range pki.Catalog {
		if e.Operator {
			op[pki.ID(e.Zone, e.Service)] = true
		}
	}
	for _, r := range pki.Plan().Roles {
		for _, u := range r.AllowedURISANs {
			if op[u] && r.Cluster != "" {
				t.Errorf("cluster role %s can sign the operator name %s", r.Name, u)
			}
		}
	}
}

// Every entry names a role that allows its URI, CN and production DNS names; a pinned one gets a year, the role that signs it allows it.
func TestPlanEntriesFitTheirRoles(t *testing.T) {
	p := pki.Plan()
	roles := map[string]pki.PlanRole{}
	for _, r := range p.Roles {
		roles[r.Name] = r
	}
	has := func(s []string, v string) bool {
		for _, x := range s {
			if x == v {
				return true
			}
		}
		return false
	}
	for _, e := range p.Entries {
		r, ok := roles[e.Role]
		if !ok {
			t.Fatalf("%s: role %s does not exist", e.URI, e.Role)
		}
		if !has(r.AllowedURISANs, e.URI) || !has(r.AllowedDomains, e.CN) {
			t.Errorf("%s: role %s does not allow its URI or CN", e.URI, e.Role)
		}
		for _, d := range e.DNS {
			if !pki.Loopback(d) && !has(r.AllowedDomains, d) {
				t.Errorf("%s: role %s does not allow the DNS name %s", e.URI, e.Role, d)
			}
		}
		if e.Pinned && (e.TTL != pki.PinnedTTL || r.MaxTTL != pki.PinnedTTL) {
			t.Errorf("%s: pinned, ttl %s, role max_ttl %s", e.URI, e.TTL, r.MaxTTL)
		}
		if !e.Pinned && e.TTL != pki.DefaultTTL {
			t.Errorf("%s: ttl %s", e.URI, e.TTL)
		}
	}
}
