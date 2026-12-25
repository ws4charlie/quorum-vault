package change

import (
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// KindParkedRelease resolves a parked payment (PC1, docs design PC-parked-resolution): an admin proposes it for one owner the core parked, people approve
// it, the signing zone verifies the approvals at the signature level and signs its verdict (ParkedVerdictPrefix), and only then does the core apply it:
// a parked_resolutions row bound to the verdict, and the ParkedResolve workflow, which runs the owner's cancel and releases the holds only once that cancel
// settled. The core builds the payload from its own records; the client gives only the action and a note. Registered here so qv-approve reads it too.
const KindParkedRelease = "parked_release"

// The actions of a parked_release. PC1 applies cancel only; abandon is PC2.
const (
	ParkedActionCancel  = "cancel"
	ParkedActionAbandon = "abandon"

	ParkedProofByAuthorization = "authorization"
)

// ParkedOwnerKinds are the owner kinds a parked_release may name (custody's owner kinds that run a cancel).
var ParkedOwnerKinds = []string{"withdrawal", "batch", "sweep", "to-cold", "consolidate", "drain", "rebalance"}

// Limits of a parked_release's text, in characters.
const (
	MaxParkedReason = 2048 // the parked reason snapshot, as the core stored it
	MaxParkedNote   = 256
	maxParkedTracks = 8
)

// ParkedRelease is the payload of a parked_release change. Every field but Note comes from the core's tables.
type ParkedRelease struct {
	OwnerKind   string   `json:"owner_kind"`
	OwnerID     string   `json:"owner_id"`
	Chain       string   `json:"chain"`
	Action      string   `json:"action"`
	Reason      string   `json:"reason"` // the owner's parked reason when proposed (starts with "parked:"): apply refuses if it changed
	Tracks      []string `json:"tracks"` // the owner's sign-job tracks: its send track and its cancel track
	Note        string   `json:"note"`
	RequestedBy string   `json:"requested_by"`
	// abandon only (PC2): the positive evidence, computed by the core when proposed, signed by the approvers and covered by the zone's verdict
	Proof *ParkedProof `json:"proof,omitempty"`
	// abandon only: the incident, required when S belongs to no owner of ours (free text, as in the write-off)
	Incident string `json:"incident,omitempty"`
}

// ParkedProof is an abandon's evidence (R1, R6): a named transaction S at safe depth on the best chain that consumed what every version of the owner
// needed. It never rests on "our transaction was not found".
type ParkedProof struct {
	Spender  string `json:"spender"`  // S: the txid (BTC), the transaction hash (EVM), the signature (Solana)
	Block    string `json:"block"`    // the hash of S's block (Solana: of its slot)
	Height   uint64 `json:"height"`   // the block height (Solana: the slot)
	Consumed string `json:"consumed"` // what S consumed: BTC "<txid>:<vout>", EVM "<address> nonce <n>", Solana "<nonce account> value <stored value>"
	// EVM: "authorization" when S is the type-4 transaction whose EIP-7702 authorization of the sender used nonce n (no transaction of the sender)
	By string `json:"by,omitempty"`
	// SpenderOwner is "<kind>:<id>" when S is a transaction of another owner of ours (no incident needed); empty when S is of no owner of ours
	SpenderOwner string `json:"spender_owner,omitempty"`
}

// ParseParkedRelease reads and checks a parked_release payload.
func ParseParkedRelease(p []byte) (ParkedRelease, error) {
	var r ParkedRelease
	if err := strictDecode(p, &r); err != nil {
		return r, err
	}
	for _, f := range []struct{ name, v string }{{"owner_kind", r.OwnerKind}, {"owner_id", r.OwnerID}, {"chain", r.Chain}, {"action", r.Action},
		{"reason", r.Reason}, {"note", r.Note}, {"requested_by", r.RequestedBy}} {
		if strings.TrimSpace(f.v) == "" {
			return r, fmt.Errorf(`payload needs "%s"`, f.name)
		}
	}
	if !slices.Contains(ParkedOwnerKinds, r.OwnerKind) {
		return r, fmt.Errorf("owner_kind %q is not one of %s", r.OwnerKind, strings.Join(ParkedOwnerKinds, ", "))
	}
	if r.Action != ParkedActionCancel && r.Action != ParkedActionAbandon {
		return r, fmt.Errorf("action must be %s or %s", ParkedActionCancel, ParkedActionAbandon)
	}
	if !strings.HasPrefix(r.Reason, "parked:") {
		return r, fmt.Errorf(`reason must be the owner's parked reason (it starts with "parked:")`)
	}
	if utf8.RuneCountInString(r.Reason) > MaxParkedReason {
		return r, fmt.Errorf("reason is longer than %d characters", MaxParkedReason)
	}
	if utf8.RuneCountInString(r.Note) > MaxParkedNote {
		return r, fmt.Errorf("note is longer than %d characters", MaxParkedNote)
	}
	if len(r.Tracks) == 0 || len(r.Tracks) > maxParkedTracks {
		return r, fmt.Errorf("tracks must name 1 to %d sign-job tracks", maxParkedTracks)
	}
	switch {
	case r.Action == ParkedActionCancel && (r.Proof != nil || r.Incident != ""):
		return r, fmt.Errorf("a cancel takes no proof and no incident")
	case r.Action == ParkedActionAbandon:
		if r.Proof == nil {
			return r, fmt.Errorf("an abandon needs its proof")
		}
		pf := r.Proof
		for _, f := range []struct{ name, v string }{{"proof.spender", pf.Spender}, {"proof.block", pf.Block}, {"proof.consumed", pf.Consumed}} {
			if strings.TrimSpace(f.v) == "" {
				return r, fmt.Errorf(`payload needs "%s"`, f.name)
			}
		}
		if pf.Height == 0 {
			return r, fmt.Errorf(`payload needs "proof.height"`)
		}
		if pf.By != "" && pf.By != ParkedProofByAuthorization {
			return r, fmt.Errorf(`proof.by must be empty or %q`, ParkedProofByAuthorization)
		}
		if pf.SpenderOwner == "" && strings.TrimSpace(r.Incident) == "" {
			return r, fmt.Errorf("S belongs to no owner of ours: an incident is required")
		}
	}
	if utf8.RuneCountInString(r.Incident) > MaxWriteoffIncident {
		return r, fmt.Errorf("incident is longer than %d characters", MaxWriteoffIncident)
	}
	for _, t := range r.Tracks {
		if t == "" || strings.ContainsAny(t, " \t\n") || !strings.Contains(t, ":") || !strings.HasSuffix(t, r.OwnerID) {
			return r, fmt.Errorf("track %q is not a track of %s %s", t, r.OwnerKind, r.OwnerID)
		}
	}
	return r, nil
}

func summarizeParkedRelease(p []byte) Summary {
	r, err := ParseParkedRelease(p)
	if err != nil {
		return Summary{Text: "Parked payment resolution (unreadable payload: " + err.Error() + ")", Fields: map[string]string{}}
	}
	sm := Summary{
		Text: fmt.Sprintf("Resolve parked %s %s on %s by %s: %s", r.OwnerKind, r.OwnerID, r.Chain, r.Action, r.Reason),
		Fields: map[string]string{"owner_kind": r.OwnerKind, "owner_id": r.OwnerID, "chain": r.Chain, "action": r.Action, "reason": r.Reason,
			"tracks": strings.Join(r.Tracks, ", "), "note": r.Note, "requested_by": r.RequestedBy},
	}
	if pf := r.Proof; pf != nil {
		// what each approver must look up on a node or explorer that is not the core's before signing (Gate item 9)
		by := "a transaction of no owner of ours (incident: " + r.Incident + ")"
		if pf.SpenderOwner != "" {
			by = "a transaction of our " + pf.SpenderOwner
		}
		sm.Text += fmt.Sprintf(". Evidence: %s consumed %s in block %s at height %d, %s", pf.Spender, pf.Consumed, pf.Block, pf.Height, by)
		sm.Fields["proof.spender"], sm.Fields["proof.block"], sm.Fields["proof.height"], sm.Fields["proof.consumed"] = pf.Spender, pf.Block, fmt.Sprint(pf.Height), pf.Consumed
		sm.Fields["proof.by"], sm.Fields["proof.spender_owner"], sm.Fields["incident"] = pf.By, pf.SpenderOwner, r.Incident
	}
	return sm
}

func init() {
	Register(Kind{Name: KindParkedRelease,
		Validate:  func(p []byte) error { _, err := ParseParkedRelease(p); return err },
		Summarize: summarizeParkedRelease,
	})
}
