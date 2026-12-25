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
	return Summary{
		Text: fmt.Sprintf("Resolve parked %s %s on %s by %s: %s", r.OwnerKind, r.OwnerID, r.Chain, r.Action, r.Reason),
		Fields: map[string]string{"owner_kind": r.OwnerKind, "owner_id": r.OwnerID, "chain": r.Chain, "action": r.Action, "reason": r.Reason,
			"tracks": strings.Join(r.Tracks, ", "), "note": r.Note, "requested_by": r.RequestedBy},
	}
}

func init() {
	Register(Kind{Name: KindParkedRelease,
		Validate:  func(p []byte) error { _, err := ParseParkedRelease(p); return err },
		Summarize: summarizeParkedRelease,
	})
}
