package ceremony

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ws4charlie/quorum-vault/mpc-party/api/admin"
)

// The ceremony runner. It holds a caller certificate for party A and NO signing key. For each approved dkg_authorization change it: rebuilds the request from the change's canonical
// bytes and the admins' signatures, verifies it itself (AuthorizedRequest: the check of `qv-party-admin verify` against the admin set it is told), has the Executor run it (`qv-party-admin
// dkg -live`: the same check again against what every party reports, then the call on party A, then the parties' own status), and records the outcome through the one marker function.
// A request is used ONCE: before the call the runner writes a record to its own state file, and a change whose record says "started" without an end is never run again (the parties
// would refuse the file anyway); it is marked refused so that a person looks at the parties' status and starts a new change.

// Pending is an approved dkg_authorization change offered to the runner.
type Pending struct {
	ID        string
	Canonical []byte
	Approvals []byte
}

// Source is the runner's side of the business database (a pool connected as qv_ceremony).
type Source interface {
	Pending(ctx context.Context) ([]Pending, error)
	// Mark records that the ceremony worked (result) or was refused (reason). It reports whether the change was still markable.
	Mark(ctx context.Context, id string, applied bool, result json.RawMessage, reason string) (bool, error)
}

// Result is what a ceremony made: public data only.
type Result struct {
	KeysetID   string            `json:"keyset_id"`
	PublicKey  string            `json:"public_key"` // hex
	Generation int               `json:"generation"`
	Scheme     string            `json:"scheme"`
	Addresses  map[string]string `json:"addresses,omitempty"` // by chain family
}

// Executor runs one request on the parties.
type Executor interface {
	// DKG sends the request file (a v2 file with its signatures) through party A and returns what the parties report. An error means the ceremony did not complete: the file may be used up.
	DKG(ctx context.Context, requestFile string, p Payload) (Result, error)
}

// Runner is the ceremony runner.
type Runner struct {
	Src     Source
	Exec    Executor
	Policy  func() admin.Policy // the admin set, threshold, domain and validity the runner is told (the parties' own configuration)
	State   *State
	Now     func() time.Time
	Log     *slog.Logger
	WorkDir string // where a request file is written for the call (mode 0700, removed after)
}

// Once handles the pending changes one time. It never returns an error for a change it refused: that is recorded and logged. A database error is returned.
func (r *Runner) Once(ctx context.Context) error {
	if r.Now == nil {
		r.Now = time.Now
	}
	pend, err := r.Src.Pending(ctx)
	if err != nil {
		return err
	}
	for _, p := range pend {
		if err := r.handle(ctx, p); err != nil {
			return err
		}
	}
	return nil
}

func (r *Runner) refuse(ctx context.Context, p Pending, reason string) error {
	r.Log.Error("ALERT dkg authorization refused", "change", p.ID, "reason", reason)
	ok, err := r.Src.Mark(ctx, p.ID, false, nil, reason)
	if err != nil {
		return err
	}
	if ok {
		if err := r.State.Put(Entry{Change: p.ID, State: "refused", Reason: reason, At: r.Now().UTC()}); err != nil {
			r.Log.Error("the local record could not be written", "error", err.Error())
		}
	}
	return nil
}

func (r *Runner) handle(ctx context.Context, p Pending) error {
	// a change this runner already handled: never run a request twice
	if e, ok := r.State.Get(p.ID); ok {
		switch e.State {
		case "done": // the marker was lost after the ceremony: write it again with the result kept
			res, _ := json.Marshal(e.Result)
			_, err := r.Src.Mark(ctx, p.ID, true, res, "")
			return err
		case "refused":
			_, err := r.Src.Mark(ctx, p.ID, false, nil, e.Reason)
			return err
		default: // "started": the call began and its end was not recorded
			return r.refuse(ctx, p, "this runner started the ceremony and did not record its end: check the parties' status (qv-party-admin status) before anything else; a request is used once, so make a new change")
		}
	}
	pol := r.Policy()
	payload, req, err := AuthorizedRequest(p.Canonical, p.Approvals, pol, r.Now())
	if err != nil {
		return r.refuse(ctx, p, "the runner refuses the request: "+err.Error())
	}
	// replay by keyset id: the same keyset id in another change (the database refuses it, and this is the second line)
	if r.State.KeysetDone(payload.KeysetID, p.ID) {
		return r.refuse(ctx, p, "this runner already ran a ceremony for keyset "+payload.KeysetID)
	}
	dir, err := os.MkdirTemp(r.WorkDir, "dkg-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "request.json")
	if err := os.WriteFile(file, req.JSON(), 0o600); err != nil {
		return err
	}
	// the record comes BEFORE the call: whatever happens next, the request is not run again
	if err := r.State.Put(Entry{Change: p.ID, Keyset: payload.KeysetID, State: "started", At: r.Now().UTC()}); err != nil {
		return fmt.Errorf("the local record could not be written, so the ceremony is not run: %w", err)
	}
	r.Log.Info("dkg ceremony starting", "change", p.ID, "keyset", payload.KeysetID, "scheme", payload.Scheme, "signatures", len(req.Signatures))
	res, err := r.Exec.DKG(ctx, file, payload)
	if err != nil {
		reason := "the ceremony failed (the parties' status is the truth; the request may be used up): " + trim(err.Error(), 300)
		if e2 := r.State.Put(Entry{Change: p.ID, Keyset: payload.KeysetID, State: "refused", Reason: reason, At: r.Now().UTC()}); e2 != nil {
			r.Log.Error("the local record could not be written", "error", e2.Error())
		}
		r.Log.Error("ALERT dkg ceremony failed", "change", p.ID, "keyset", payload.KeysetID, "error", trim(err.Error(), 300))
		_, e3 := r.Src.Mark(ctx, p.ID, false, nil, reason)
		return e3
	}
	res.Scheme = payload.Scheme
	if res.Addresses == nil {
		res.Addresses = AddressesOf(payload.Scheme, res.PublicKey)
	}
	if err := r.State.Put(Entry{Change: p.ID, Keyset: payload.KeysetID, State: "done", Result: &res, At: r.Now().UTC()}); err != nil {
		r.Log.Error("the local record could not be written", "error", err.Error())
	}
	raw, _ := json.Marshal(res)
	if _, err := r.Src.Mark(ctx, p.ID, true, raw, ""); err != nil {
		return err
	}
	r.Log.Info("dkg ceremony done", "change", p.ID, "keyset", res.KeysetID, "generation", res.Generation)
	return nil
}

var (
	rePEM    = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*-----.*?(-----END [A-Z ]*-----|$)`)
	reKV     = regexp.MustCompile(`(?i)\b[a-z_-]*(seed|secret|share|passphrase|password|pin|token|private)[a-z_-]*\s*[=:]\s*\S+`)
	reLongHx = regexp.MustCompile(`[0-9a-fA-F]{64,}`)
)

// scrub cuts what must never be copied from a tool's message into a record, a log or the database: PEM blocks, secret-looking key=value pairs and long hex strings. The tool prints
// none of these (it holds no secret); this is the second line.
func scrub(s string) string {
	s = rePEM.ReplaceAllString(s, "[removed]")
	s = reKV.ReplaceAllString(s, "[removed]")
	return reLongHx.ReplaceAllString(s, "[removed]")
}

func trim(s string, n int) string {
	s = scrub(s)
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// ---- the runner's own record: a request is used once ----

// Entry is one line of the record. It holds public data only (a change id, a keyset id, a reason, the public result).
type Entry struct {
	Change string    `json:"change"`
	Keyset string    `json:"keyset,omitempty"`
	State  string    `json:"state"` // started | done | refused
	Reason string    `json:"reason,omitempty"`
	Result *Result   `json:"result,omitempty"`
	At     time.Time `json:"at"`
}

// State is the record: JSON lines in a file, written and synced before it is relied on. A runner that loses it still cannot repeat a ceremony (the parties accept a file once and
// refuse an existing keyset), but would try; keep it on a volume.
type State struct {
	mu      sync.Mutex
	path    string
	entries map[string]Entry
}

// OpenState reads (or creates) the record at path.
func OpenState(path string) (*State, error) {
	s := &State{path: path, entries: map[string]Entry{}}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e Entry
		if json.Unmarshal([]byte(line), &e) != nil {
			return nil, fmt.Errorf("the record %s is damaged: refusing to start (a request must never run twice)", path)
		}
		s.entries[e.Change] = e // the last line of a change wins
	}
	return s, nil
}

// Get returns the last entry of a change.
func (s *State) Get(change string) (Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[change]
	return e, ok
}

// KeysetDone reports whether a change other than `except` started or finished a ceremony for the keyset.
func (s *State) KeysetDone(keyset, except string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.entries {
		if e.Keyset == keyset && e.Change != except && (e.State == "started" || e.State == "done") {
			return true
		}
	}
	return false
}

// Put appends an entry and syncs the file.
func (s *State) Put(e Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	line, _ := json.Marshal(e)
	f, err := os.OpenFile(s.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	s.entries[e.Change] = e
	return nil
}

// Changes lists the changes in the record (tests).
func (s *State) Changes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for c := range s.entries {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// ---- the database side ----

// PGSource is the Source of a business database pool connected as qv_ceremony.
type PGSource struct{ Pool *pgxpool.Pool }

// Pending implements Source.
func (s PGSource) Pending(ctx context.Context) ([]Pending, error) {
	rows, err := s.Pool.Query(ctx, `SELECT id::text, canonical, approvals FROM zone_dkg_changes ORDER BY expires_at, id LIMIT 10`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Pending
	for rows.Next() {
		var p Pending
		if err := rows.Scan(&p.ID, &p.Canonical, &p.Approvals); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Mark implements Source.
func (s PGSource) Mark(ctx context.Context, id string, applied bool, result json.RawMessage, reason string) (bool, error) {
	var ok bool
	var res any
	var why any
	if applied {
		res = string(result)
	} else {
		why = reason
	}
	err := s.Pool.QueryRow(ctx, `SELECT zone_dkg_change_mark($1::uuid, $2, $3::jsonb, $4)`, id, applied, res, why).Scan(&ok)
	return ok, err
}

// Run polls until ctx ends.
func (r *Runner) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := r.Once(ctx); err != nil && ctx.Err() == nil {
			r.Log.Error("the ceremony runner could not read or mark a change", "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
