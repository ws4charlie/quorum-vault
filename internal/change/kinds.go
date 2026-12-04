package change

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"unicode/utf8"
)

// Summary is a change put into words for people: one line and the fields behind it. It is built from the payload alone (a pure function of it), so the
// console's list and the approval page say the same.
type Summary struct {
	Text   string            `json:"text"`
	Fields map[string]string `json:"fields"`
}

// Kind is one kind of change: how its payload is checked and how it reads.
type Kind struct {
	Name string
	// DevOnly kinds exist only where the environment is dev or test; production refuses to create one.
	DevOnly bool
	// Validate checks the payload and returns it in the form that is stored (the same JSON, checked), or an error whose text names the problem. It must refuse unknown fields.
	Validate func(payload []byte) error
	// Summarize puts a valid payload into words.
	Summarize func(payload []byte) Summary
}

// Reserved are names a change kind may never have: the approvals queue uses them for other sources (a withdrawal's item kind is "withdrawal"), so a change of
// that kind would be taken for one of them in the list's filter and in /approvals/{kind}/{id}.
var Reserved = map[string]bool{"withdrawal": true}

// ErrUnknownKind is returned for a kind that is not registered, or is not allowed here.
var ErrUnknownKind = errors.New("change: unknown kind")

// MaxNote is the longest note of a noop change, in characters.
const MaxNote = 256

var registry = map[string]Kind{
	"noop": {
		Name:    "noop",
		DevOnly: true,
		Validate: func(p []byte) error {
			var v struct {
				Note *string `json:"note"`
			}
			if err := strictDecode(p, &v); err != nil {
				return err
			}
			if v.Note == nil {
				return errors.New(`payload needs "note"`)
			}
			if utf8.RuneCountInString(*v.Note) > MaxNote {
				return fmt.Errorf("note is longer than %d characters", MaxNote)
			}
			return nil
		},
		Summarize: func(p []byte) Summary {
			var v struct {
				Note string `json:"note"`
			}
			_ = json.Unmarshal(p, &v)
			return Summary{Text: "Test change (no effect): " + v.Note, Fields: map[string]string{"note": v.Note}}
		},
	},
}

// Register adds a kind to the registry. The kinds that need another package's parser (the Gate setting) are registered by that package at start-up, so this
// package stays free of it. A name registered twice, or a reserved one, panics: it is a mistake in the program, found at its first start.
func Register(k Kind) {
	if _, dup := registry[k.Name]; dup || Reserved[k.Name] || k.Validate == nil || k.Summarize == nil {
		panic("change: kind " + k.Name + " is registered twice, reserved or incomplete")
	}
	registry[k.Name] = k
}

// Registry says what may be created in an environment.
type Registry struct{ production bool }

// NewRegistry is the registry of an environment: production refuses every kind marked DevOnly (they do not exist there), so a test-only kind cannot be
// created, and so cannot be approved, in a real deployment.
func NewRegistry(production bool) Registry { return Registry{production: production} }

// Lookup returns the kind, or ErrUnknownKind when it is not registered or is dev-only in production.
func (r Registry) Lookup(name string) (Kind, error) {
	k, ok := registry[name]
	if Reserved[name] {
		return Kind{}, fmt.Errorf("%w %q: the name is reserved", ErrUnknownKind, name)
	}
	if !ok || (k.DevOnly && r.production) {
		return Kind{}, fmt.Errorf("%w %q", ErrUnknownKind, name)
	}
	return k, nil
}

// Kinds lists the names allowed here, sorted.
func (r Registry) Kinds() []string {
	var out []string
	for n, k := range registry {
		if !k.DevOnly || !r.production {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// Validate looks the kind up and checks the payload (a JSON object). It returns the kind.
func (r Registry) Validate(kind string, payload []byte) (Kind, error) {
	k, err := r.Lookup(kind)
	if err != nil {
		return Kind{}, err
	}
	if len(payload) == 0 || len(payload) > 64<<10 {
		return Kind{}, errors.New("payload must be a JSON object of at most 65536 bytes")
	}
	if _, err := CanonicalJSON(payload); err != nil {
		return Kind{}, err
	}
	if err := k.Validate(payload); err != nil {
		return Kind{}, err
	}
	return k, nil
}

// Summarize puts a stored change into words. A kind that is no longer allowed still reads (a row made in dev is not hidden): it gets a plain line.
func Summarize(kind string, payload []byte) Summary {
	if k, ok := registry[kind]; ok {
		return k.Summarize(payload)
	}
	return Summary{Text: "Change of kind " + kind, Fields: map[string]string{}}
}

func strictDecode(p []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(p))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("payload: %v", err)
	}
	return nil
}
