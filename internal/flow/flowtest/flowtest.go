// Package flowtest has what tests of flows share. It is linked into no binary.
package flowtest

import (
	"context"
	"encoding/json"

	"github.com/ws4charlie/quorum-vault/internal/flow"
)

// AnyParams accepts any JSON.
func AnyParams(p json.RawMessage) (json.RawMessage, error) { return p, nil }

// Step is a step for Kind: Fn nil means "done with {}".
type Step struct {
	Name         string
	Irreversible bool
	Fn           flow.Func
}

// Kind builds a kind of flow from steps, for a test to register.
func Kind(name string, steps ...Step) flow.Kind {
	k := flow.Kind{Name: name, Validate: AnyParams}
	for _, s := range steps {
		fn := s.Fn
		if fn == nil {
			fn = func(context.Context, *flow.In) (json.RawMessage, error) { return json.RawMessage(`{}`), nil }
		}
		k.Steps = append(k.Steps, flow.Step{Name: s.Name, Irreversible: s.Irreversible, Run: fn})
	}
	return k
}

// Fail returns a step function that fails with the stable code "boom" for as long as fails() says so.
func Fail(fails func() bool) flow.Func {
	return func(context.Context, *flow.In) (json.RawMessage, error) {
		if fails() {
			return nil, &flow.StepError{Code: "boom", Message: "the test step failed"}
		}
		return json.RawMessage(`{"ok":true}`), nil
	}
}
