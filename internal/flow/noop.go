package flow

import (
	"bytes"
	"context"
	"encoding/json"
	"time"
)

// MaxNoopWait is the longest wait_seconds a noop flow may ask for.
const MaxNoopWait = 3600

// noopKind is the test kind: prepare (done at once), wait (waiting until wait_seconds have passed since it started; 0 is no wait) and finish (done). It
// does nothing else. It exists in dev and test only (NewRegistry), so a production Vault refuses to create one: its job is to let the engine, the API and
// the console's flow screens be tried end to end before a real kind exists.
func noopKind() Kind {
	return Kind{
		Name: "noop",
		Validate: func(params json.RawMessage) (json.RawMessage, error) {
			var p struct {
				WaitSeconds int `json:"wait_seconds"`
			}
			dec := json.NewDecoder(bytes.NewReader(params))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&p); err != nil {
				return nil, &ParamError{Field: "params", Message: "params must be an object with at most wait_seconds (a whole number)"}
			}
			if p.WaitSeconds < 0 || p.WaitSeconds > MaxNoopWait {
				return nil, &ParamError{Field: "params.wait_seconds", Message: "wait_seconds must be from 0 to 3600"}
			}
			return json.Marshal(p)
		},
		Steps: []Step{
			{Name: "prepare", Run: func(context.Context, *In) (json.RawMessage, error) { return json.RawMessage(`{"prepared":true}`), nil }},
			{Name: "wait", Run: func(_ context.Context, in *In) (json.RawMessage, error) {
				var p struct {
					WaitSeconds int `json:"wait_seconds"`
				}
				if err := json.Unmarshal(in.Params, &p); err != nil {
					return nil, err
				}
				if in.Now.Before(in.StartedAt.Add(time.Duration(p.WaitSeconds) * time.Second)) {
					return nil, ErrNotYet
				}
				return json.RawMessage(`{"waited":true}`), nil
			}},
			{Name: "finish", Run: func(context.Context, *In) (json.RawMessage, error) { return json.RawMessage(`{"finished":true}`), nil }},
		},
	}
}
