package flow_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/ws4charlie/quorum-vault/internal/flow"
	"github.com/ws4charlie/quorum-vault/internal/flow/flowtest"
)

// Guard (V13b fix2): a confirmation needs the kind registry (the kind's OnConfirm is what it authorizes), so the only entry point refuses a nil one; and a worker whose definition of a step
// disagrees with the flags the core stored when it created the flow (another environment) logs an ALERT, once per step of a kind.
func TestConfirmNeedsTheRegistryAndAFlagMismatchIsAnAlert(t *testing.T) {
	r := newRig(t)
	if err := r.reg.Register(flowtest.Kind("assist", flowtest.Step{Name: "a"}, flowtest.Step{Name: "ask", Assisted: true, Fn: flowtest.UntilConfirmed()})); err != nil {
		t.Fatal(err)
	}
	f := r.create(t, "assist", "k", "carol", `{}`)
	if _, err := flow.ConfirmBy(context.Background(), r.pool, nil, org, f.ID, "ask", "admin"); err == nil || !strings.Contains(err.Error(), "needs the kind registry") {
		t.Errorf("a confirmation without the registry: %v", err)
	}
	// the core created the flow with ask assisted; this worker's definition says it is not
	if _, err := r.pool.Exec(context.Background(), `UPDATE flow_steps SET assisted = false WHERE flow_id = $1 AND name = 'ask'`, f.ID); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	e := r.engine(func(e *flow.Engine) { e.Log = slog.New(slog.NewTextHandler(&logs, nil)) })
	for i := 0; i < 20; i++ {
		e.Once(context.Background())
	}
	if n := strings.Count(logs.String(), "ALERT flow step flags differ"); n != 1 {
		t.Errorf("%d ALERT lines for the mismatch over 20 rounds, want 1:\n%s", n, logs.String())
	}
	if !strings.Contains(logs.String(), "step=ask") {
		t.Errorf("the ALERT does not name the step: %s", logs.String())
	}
}
