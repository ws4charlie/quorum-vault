package ceremony

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Guard: the tool runs with PATH and nothing else of the runner's environment: the database DSN, the link TLS paths, the state file and every other variable stay out of it.
func TestToolEnvironmentHoldsNoRunnerVariable(t *testing.T) {
	dir := t.TempDir()
	envFile := filepath.Join(dir, "env.txt")
	stub := filepath.Join(dir, "qv-party-admin")
	script := "#!/bin/sh\n/usr/bin/env > '" + envFile + "'\necho 'OK dkg: keyset ks-x generation 1'\necho 'root_public_key: 02" + strings.Repeat("11", 32) + "'\n"
	if err := os.WriteFile(stub, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QV_CEREMONY_DSN", "postgres://qv_ceremony:hunter2@db/x")
	t.Setenv("QV_LINK_TLS_KEY", "/etc/qv/link-tls/tls.key")
	t.Setenv("QV_CEREMONY_STATE", "/var/lib/qv/ceremony/record.jsonl")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "leakme")
	e := PartyAdminExec{Bin: stub, Parties: []string{"A=127.0.0.1:1@" + strings.Repeat("a", 64)}, Cert: "c", Key: "k"}
	if _, err := e.DKG(context.Background(), filepath.Join(dir, "req.json"), Payload{KeysetID: "ks-x"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if !strings.HasPrefix(line, "PATH=") && !strings.HasPrefix(line, "PWD=") && !strings.HasPrefix(line, "SHLVL=") && !strings.HasPrefix(line, "_=") {
			t.Errorf("the tool's environment has %q", strings.SplitN(line, "=", 2)[0])
		}
	}
	if strings.Contains(string(b), "hunter2") || strings.Contains(string(b), "leakme") {
		t.Error("a runner secret reached the tool")
	}
}
