package idp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeKube is a Kubernetes API with Secrets of one namespace: it records every call and answers as the API does (404, 409, 403, 503 as set).
type fakeKube struct {
	*httptest.Server
	mu      sync.Mutex
	secrets map[string]map[string]string // name -> data (base64 values, as the API returns)
	calls   []string
	status  int // when set, every call answers this
}

func newFakeKube(t *testing.T) (*fakeKube, string) {
	t.Helper()
	k := &fakeKube{secrets: map[string]map[string]string{}}
	k.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.calls = append(k.calls, r.Method+" "+r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer pod-token" {
			w.WriteHeader(401)
			return
		}
		if k.status != 0 {
			w.WriteHeader(k.status)
			return
		}
		b, _ := io.ReadAll(r.Body)
		var o struct {
			Metadata   struct{ Name string } `json:"metadata"`
			StringData map[string]string     `json:"stringData"`
		}
		json.Unmarshal(b, &o)
		const base = "/api/v1/namespaces/gate-ns/secrets"
		name := strings.TrimPrefix(r.URL.Path, base+"/")
		store := func(n string) {
			d := map[string]string{}
			for key, v := range o.StringData {
				d[key] = base64.StdEncoding.EncodeToString([]byte(v))
			}
			k.secrets[n] = d
		}
		switch {
		case r.Method == "GET" && r.URL.Path != base:
			d, ok := k.secrets[name]
			if !ok {
				w.WriteHeader(404)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"data": d})
		case r.Method == "POST" && r.URL.Path == base:
			if _, ok := k.secrets[o.Metadata.Name]; ok {
				w.WriteHeader(409)
				return
			}
			store(o.Metadata.Name)
			w.WriteHeader(201)
		case r.Method == "PUT":
			store(name)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(k.Close)
	tok := filepath.Join(t.TempDir(), "token")
	os.WriteFile(tok, []byte("pod-token\n"), 0o600)
	return k, tok
}

func (k *fakeKube) plain(name, key string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	b, _ := base64.StdEncoding.DecodeString(k.secrets[name][key])
	return string(b)
}

// Guard: the k8s_secret delivery creates the one named Secret, updates it for the same client, refuses another client's Secret, and maps 403 and 503.
func TestK8sSecretDelivery(t *testing.T) {
	kube, tok := newFakeKube(t)
	w, err := NewK8sSecret(kube.URL, "gate-ns", "gate-credentials", tok, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	target, err := w.Write(ctx, "agentgate-acme", NewSecret("s1"))
	if err != nil || target != "k8s:gate-ns/gate-credentials" {
		t.Fatalf("create: %q %v", target, err)
	}
	if kube.plain("gate-credentials", "client_id") != "agentgate-acme" || kube.plain("gate-credentials", "client_secret") != "s1" {
		t.Fatal("the Secret does not hold the credentials")
	}
	if _, err := w.Write(ctx, "agentgate-acme", NewSecret("s2")); err != nil || kube.plain("gate-credentials", "client_secret") != "s2" {
		t.Fatalf("update: %v", err)
	}
	var rf *RefusedError
	if _, err := w.Write(ctx, "agentgate-other", NewSecret("x")); !errors.As(err, &rf) || !strings.Contains(rf.Reason, "another client") {
		t.Fatalf("another client's Secret: %v", err)
	}
	if kube.plain("gate-credentials", "client_secret") != "s2" {
		t.Error("another client's secret overwrote the Secret")
	}
	// the worker touches that one Secret in that one namespace, with GET, POST (create) and PUT (update) only
	for _, c := range kube.calls {
		if !strings.Contains(c, "/api/v1/namespaces/gate-ns/secrets") || strings.HasPrefix(c, "DELETE") || strings.HasPrefix(c, "PATCH") || (strings.Contains(c, "/secrets/") && !strings.HasSuffix(c, "/gate-credentials")) {
			t.Errorf("unexpected call %q", c)
		}
	}
	kube.status = 403
	if _, err := w.Write(ctx, "agentgate-acme", NewSecret("x")); !errors.As(err, &rf) || !strings.Contains(rf.Reason, "service account may not") {
		t.Errorf("403: %v", err)
	}
	kube.status = 503
	if _, err := w.Write(ctx, "agentgate-acme", NewSecret("x")); !errors.Is(err, ErrTransient) {
		t.Errorf("503: %v", err)
	}
	if _, err := NewK8sSecret(kube.URL, "Bad_NS", "n", tok, nil); err == nil {
		t.Error("a bad namespace")
	}
}

// Guard: Deliveries dispatches on the mode: sealed gives a blob and no Secret write; k8s_secret without a writer is refused; an unknown mode is invalid.
func TestDeliveriesModes(t *testing.T) {
	k, _ := GenerateSealKey()
	d := Deliveries{}
	got, err := d.Deliver(context.Background(), "agentgate-acme", NewSecret("zz"), DeliveryRequest{Mode: ModeSealed, SealKey: k.Public})
	if err != nil || got.Mode != ModeSealed || got.Sealed == "" || strings.Contains(got.Sealed, "zz") || got.At.IsZero() {
		t.Fatalf("sealed: %+v %v", got, err)
	}
	var rf *RefusedError
	if _, err := d.Deliver(context.Background(), "c", NewSecret("zz"), DeliveryRequest{Mode: ModeK8sSecret}); !errors.As(err, &rf) {
		t.Errorf("k8s_secret without a writer: %v", err)
	}
	if _, err := d.Deliver(context.Background(), "c", NewSecret("zz"), DeliveryRequest{Mode: "email"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown mode: %v", err)
	}
}
