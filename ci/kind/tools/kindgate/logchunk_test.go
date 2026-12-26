package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/ethclient"
)

// logNode answers eth_getLogs over at most max blocks, as an RPC plan does, and keeps the last span asked for.
func logNode(t *testing.T, max uint64, last *uint64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params []struct{ FromBlock, ToBlock hexutil.Uint64 }
		}
		if err := json.Unmarshal(b, &req); err != nil || req.Method != "eth_getLogs" {
			t.Errorf("%s: %v", b, err)
			return
		}
		*last = uint64(req.Params[0].ToBlock-req.Params[0].FromBlock) + 1
		if *last > max {
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32600,"message":"up to a %d block range"}}`, req.ID, max)
			return
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":[]}`, req.ID)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestProbeLogs(t *testing.T) {
	var last uint64
	srv := logNode(t, 10, &last)
	ec, err := ethclient.Dial(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer ec.Close()
	probe := func(head, span uint64) error {
		return probeLogs(context.Background(), ec, common.HexToAddress(baseUSDC), head, span)
	}
	if err := probe(5000, 2000); err == nil || !strings.Contains(err.Error(), "RPC_LOG_CHUNK") || !strings.Contains(err.Error(), "up to a 10 block range") {
		t.Fatalf("span 2000: %v, want a refusal with the provider's own words", err)
	} else if last != 2000 {
		t.Fatalf("asked for %d blocks, want 2000", last)
	}
	if err := probe(5000, 11); err == nil {
		t.Fatal("span 11 accepted")
	}
	if err := probe(5000, 10); err != nil || last != 10 {
		t.Fatalf("span 10: %v (asked %d)", err, last)
	}
	if err := probe(3, 10); err != nil || last != 4 {
		t.Fatalf("a chain of 4 blocks: %v (asked %d)", err, last)
	}
	for _, n := range []uint64{0, 10001} {
		if err := probe(5000, n); err == nil {
			t.Errorf("span %d accepted", n)
		}
	}
}

// The provider's words may repeat the URL: chaininfo names the host only.
func TestProbeMessageHasNoURL(t *testing.T) {
	const u = "https://base.example.com/v2/SECRETKEY"
	err := scrubURL(fmt.Errorf("%s: refused at %s, see /v2/SECRETKEY", hostOf(u), u), u)
	if strings.Contains(err.Error(), "SECRETKEY") || !strings.Contains(err.Error(), "base.example.com:") {
		t.Fatal(err)
	}
}

func TestCfgLogChunkBounds(t *testing.T) {
	f := filepath.Join(t.TempDir(), "u")
	if err := os.WriteFile(f, []byte("https://base.example.com/k"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"0", "10001"} {
		if err := cfgSepolia([]string{"-chain", "base", "-name", "USD Coin", "-version", "2", "-rpc-url-file", f, "-log-chunk", n}); err == nil || !strings.Contains(err.Error(), "RPC_LOG_CHUNK") {
			t.Errorf("-log-chunk %s: %v", n, err)
		}
	}
}
