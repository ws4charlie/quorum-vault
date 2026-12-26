package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// Every address in the lane's files that is written in mixed case passes its EIP-55 checksum (a token address one character off once reached a task document).
func TestTokenAddressesChecksum(t *testing.T) {
	if bad := badChecksums("USDC = 0x833589fCD6eDb6E08f4c7C32D4" + "c71b54bdA02913"); len(bad) != 1 {
		t.Fatalf("the guard does not catch a wrong character: %v", bad)
	}
	err := filepath.WalkDir(filepath.Join(repoRoot(t), "ci/kind"), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".work" {
				return filepath.SkipDir
			}
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, a := range badChecksums(string(b)) {
			if !strings.HasPrefix(a, "0x00000000000000000000") {
				t.Errorf("%s: %s fails its EIP-55 checksum (want %s)", p, a, common.HexToAddress(a).Hex())
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func badChecksums(s string) (bad []string) {
	for _, a := range regexp.MustCompile(`0x[0-9a-fA-F]{40}\b`).FindAllString(s, -1) {
		h := a[2:]
		if h != strings.ToLower(h) && h != strings.ToUpper(h) && common.HexToAddress(a).Hex() != a {
			bad = append(bad, a)
		}
	}
	return bad
}

// Base mainnet mode's ids come from lib.sh whatever the caller's environment says: the real one is Base's, the stand-in's is a local development node's id, never a
// public network's, and it is what the stand-in's manifest runs anvil with.
func TestKindBaseChainIDs(t *testing.T) {
	cmd := exec.Command("bash", "-c", `. ci/kind/lib.sh >/dev/null && printf '%s %s ' "$QV_KIND_BASE_CHAIN_ID" "$QV_KIND_BASE_SIM_CHAIN_ID" &&
		sed "s/@QV_KIND_BASE_SIM_CHAIN_ID@/$QV_KIND_BASE_SIM_CHAIN_ID/g" ci/kind/deps/base-sim.yaml | sed -n 's/.*--chain-id \([^ ]*\) .*/\1/p'`)
	cmd.Dir = repoRoot(t)
	cmd.Env = append(os.Environ(), "QV_KIND_BASE_CHAIN_ID=1", "QV_KIND_BASE_SIM_CHAIN_ID=8453")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	ids := strings.Fields(string(out))
	if len(ids) != 3 || ids[0] != "8453" || ids[1] != ids[2] || !localDevChainIDs[ids[1]] || publicChainIDs[ids[1]] != "" {
		t.Errorf("real, stand-in and manifest ids are %q, want 8453 and twice a local development id", ids)
	}
	// 8453 is written in lib.sh only: any other file of the lane that carries it could point a stand-in or a test at the real chain
	literal := regexp.MustCompile(`\b8453\b`)
	err = filepath.WalkDir(filepath.Join(repoRoot(t), "ci/kind"), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".work" {
			return filepath.SkipDir
		}
		scripts := map[string]bool{".sh": true, ".go": true, ".yaml": true, ".json": true, ".env": true}[filepath.Ext(p)]
		if d.IsDir() || !scripts || strings.HasSuffix(p, "_test.go") || strings.HasSuffix(p, "_test.sh") || strings.HasSuffix(p, "ci/kind/lib.sh") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err == nil && literal.Match(b) {
			t.Errorf("%s carries Base's chain id (lib.sh decides it)", p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
