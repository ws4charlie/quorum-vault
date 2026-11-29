package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The lane's EVM chain id is decided in one place, ci/kind/lib.sh (31337, anvil's own): the anvil manifest takes it from there (install.sh fills it in), and no
// file of the lane carries a chain id of its own. anvil runs with Ethereum fee rules (--network ethereum): on a Base chain id it would charge an L1 fee no receipt shows.
func TestKindChainIDDecidedInLibOnly(t *testing.T) {
	root := repoRoot(t)
	// lib.sh, sourced as the lane's scripts do, with nothing set by the caller: the default
	cmd := exec.Command("bash", "-c", `. ci/kind/lib.sh >/dev/null && printf %s "$QV_KIND_CHAIN_ID" && sed "s/@QV_KIND_CHAIN_ID@/$QV_KIND_CHAIN_ID/g" ci/kind/deps/chains.yaml | grep -c -- "--chain-id $QV_KIND_CHAIN_ID --network ethereum\""`)
	cmd.Dir = root
	cmd.Env = withoutEnv("QV_KIND_CHAIN_ID")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sourcing lib.sh and rendering chains.yaml: %v\n%s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "313371" { // the id, then one anvil line with it in the rendered manifest
		t.Fatalf("lib.sh and rendered anvil: got %q, want id 31337 and one '--chain-id 31337 --network ethereum' line (anvil hides Base's L1 fee, docs/limits.md)", got)
	}
	// no other copy of a chain id in the lane's files
	literal := regexp.MustCompile(`11155111|84532|31337|--chain-id [0-9]|chain_id"?: ?[0-9]|ChainID: big\.NewInt\([0-9]`)
	for _, dir := range []string{"ci/kind", "loadtest/kind"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == ".work" {
				return filepath.SkipDir
			}
			if d.IsDir() || strings.HasSuffix(p, "_test.go") || p == filepath.Join(root, "ci/kind/lib.sh") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for i, line := range strings.Split(string(b), "\n") {
				if literal.MatchString(line) {
					t.Errorf("%s:%d carries its own chain id (ci/kind/lib.sh decides it): %s", strings.TrimPrefix(p, root+"/"), i+1, strings.TrimSpace(line))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// publicChainIDs are public EVM networks (mainnets and testnets) whose chain id the lane's anvil, or the stand-in for Base Sepolia, must never have: a
// plain EIP-1559 transaction binds only the chain id, so anything signed on such an anvil would be valid on that network for the same key.
var publicChainIDs = map[string]string{
	"1": "Ethereum", "8453": "Base", "84532": "Base Sepolia", "10": "OP Mainnet", "11155420": "OP Sepolia", "11155111": "Sepolia", "17000": "Holesky",
	"560048": "Hoodi", "137": "Polygon", "80002": "Polygon Amoy", "42161": "Arbitrum One", "421614": "Arbitrum Sepolia", "56": "BNB Chain",
	"43114": "Avalanche", "59144": "Linea", "324": "zkSync Era", "7000": "ZetaChain", "7001": "ZetaChain testnet",
}

// localDevChainIDs are the ids local development nodes use (anvil and hardhat 31337, geth --dev and ganache 1337). The lane and the stand-in must use
// one of these: publicChainIDs above names the networks most likely to be chosen by mistake, but no list of public networks is complete. The lane and the
// stand-in may share an id: their tokens and contracts differ, and neither is a public chain.
var localDevChainIDs = map[string]bool{"31337": true, "1337": true}

// The lane's anvil chain id and the Base Sepolia stand-in's are not a public network's, whatever the caller's environment says, and they are what the
// manifests run anvil with. Real Base Sepolia mode keeps Base Sepolia's id.
func TestKindChainIDNotPublic(t *testing.T) {
	root := repoRoot(t)
	// a caller that sets the ids to Base Sepolia's must not get them: lib.sh decides them, not the environment
	cmd := exec.Command("bash", "-c", `. ci/kind/lib.sh >/dev/null && printf '%s %s %s\n' "$QV_KIND_CHAIN_ID" "$QV_KIND_SEPOLIA_SIM_CHAIN_ID" "$QV_KIND_SEPOLIA_CHAIN_ID" &&
		sed "s/@QV_KIND_CHAIN_ID@/$QV_KIND_CHAIN_ID/g" ci/kind/deps/chains.yaml | sed -n 's/.*--chain-id \([^ ]*\) .*/\1/p' &&
		sed "s/@QV_KIND_SEPOLIA_SIM_CHAIN_ID@/$QV_KIND_SEPOLIA_SIM_CHAIN_ID/g" ci/kind/deps/sepolia-sim.yaml | sed -n 's/.*--chain-id \([^ ]*\) .*/\1/p'`)
	cmd.Dir = root
	cmd.Env = append(withoutEnv("QV_KIND_CHAIN_ID"), "QV_KIND_CHAIN_ID=84532", "QV_KIND_SEPOLIA_SIM_CHAIN_ID=84532")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sourcing lib.sh and rendering the anvil manifests: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 3 {
		t.Fatalf("want the three ids, the lane's anvil --chain-id and the stand-in's, got %q", out)
	}
	ids := strings.Fields(lines[0])
	if len(ids) != 3 {
		t.Fatalf("lib.sh ids: %q", lines[0])
	}
	if ids[2] != "84532" {
		t.Errorf("QV_KIND_SEPOLIA_CHAIN_ID is %s, want Base Sepolia's 84532 (real mode)", ids[2])
	}
	for _, c := range []struct{ what, id string }{
		{"lib.sh QV_KIND_CHAIN_ID (the lane's anvil)", ids[0]},
		{"lib.sh QV_KIND_SEPOLIA_SIM_CHAIN_ID (the stand-in)", ids[1]},
		{"deps/chains.yaml anvil --chain-id", lines[1]},
		{"deps/sepolia-sim.yaml anvil --chain-id", lines[2]},
	} {
		if !regexp.MustCompile(`^[1-9][0-9]*$`).MatchString(c.id) {
			t.Errorf("%s: %q is not a chain id", c.what, c.id)
		} else if net, ok := publicChainIDs[c.id]; ok {
			t.Errorf("%s is %s, %s's chain id: what the zone signs there would be valid on %s", c.what, c.id, net, net)
		} else if !localDevChainIDs[c.id] {
			t.Errorf("%s is %s, not a local development chain id (%v): a public list can never be complete, so the lane uses only ids reserved for local nodes", c.what, c.id, localDevChainIDs)
		}
	}
	if ids[1] == ids[2] {
		t.Errorf("the stand-in's chain id equals Base Sepolia's (%s)", ids[1])
	}
}

func TestLaneChainIDFromEnv(t *testing.T) {
	t.Setenv("QV_KIND_CHAIN_ID", "84532")
	if id, err := laneChainID(); err != nil || id != 84532 {
		t.Fatalf("84532: got %d, %v", id, err)
	}
	for _, v := range []string{"", "0", "abc", "-1", "84532 ", "18446744073709551615"} {
		t.Setenv("QV_KIND_CHAIN_ID", v)
		if id, err := laneChainID(); err == nil {
			t.Errorf("QV_KIND_CHAIN_ID=%q: got %d, want an error (no default outside lib.sh)", v, id)
		}
	}
}

// repoRoot is the repository root (ci/job-readers reviews this one relative path: lib.sh, the anvil manifests, ci/kind and loadtest/kind).
func repoRoot(t *testing.T) string {
	root, err := filepath.Abs("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func withoutEnv(name string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, name+"=") {
			env = append(env, kv)
		}
	}
	return env
}
