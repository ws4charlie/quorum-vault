package main

import "testing"

// base-sepolia mode expects Base Sepolia's chain id of the real chain and the stand-in's private id of the in-cluster stand-in (lib.sh), and refuses a
// stand-in id equal to Base Sepolia's: a signature for the stand-in's token (Circle's address and domain) must not be valid on the real chain.
func TestSepoliaChainIDByMode(t *testing.T) {
	t.Setenv("QV_KIND_SEPOLIA_CHAIN_ID", "84532")
	t.Setenv("QV_KIND_SEPOLIA_SIM_CHAIN_ID", "31337")
	if id, err := sepoliaChainID(false); err != nil || id != 84532 {
		t.Fatalf("real: got %d, %v; want 84532", id, err)
	}
	if id, err := sepoliaChainID(true); err != nil || id != 31337 {
		t.Fatalf("stand-in: got %d, %v; want 31337", id, err)
	}
	t.Setenv("QV_KIND_SEPOLIA_SIM_CHAIN_ID", "84532")
	if id, err := sepoliaChainID(true); err == nil {
		t.Errorf("a stand-in at Base Sepolia's id was accepted (%d)", id)
	}
	if id, err := sepoliaChainID(false); err != nil || id != 84532 {
		t.Errorf("real mode must not depend on the stand-in's id: got %d, %v", id, err)
	}
	for _, v := range []string{"", "0", "x", " 31337", "31337 "} {
		t.Setenv("QV_KIND_SEPOLIA_SIM_CHAIN_ID", v)
		if id, err := sepoliaChainID(true); err == nil {
			t.Errorf("QV_KIND_SEPOLIA_SIM_CHAIN_ID=%q: got %d, want an error", v, id)
		}
	}
}
