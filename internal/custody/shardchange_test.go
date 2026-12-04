package custody

import (
	"math/big"
	"testing"
)

// Guard: a shard_activation change needs the zone operators' minimum AND the approvers' quorum (the strictest tier of the core's configuration), so the core calls it approved only when both
// sets of people have signed; a gate_setting change needs the operators alone.
func TestShardActivationNeedsOperatorsAndApprovers(t *testing.T) {
	s := &Service{Cfg: &Config{Tiers: map[string][]Tier{"ETH": {{Min: big.NewInt(0), Approvals: 1}, {Min: big.NewInt(1000), Approvals: 3}}}}}
	s.ChangeCfg.GateSettingApprovals = 2
	if got := s.ChangeApprovalsRequiredFor("gate_setting"); got != 2 {
		t.Errorf("gate_setting: %d", got)
	}
	if got := s.ChangeApprovalsRequiredFor("shard_activation"); got != 2+3 {
		t.Errorf("shard_activation: %d, want operators 2 + approvers 3", got)
	}
	s.Cfg = &Config{} // no tier configured: the approvers' quorum is two, as for any change
	if got := s.ChangeApprovalsRequiredFor("shard_activation"); got != 2+2 {
		t.Errorf("shard_activation with no tiers: %d", got)
	}
}
