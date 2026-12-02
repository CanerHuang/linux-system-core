package netctl

import (
	"slices"
	"testing"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

// TestCountersFollowState: the names and order are State's, a device that
// is not there has zero counters, and a hidden device is not listed.
func TestCountersFollowState(t *testing.T) {
	tp := newTopo(t)
	tp.p.Network.Discover.Hide = []string{"veth*"}
	tp.nl.AddVirtualLink("veth0", "veth")
	tp.converge(t, ifcs(map[string]config.SettingInterface{"br0": bridgeMACOf("02:00:00:00:00:01", "eth2")}))
	s := ifcs(map[string]config.SettingInterface{
		"br0": bridgeMACOf("02:00:00:00:00:01", "eth2"),
		"br1": bridgeMACOf("02:00:00:00:00:02"), // not made
	})
	tp.nl.SetStats("eth1", platform.LinkStats{RxBytes: 10, TxBytes: 20, RxPackets: 1, TxPackets: 2, RxDropped: 5})

	var names []string
	for _, st := range tp.c.State(s) {
		names = append(names, st.Name)
	}
	got := tp.c.Counters(s)
	var gotNames []string
	byName := map[string]Counters{}
	for _, c := range got {
		gotNames = append(gotNames, c.Name)
		byName[c.Name] = c
	}
	if !slices.Equal(gotNames, names) || slices.Contains(gotNames, "veth0") {
		t.Errorf("names %v, State's %v", gotNames, names)
	}
	if c := byName["lan"]; !c.Present || c.Index != tp.link(t, "eth1").Index || c.Stats.RxBytes != 10 || c.Stats.RxDropped != 5 {
		t.Errorf("lan %+v", c)
	}
	if c := byName["br1"]; c.Present || c.Index != 0 || c.Stats != (platform.LinkStats{}) {
		t.Errorf("br1, not there: %+v", c)
	}
}
