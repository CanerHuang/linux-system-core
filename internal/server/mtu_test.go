package server

import (
	"context"
	"os"
	"strings"
	"testing"

	"systemcore/internal/config"
	"systemcore/internal/subsys/netctl"
	api "systemcore/pkg/api/v1"
)

// TestMTUSetting: NetworkGet has the setting's mtu next to the kernel's, and
// carried back into NetworkInterfaceSet it keeps the setting as it was.
func TestMTUSetting(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	set := func(req *api.NetworkInterfaceSetRequest) *api.NetworkInterface {
		t.Helper()
		st, err := h.api.NetworkInterfaceSet(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return byName(st)[req.GetName()]
	}
	br := set(&api.NetworkInterfaceSetRequest{Name: "br0", Kind: config.KindBridge, Ports: []string{"eth2"}})
	if br.GetMtuSetting() != 0 || br.GetMtu() == 0 {
		t.Errorf("no mtu in the setting: setting %d, actual %d", br.GetMtuSetting(), br.GetMtu())
	}
	// Another mac, the mtu carried back: still none in the setting.
	br = set(&api.NetworkInterfaceSetRequest{Name: "br0", Kind: config.KindBridge, Ports: []string{"eth2"},
		Mac: "02:00:00:00:00:31", Mtu: br.GetMtuSetting()})
	if br.GetMtuSetting() != 0 || h.store.Setting().Network.Interface["br0"].MTU != 0 {
		t.Errorf("an mtu appeared: %v", br)
	}
	raw, _ := os.ReadFile(h.store.SettingPath())
	if strings.Contains(string(raw), "mtu") {
		t.Errorf("the setting file has an mtu:\n%s", raw)
	}
	br = set(&api.NetworkInterfaceSetRequest{Name: "br0", Kind: config.KindBridge, Ports: []string{"eth2"}, Mtu: 9000})
	if br.GetMtuSetting() != 9000 || br.GetMtu() != 9000 {
		t.Errorf("set to 9000: %v", br)
	}
	br = set(&api.NetworkInterfaceSetRequest{Name: "br0", Kind: config.KindBridge, Ports: []string{"eth2", "eth3"},
		Mtu: br.GetMtuSetting()})
	if br.GetMtuSetting() != 9000 || h.store.Setting().Network.Interface["br0"].MTU != 9000 {
		t.Errorf("another port, the mtu carried back: %v", br)
	}
	st, _ := h.api.NetworkGet(ctx, nil)
	if eth3 := byName(st)["eth3"]; eth3.GetMtuSetting() != 0 {
		t.Errorf("a port has the bridge's mtu as its setting: %v", eth3)
	}
}

// TestStreamComparesTheMTUSetting: a change of the setting's mtu alone is a
// change to push.
func TestStreamComparesTheMTUSetting(t *testing.T) {
	a := []netctl.InterfaceState{{Name: "br0", MTU: 1500}}
	b := []netctl.InterfaceState{{Name: "br0", MTU: 1500, MTUSetting: 1500}}
	if sameNetwork(a, b) {
		t.Error("the same with another mtu setting")
	}
}
