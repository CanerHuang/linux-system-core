package netctl

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
)

func bridgeMACOf(mac string, ports ...string) config.SettingInterface {
	br := bridgeOf(ports...)
	br.MAC = mac
	return br
}

// TestBridgeIsCreatedWithItsMAC: the setting's mac is the bridge's from the
// start, and stays when ports go in; a second converge changes nothing.
func TestBridgeIsCreatedWithItsMAC(t *testing.T) {
	tp := newTopo(t)
	s := ifcs(map[string]config.SettingInterface{"br0": bridgeMACOf("02:00:00:00:00:01", "eth2")})
	tp.converge(t, s)
	if br := tp.link(t, "br0"); br.MAC != "02:00:00:00:00:01" {
		t.Errorf("br0 mac %q", br.MAC)
	}
	if calls := tp.nl.Calls(); slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "link mac") }) {
		t.Errorf("set the mac after creating the bridge: %q", calls)
	}
	tp.nl.ResetCalls()
	tp.converge(t, s)
	if calls := tp.nl.Calls(); len(calls) != 0 {
		t.Errorf("a second converge changed something: %q", calls)
	}
}

// TestBridgeMACChangesInPlace: a new mac goes onto the bridge as it is: not
// deleted and created again, its ports and addresses left alone.
func TestBridgeMACChangesInPlace(t *testing.T) {
	tp := newTopo(t)
	br := bridgeMACOf("02:00:00:00:00:01", "eth2")
	br.IPs = []string{"192.168.10.1/24"}
	tp.converge(t, ifcs(map[string]config.SettingInterface{"br0": br}))
	was := tp.link(t, "br0")

	tp.nl.ResetCalls()
	br.MAC = "02:00:00:00:00:02"
	tp.converge(t, ifcs(map[string]config.SettingInterface{"br0": br}))
	if calls := tp.nl.Calls(); !slices.Equal(calls, []string{"link mac br0 02:00:00:00:00:02"}) {
		t.Errorf("calls %q, want only the mac set", calls)
	}
	now := tp.link(t, "br0")
	if now.Index != was.Index || now.MAC != "02:00:00:00:00:02" || tp.link(t, "eth2").MasterIndex != now.Index {
		t.Errorf("br0 %+v, was %+v", now, was)
	}
}

// TestFoundBridgeTakesTheSettingsMAC: a bridge already on the host, taken on,
// gets the setting's mac in place of the one it had from its port.
func TestFoundBridgeTakesTheSettingsMAC(t *testing.T) {
	tp := newTopo(t)
	if err := tp.nl.LinkAddBridge("br0", nil); err != nil {
		t.Fatal(err)
	}
	eth2 := tp.link(t, "eth2")
	if err := tp.nl.LinkSetMaster(eth2.Index, tp.link(t, "br0").Index); err != nil {
		t.Fatal(err)
	}
	if mac := tp.link(t, "br0").MAC; mac != eth2.MAC {
		t.Fatalf("the found bridge has %q, not its port's %q", mac, eth2.MAC)
	}
	tp.nl.ResetCalls()
	tp.converge(t, ifcs(map[string]config.SettingInterface{"br0": bridgeMACOf("02:00:00:00:00:01", "eth2")}))
	if br := tp.link(t, "br0"); br.MAC != "02:00:00:00:00:01" {
		t.Errorf("br0 mac %q", br.MAC)
	}
	if calls := tp.nl.Calls(); slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "link del") }) {
		t.Errorf("the found bridge was deleted: %q", calls)
	}
}

// TestBridgeMACIsPutBack: a mac changed behind the daemon's back is put back
// by the next converge, startup's and a relink's alike.
func TestBridgeMACIsPutBack(t *testing.T) {
	tp := newTopo(t)
	s := ifcs(map[string]config.SettingInterface{"br0": bridgeMACOf("02:00:00:00:00:01")})
	tp.converge(t, s)
	changed := func() {
		br := tp.link(t, "br0")
		br.MAC = "0a:00:00:00:00:99"
		tp.nl.SetLink(br)
	}
	changed()
	if err := tp.c.ReconcileInterfaces(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if mac := tp.link(t, "br0").MAC; mac != "02:00:00:00:00:01" {
		t.Errorf("after the startup converge %q", mac)
	}
	changed()
	if err := tp.c.ConvergeLinks(context.Background(), s, []string{"br0"}); err != nil {
		t.Fatal(err)
	}
	if mac := tp.link(t, "br0").MAC; mac != "02:00:00:00:00:01" {
		t.Errorf("after a relink %q", mac)
	}
}

// TestBridgeMACRefused: a mac the kernel refuses fails the change as
// ErrRefused; a lenient converge reports it too, and converges the rest of
// the bridge all the same.
func TestBridgeMACRefused(t *testing.T) {
	tp := newTopo(t)
	br := bridgeMACOf("02:00:00:00:00:01", "eth2")
	br.IPs = []string{"192.168.10.1/24"}
	tp.converge(t, ifcs(map[string]config.SettingInterface{"br0": br}))

	tp.nl.Fail = map[string]error{"link mac": unix.EADDRNOTAVAIL}
	br.MAC = "02:00:00:00:00:02"
	err := tp.c.ConvergeInterfaces(context.Background(), ifcs(map[string]config.SettingInterface{"br0": br}))
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "network.interface.br0: the kernel refused to set the mac 02:00:00:00:00:02") {
		t.Errorf("strict: %v", err)
	}

	br.IPs = []string{"192.168.20.1/24"}
	tp.nl.ResetCalls()
	err = tp.c.ReconcileInterfaces(context.Background(), ifcs(map[string]config.SettingInterface{"br0": br}))
	if !errors.Is(err, ErrRefused) {
		t.Errorf("lenient: %v", err)
	}
	if calls := tp.nl.Calls(); !slices.Contains(calls, "addr add br0 192.168.20.1/24") {
		t.Errorf("the rest of the bridge was not converged: %q", calls)
	}
}

// TestStateReportsMACs: every interface's mac is the kernel's.
func TestStateReportsMACs(t *testing.T) {
	tp := newTopo(t)
	s := ifcs(map[string]config.SettingInterface{"br0": bridgeMACOf("02:00:00:00:00:01", "eth2"), "lan": {}})
	tp.converge(t, s)
	macs := map[string]string{}
	for _, st := range tp.c.State(s) {
		macs[st.Name] = st.MAC
	}
	if macs["br0"] != "02:00:00:00:00:01" || macs["lan"] != tp.link(t, "eth1").MAC || macs["lan"] == "" {
		t.Errorf("state macs %v", macs)
	}
	// Not there: none, whatever the setting says.
	s.Network.Interface["br1"] = bridgeMACOf("02:00:00:00:00:02")
	for _, st := range tp.c.State(s) {
		if st.Name == "br1" && (st.Present || st.MAC != "") {
			t.Errorf("br1 %+v", st)
		}
	}
}

// TestBridgeMACOnARealKernel: in a namespace of its own, a bridge the
// converge creates has the setting's mac with its port in, one that was there
// before takes the setting's in place of its port's, and a new mac goes on
// without the bridge being made again.
func TestBridgeMACOnARealKernel(t *testing.T) {
	ns := startNetns(t)
	ns.ip("link add d0 type dummy", "link add d1 type dummy", "link add brx type bridge", "link set d1 master brx")
	p := &config.Params{Network: config.NetworkParams{
		Bridge: config.KindLimit{Max: 2},
	}}
	s := ifcs(map[string]config.SettingInterface{
		"br0": bridgeMACOf("02:00:00:00:00:01", "d0"),
		"brx": bridgeMACOf("02:00:00:00:00:02", "d1"),
	})
	ctx := context.Background()
	ns.do(func() {
		c := New(p, ns.nl, platform.Systemctl{Path: "systemctl", Run: &fake.Runner{}})
		link := func(name string) platform.Link {
			l, err := ns.nl.LinkByName(name)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return l
		}
		if d1, brx := link("d1"), link("brx"); brx.MAC != d1.MAC {
			t.Fatalf("brx %q has not its port's %q", brx.MAC, d1.MAC)
		}
		brxIndex := link("brx").Index
		if err := c.ConvergeInterfaces(ctx, s); err != nil {
			t.Fatalf("converge: %v", err)
		}
		br0, brx := link("br0"), link("brx")
		if br0.MAC != "02:00:00:00:00:01" || link("d0").MasterIndex != br0.Index || !br0.AdminUp() {
			t.Errorf("br0 %+v", br0)
		}
		if brx.MAC != "02:00:00:00:00:02" || brx.Index != brxIndex || link("d1").MasterIndex != brx.Index {
			t.Errorf("brx %+v", brx)
		}
		s.Network.Interface["br0"] = bridgeMACOf("02:00:00:00:00:03", "d0")
		if err := c.ConvergeInterfaces(ctx, s); err != nil {
			t.Fatalf("converge: %v", err)
		}
		if now := link("br0"); now.MAC != "02:00:00:00:00:03" || now.Index != br0.Index || link("d0").MasterIndex != br0.Index {
			t.Errorf("br0 after a new mac %+v", now)
		}
	})
}
