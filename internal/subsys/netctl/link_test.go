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

var (
	m10h   = platform.LinkMode{Speed: 10, Duplex: platform.DuplexHalf}
	m100f  = platform.LinkMode{Speed: 100, Duplex: platform.DuplexFull}
	m1000f = platform.LinkMode{Speed: 1000, Duplex: platform.DuplexFull}
)

// gigabit gives device the link settings of a copper gigabit NIC,
// autonegotiating every mode at 1000/full.
func gigabit(tp *topo, device string) {
	modes := platform.MaskOf(m10h, m100f, m1000f)
	tp.nl.SetLinkSettingsOf(device, platform.LinkSettings{Autoneg: true, Speed: 1000, Duplex: platform.DuplexFull,
		Supported: modes, Advertising: modes})
}

func withLink(ifc config.SettingInterface, autoneg bool, speed int, duplex string) config.SettingInterface {
	ifc.Autoneg, ifc.Speed, ifc.Duplex = &autoneg, speed, duplex
	return ifc
}

func linkCalls(calls []string) []string {
	var out []string
	for _, c := range calls {
		if strings.HasPrefix(c, "link settings ") {
			out = append(out, c)
		}
	}
	return out
}

// TestLinkSettingsAreSetBeforeUp: a NIC's link is set before the NIC comes
// up, and only when it differs: a second converge sets nothing.
func TestLinkSettingsAreSetBeforeUp(t *testing.T) {
	for _, tc := range []struct {
		name string
		ifc  config.SettingInterface
		call string
	}{
		{"forced", withLink(config.SettingInterface{}, false, 100, "full"), "link settings eth1 forced 100/full"},
		{"one mode", withLink(config.SettingInterface{}, true, 100, "full"), "link settings eth1 autoneg [100/full]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTopo(t)
			gigabit(tp, "eth1")
			s := ifcs(map[string]config.SettingInterface{"lan": tc.ifc})
			tp.converge(t, s)
			if calls := tp.nl.Calls(); !before(calls, tc.call, "link up eth1") {
				t.Errorf("calls %q", calls)
			}
			tp.nl.ResetCalls()
			tp.converge(t, s)
			if got := linkCalls(tp.nl.Calls()); len(got) != 0 {
				t.Errorf("set again: %q", got)
			}
		})
	}
	// Autoneg as the NIC already has it: nothing to set.
	tp := newTopo(t)
	gigabit(tp, "eth1")
	tp.converge(t, ifcs(map[string]config.SettingInterface{"lan": withLink(config.SettingInterface{}, true, 0, "")}))
	if got := linkCalls(tp.nl.Calls()); len(got) != 0 {
		t.Errorf("autoneg as it was: %q", got)
	}
	// Disabled, it gets it all the same.
	off := false
	tp.converge(t, ifcs(map[string]config.SettingInterface{"lan": withLink(config.SettingInterface{Enabled: &off}, false, 10, "half")}))
	if got := linkCalls(tp.nl.Calls()); !slices.Contains(got, "link settings eth1 forced 10/half") {
		t.Errorf("disabled: %q", got)
	}
}

// TestLinkSettingsRefused: no link settings, no such mode, a driver that
// refuses: a change fails with ErrRefused; a startup converge reports it and
// converges the rest of the interface.
func TestLinkSettingsRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		ifc  config.SettingInterface
		want string
	}{
		{"no link settings", withLink(config.SettingInterface{}, true, 0, ""), "network.interface.eth2: its driver has no link settings, so it cannot be set to autoneg"},
		{"no such mode", withLink(config.SettingInterface{}, true, 100, "half"), "network.interface.eth2: cannot be set to autoneg 100/half"},
		{"refused", withLink(config.SettingInterface{}, false, 10, "full"), "network.interface.eth2: the driver refused 10/full forced"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTopo(t)
			if tc.name != "no link settings" {
				gigabit(tp, "eth2")
			}
			ifc := tc.ifc
			ifc.IPs = []string{"10.2.0.1/24"}
			s := ifcs(map[string]config.SettingInterface{"eth2": ifc})
			err := tp.c.ConvergeInterfaces(context.Background(), s)
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("strict: %v", err)
			}
			tp2 := newTopo(t)
			if tc.name != "no link settings" {
				gigabit(tp2, "eth2")
			}
			if err := tp2.c.ReconcileInterfaces(context.Background(), s); !errors.Is(err, ErrRefused) {
				t.Errorf("lenient: %v", err)
			}
			if calls := tp2.nl.Calls(); !slices.Contains(calls, "addr add eth2 10.2.0.1/24") || !slices.Contains(calls, "link up eth2") {
				t.Errorf("the rest of the interface: %q", calls)
			}
		})
	}
}

// TestStateHasTheLink: the setting's link settings, and the driver's for a
// physical NIC.
func TestStateHasTheLink(t *testing.T) {
	tp := newTopo(t)
	gigabit(tp, "eth1")
	s := ifcs(map[string]config.SettingInterface{
		"lan":  withLink(config.SettingInterface{}, true, 1000, "full"),
		"v100": vlanOn("lan", 100),
	})
	tp.converge(t, s)
	got := map[string]InterfaceState{}
	for _, st := range tp.c.State(s) {
		got[st.Name] = st
	}
	lan := got["lan"]
	if lan.Autoneg == nil || !*lan.Autoneg || lan.Speed != 1000 || lan.Duplex != "full" ||
		lan.LinkSpeed != 1000 || lan.LinkDuplex != "full" || !slices.Equal(lan.LinkModes, []string{"10/half", "100/full", "1000/full"}) {
		t.Errorf("lan %+v", lan)
	}
	if v := got["v100"]; v.LinkSpeed != 0 || v.LinkModes != nil || v.Autoneg != nil {
		t.Errorf("v100 %+v", v)
	}
	if e := got["eth2"]; e.LinkSpeed != 0 || e.LinkModes != nil {
		t.Errorf("eth2, without link settings: %+v", e)
	}
}

// TestCountersCarrierKindSpeed: carrier and kind for every device; the speed
// of a physical NIC with a link only.
func TestCountersCarrierKindSpeed(t *testing.T) {
	tp := newTopo(t)
	gigabit(tp, "eth1")
	gigabit(tp, "eth3")
	tp.nl.AddVirtualLink("tun0", "tun")
	tp.nl.SetLinkSettingsOf("tun0", platform.LinkSettings{Speed: 10, Duplex: platform.DuplexFull})
	eth3 := tp.link(t, "eth3")
	eth3.Flags = 0 // no carrier
	tp.nl.SetLink(eth3)
	s := ifcs(map[string]config.SettingInterface{"lan": {}})
	got := map[string]Counters{}
	for _, c := range tp.c.Counters(s) {
		got[c.Name] = c
	}
	for name, want := range map[string]struct {
		carrier bool
		kind    string
		speed   int
	}{
		"lan": {true, "physical", 1000}, "eth3": {false, "physical", 0}, "eth2": {true, "physical", 0}, "tun0": {true, "tun", 0},
	} {
		if c := got[name]; c.Carrier != want.carrier || c.DeviceKind != want.kind || c.SpeedMbps != want.speed || c.MonitorOnly {
			t.Errorf("%s: %+v, want %+v", name, c, want)
		}
	}
}

// TestCountersExtraInterfaces: devices [monitor] extra_interfaces lists come
// after the others, by device name, once; a hidden one is there, the device
// behind an alternative name is not.
func TestCountersExtraInterfaces(t *testing.T) {
	tp := newTopo(t)
	tp.p.Network.Discover.Hide = []string{"ogstun*"}
	tp.p.Monitor.ExtraInterfaces = []string{"ogstun*", "eth*"}
	tp.nl.AddVirtualLink("ogstun1", "tun")
	tp.nl.AddVirtualLink("ogstun0", "tun")
	s := ifcs(map[string]config.SettingInterface{"lan": {}})
	var names []string
	var only []string
	for _, c := range tp.c.Counters(s) {
		names = append(names, c.Name)
		if c.MonitorOnly {
			only = append(only, c.Name)
		}
	}
	var stateNames []string
	for _, st := range tp.c.State(s) {
		stateNames = append(stateNames, st.Name)
	}
	if !slices.Equal(names, append(stateNames, "ogstun0", "ogstun1")) || !slices.Equal(only, []string{"ogstun0", "ogstun1"}) {
		t.Errorf("counters %v (monitor only %v), state %v", names, only, stateNames)
	}
	if slices.Contains(names, "eth0") || slices.Contains(names, "eth1") {
		t.Errorf("a device behind an alternative name is out: %v", names)
	}
}

// TestLinkSettingsArePutBack: changed behind the daemon's back, the link is
// set as the setting has it by the next converge.
func TestLinkSettingsArePutBack(t *testing.T) {
	tp := newTopo(t)
	gigabit(tp, "eth1")
	s := ifcs(map[string]config.SettingInterface{"lan": withLink(config.SettingInterface{}, false, 100, "full")})
	tp.converge(t, s)
	gigabit(tp, "eth1") // someone set it back to autoneg
	tp.nl.ResetCalls()
	if err := tp.c.ReconcileInterfaces(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if got := linkCalls(tp.nl.Calls()); !slices.Equal(got, []string{"link settings eth1 forced 100/full"}) {
		t.Errorf("calls %q", got)
	}
}

// TestLinkSettingsOnARealKernel: a tun's driver keeps the link settings it is
// given, so the converge sets one, reads it back as set, and leaves it then.
func TestLinkSettingsOnARealKernel(t *testing.T) {
	ns := startNetns(t)
	ns.ip("tuntap add dev sct0 mode tun")
	p := &config.Params{}
	s := ifcs(map[string]config.SettingInterface{"sct0": withLink(config.SettingInterface{}, false, 100, "half")})
	ns.do(func() {
		c := New(p, ns.nl, platform.Systemctl{Path: "systemctl", Run: &fake.Runner{}})
		if err := c.ConvergeInterfaces(context.Background(), s); err != nil {
			t.Fatalf("converge: %v", err)
		}
		ls, err := ns.nl.LinkSettings("sct0")
		if err != nil || ls.Autoneg || ls.Speed != 100 || ls.Duplex != platform.DuplexHalf {
			t.Fatalf("after the converge: %+v %v", ls, err)
		}
		if _, changed, _ := ls.Adjust(platform.LinkWant{Speed: 100, Duplex: platform.DuplexHalf}); changed {
			t.Error("the converge would set it again")
		}
	})
}

// TestForcedLinkUnsaid: a driver that reports no speed and duplex while the
// link is forced (no link). The daemon sets what it did not set itself, once:
// another forced speed goes in; the same setting again does not; a start
// sets it once.
func TestForcedLinkUnsaid(t *testing.T) {
	tp := newTopo(t)
	gigabit(tp, "eth1")
	tp.nl.Unsaid("eth1")
	forced := func(speed int) *config.Setting {
		return ifcs(map[string]config.SettingInterface{"lan": withLink(config.SettingInterface{}, false, speed, "full")})
	}
	tp.converge(t, forced(100))
	tp.nl.ResetCalls()
	tp.converge(t, forced(1000))
	if got := linkCalls(tp.nl.Calls()); !slices.Equal(got, []string{"link settings eth1 forced 1000/full"}) {
		t.Errorf("another forced speed: %q", got)
	}
	tp.nl.ResetCalls()
	tp.converge(t, forced(1000))
	if got := linkCalls(tp.nl.Calls()); len(got) != 0 {
		t.Errorf("the same again: %q", got)
	}
	// A start: nothing known, set once, then not.
	restarted := New(tp.p, tp.nl, tp.c.sc)
	for i, want := range []int{1, 0} {
		tp.nl.ResetCalls()
		if err := restarted.ReconcileInterfaces(context.Background(), forced(1000)); err != nil {
			t.Fatal(err)
		}
		if got := linkCalls(tp.nl.Calls()); len(got) != want {
			t.Errorf("start, converge %d: %q", i, got)
		}
	}
	// Made again under the same name: another device, set again.
	eth1 := tp.link(t, "eth1")
	tp.nl.RemoveLink("eth1")
	tp.nl.AddLink("eth1")
	gigabit(tp, "eth1")
	tp.nl.ResetCalls()
	if err := restarted.ReconcileInterfaces(context.Background(), forced(1000)); err != nil {
		t.Fatal(err)
	}
	if got := linkCalls(tp.nl.Calls()); len(got) != 1 || tp.link(t, "eth1").Index == eth1.Index {
		t.Errorf("made again: %q", got)
	}
}

// TestForcedLinkSaid: a driver that reports the forced speed is compared by
// what it reports, whatever the daemon did before.
func TestForcedLinkSaid(t *testing.T) {
	tp := newTopo(t)
	gigabit(tp, "eth1")
	s := ifcs(map[string]config.SettingInterface{"lan": withLink(config.SettingInterface{}, false, 100, "full")})
	tp.converge(t, s)
	restarted := New(tp.p, tp.nl, tp.c.sc)
	tp.nl.ResetCalls()
	if err := restarted.ReconcileInterfaces(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if got := linkCalls(tp.nl.Calls()); len(got) != 0 {
		t.Errorf("reported as wanted, set again: %q", got)
	}
}

// TestForcedLinkPutBack: a change that set the link and then failed is put
// back, the link with it, although the driver does not say.
func TestForcedLinkPutBack(t *testing.T) {
	tp := newTopo(t)
	gigabit(tp, "eth1")
	tp.nl.Unsaid("eth1")
	old := ifcs(map[string]config.SettingInterface{"lan": withLink(config.SettingInterface{}, false, 100, "full")})
	tp.converge(t, old)
	next := ifcs(map[string]config.SettingInterface{"lan": withLink(config.SettingInterface{IPs: []string{"10.1.0.1/24"}}, false, 1000, "full")})
	tp.nl.Fail = map[string]error{"addr add": unix.EPERM}
	if err := tp.c.ConvergeInterfaces(context.Background(), next); err == nil {
		t.Fatal("the change went in")
	}
	tp.nl.Fail = nil
	tp.nl.ResetCalls()
	if err := tp.c.ConvergeInterfaces(platform.Restoring(context.Background()), old); err != nil {
		t.Fatal(err)
	}
	if got := linkCalls(tp.nl.Calls()); !slices.Equal(got, []string{"link settings eth1 forced 100/full"}) {
		t.Errorf("put back: %q", got)
	}
}
