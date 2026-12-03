package netctl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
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
		{"no such mode, forced", withLink(config.SettingInterface{}, false, 10, "full"), "network.interface.eth2: cannot be set to 10/full forced"},
		{"refused", withLink(config.SettingInterface{}, false, 100, "full"), "network.interface.eth2: the driver refused 100/full forced: invalid argument"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nic := func(tp *topo) {
				if tc.name != "no link settings" {
					gigabit(tp, "eth2")
				}
				if tc.name == "refused" {
					tp.nl.Refuses("eth2", false, forcing(m100f))
				}
			}
			tp := newTopo(t)
			nic(tp)
			ifc := tc.ifc
			ifc.IPs = []string{"10.2.0.1/24"}
			s := ifcs(map[string]config.SettingInterface{"eth2": ifc})
			err := tp.c.ConvergeInterfaces(context.Background(), s)
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("strict: %v", err)
			}
			tp2 := newTopo(t)
			nic(tp2)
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

// takenAsAutoneg gives device the link settings of an igb: a copper gigabit
// NIC whose driver takes 1000/full forced as autonegotiation advertising
// 1000/full alone.
func takenAsAutoneg(tp *topo, device string) {
	gigabit(tp, device)
	tp.nl.TakesAsAutoneg(device, m1000f)
}

// linkSets converges s with c as a change does and returns the link
// settings it set.
func (tp *topo) linkSets(t *testing.T, c *Controller, s *config.Setting) []string {
	t.Helper()
	tp.nl.ResetCalls()
	if err := c.ConvergeInterfaces(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	return linkCalls(tp.nl.Calls())
}

var (
	forced1000 = ifcs(map[string]config.SettingInterface{"lan": withLink(config.SettingInterface{}, false, 1000, "full")})
	one1000    = ifcs(map[string]config.SettingInterface{"lan": withLink(config.SettingInterface{}, true, 1000, "full")})
	setForced  = []string{"link settings eth1 forced 1000/full"}
)

// TestTakenAsAutonegSetOnce: a driver that takes the setting another way is
// set once, and then left alone by converges, another interface's change
// among them.
func TestTakenAsAutonegSetOnce(t *testing.T) {
	tp := newTopo(t)
	takenAsAutoneg(tp, "eth1")
	if got := tp.linkSets(t, tp.c, forced1000); !slices.Equal(got, setForced) {
		t.Fatalf("first: %q", got)
	}
	if ls, _ := tp.nl.LinkSettings("eth1"); !ls.Autoneg {
		t.Fatalf("not taken as autoneg: %v", ls)
	}
	withVlan := func(ip string) *config.Setting {
		return ifcs(map[string]config.SettingInterface{
			"lan":  withLink(config.SettingInterface{}, false, 1000, "full"),
			"v100": {Kind: config.KindVlan, Parent: "lan", VlanID: 100, IPs: []string{ip}},
		})
	}
	for i, s := range []*config.Setting{forced1000, withVlan("10.100.0.1/24"), withVlan("10.100.0.2/24"), forced1000} {
		if got := tp.linkSets(t, tp.c, s); len(got) != 0 {
			t.Errorf("converge %d set it again: %q", i, got)
		}
	}
	tp.nl.ResetCalls()
	if err := tp.c.ReconcileInterfaces(context.Background(), forced1000); err != nil {
		t.Fatal(err)
	}
	if got := linkCalls(tp.nl.Calls()); len(got) != 0 {
		t.Errorf("reconcile set it again: %q", got)
	}
}

// TestTakenAsAutonegPutBack: changed behind the daemon's back, it is set
// back once.
func TestTakenAsAutonegPutBack(t *testing.T) {
	tp := newTopo(t)
	takenAsAutoneg(tp, "eth1")
	tp.converge(t, forced1000)
	gigabit(tp, "eth1") // someone made it advertise every mode
	tp.nl.TakesAsAutoneg("eth1", m1000f)
	for i, want := range [][]string{setForced, nil} {
		if got := tp.linkSets(t, tp.c, forced1000); !slices.Equal(got, want) {
			t.Errorf("converge %d: %q", i, got)
		}
	}
}

// TestTakenAsAutonegMadeAgain: a device made again under the same name is
// another, set once.
func TestTakenAsAutonegMadeAgain(t *testing.T) {
	tp := newTopo(t)
	takenAsAutoneg(tp, "eth1")
	tp.converge(t, forced1000)
	tp.nl.RemoveLink("eth1")
	tp.nl.AddLink("eth1")
	takenAsAutoneg(tp, "eth1")
	tp.nl.SetLinkSettingsOf("eth1", platform.LinkSettings{Autoneg: true, Speed: 1000, Duplex: platform.DuplexFull,
		Supported: platform.MaskOf(m10h, m100f, m1000f), Advertising: platform.MaskOf(m1000f)})
	for i, want := range [][]string{setForced, nil} {
		if got := tp.linkSets(t, tp.c, forced1000); !slices.Equal(got, want) {
			t.Errorf("converge %d: %q", i, got)
		}
	}
}

// TestTakenAsAutonegSettingChanged: from 1000/full forced to advertising
// 1000/full alone, the NIC already is so; back the other way it is set once.
func TestTakenAsAutonegSettingChanged(t *testing.T) {
	tp := newTopo(t)
	takenAsAutoneg(tp, "eth1")
	tp.converge(t, forced1000)
	if got := tp.linkSets(t, tp.c, one1000); len(got) != 0 {
		t.Errorf("to one mode: %q", got)
	}
	for i, want := range [][]string{setForced, nil} {
		if got := tp.linkSets(t, tp.c, forced1000); !slices.Equal(got, want) {
			t.Errorf("back to forced, converge %d: %q", i, got)
		}
	}
}

// TestTakenAsAutonegStart: a start knows nothing of what it set before, so
// it sets once.
func TestTakenAsAutonegStart(t *testing.T) {
	tp := newTopo(t)
	takenAsAutoneg(tp, "eth1")
	tp.converge(t, forced1000)
	restarted := New(tp.p, tp.nl, tp.c.sc)
	for i, want := range [][]string{setForced, nil} {
		if got := tp.linkSets(t, restarted, forced1000); !slices.Equal(got, want) {
			t.Errorf("start, converge %d: %q", i, got)
		}
	}
}

// TestTakenAsAutonegUnread: the settings not read back after the set,
// nothing is kept, and the next converge sets it again.
func TestTakenAsAutonegUnread(t *testing.T) {
	tp := newTopo(t)
	takenAsAutoneg(tp, "eth1")
	tp.nl.FailReadBack("eth1", unix.EIO)
	for i, want := range [][]string{setForced, setForced, nil} {
		if got := tp.linkSets(t, tp.c, forced1000); !slices.Equal(got, want) {
			t.Errorf("converge %d: %q", i, got)
		}
	}
}

// TestLinkSettingsSetLog: the line says what the driver reported when that
// is not what was set, and only then.
func TestLinkSettingsSetLog(t *testing.T) {
	for _, tc := range []struct {
		name     string
		nic      func(*topo, string)
		s        *config.Setting
		reported string
	}{
		{"taken as autoneg", takenAsAutoneg, forced1000, `"reported":"autoneg 1000/full"`},
		{"forced", gigabit, ifcs(map[string]config.SettingInterface{"lan": withLink(config.SettingInterface{}, false, 100, "full")}), ""},
		{"forced, unsaid", func(tp *topo, d string) { gigabit(tp, d); tp.nl.Unsaid(d) },
			ifcs(map[string]config.SettingInterface{"lan": withLink(config.SettingInterface{}, false, 100, "full")}), ""},
		{"one mode", gigabit, one1000, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTopo(t)
			tc.nic(tp, "eth1")
			var out bytes.Buffer
			saved := log.Logger
			log.Logger = zerolog.New(&out)
			defer func() { log.Logger = saved }()
			tp.converge(t, tc.s)
			var line string
			for l := range strings.Lines(out.String()) {
				if strings.Contains(l, "netctl: link settings set") {
					line = l
				}
			}
			switch {
			case line == "":
				t.Fatalf("no line:\n%s", out.String())
			case tc.reported == "" && strings.Contains(line, "reported"):
				t.Errorf("reported as set, said otherwise: %s", line)
			case tc.reported != "" && !strings.Contains(line, tc.reported):
				t.Errorf("want %s: %s", tc.reported, line)
			}
		})
	}
}

// forcing says whether link settings force m, for a driver that refuses it.
func forcing(m platform.LinkMode) func(platform.LinkSettings) bool {
	return func(ls platform.LinkSettings) bool {
		return !ls.Autoneg && ls.Speed == m.Speed && ls.Duplex == m.Duplex
	}
}

var (
	m10f  = platform.LinkMode{Speed: 10, Duplex: platform.DuplexFull}
	m100h = platform.LinkMode{Speed: 100, Duplex: platform.DuplexHalf}
)

// igbNIC gives device the link settings of .111's igb, autonegotiating
// every mode it has, and returns them.
func igbNIC(tp *topo, device string) platform.LinkSettings {
	modes := platform.MaskOf(m10h, m10f, m100h, m100f, m1000f)
	ls := platform.LinkSettings{Autoneg: true, Speed: 1000, Duplex: platform.DuplexFull, Supported: modes, Advertising: modes}
	tp.nl.SetLinkSettingsOf(device, ls)
	return ls
}

func lanLink(autoneg bool, speed int, duplex string) *config.Setting {
	return ifcs(map[string]config.SettingInterface{"lan": withLink(config.SettingInterface{}, autoneg, speed, duplex)})
}

// asItWas fails t unless device's link settings are was's.
func (tp *topo) asItWas(t *testing.T, device string, was platform.LinkSettings) {
	t.Helper()
	now, err := tp.nl.LinkSettings(device)
	if err != nil || !now.SameSettings(was) {
		t.Errorf("%s is %v, was %v (%v)", device, now, was, err)
	}
}

// TestForcedNoSuchMode: a forced speed and duplex the NIC reports no mode
// for is not sent to the driver.
func TestForcedNoSuchMode(t *testing.T) {
	for _, tc := range []struct {
		speed  int
		duplex string
	}{{2500, "full"}, {1000, "half"}} {
		tp := newTopo(t)
		was := igbNIC(tp, "eth1")
		err := tp.c.ConvergeInterfaces(context.Background(), lanLink(false, tc.speed, tc.duplex))
		want := fmt.Sprintf("cannot be set to %d/%s forced: %d/%s: %v", tc.speed, tc.duplex, tc.speed, tc.duplex, platform.ErrNoLinkMode)
		if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), want) {
			t.Errorf("%d/%s: %v", tc.speed, tc.duplex, err)
		}
		if got := linkCalls(tp.nl.Calls()); len(got) != 0 {
			t.Errorf("%d/%s sent: %q", tc.speed, tc.duplex, got)
		}
		tp.asItWas(t, "eth1", was)
	}
}

// TestForcedNoModesReported: a NIC that reports no modes — virtio, tun —
// has a forced speed sent to its driver, which decides.
func TestForcedNoModesReported(t *testing.T) {
	tp := newTopo(t)
	tp.nl.SetLinkSettingsOf("eth1", platform.LinkSettings{Autoneg: true})
	tp.converge(t, lanLink(false, 2500, "full"))
	if got := linkCalls(tp.nl.Calls()); !slices.Equal(got, []string{"link settings eth1 forced 2500/full"}) {
		t.Errorf("calls %q", got)
	}
}

// TestRefusedPutBack: a driver that turns autonegotiation off on its way to
// refusing. The NIC is put back as it was, whatever the setting had before
// — nothing, autoneg, forced unreported, forced taken as autoneg — and
// the converge putting the old setting back sets nothing more.
func TestRefusedPutBack(t *testing.T) {
	for _, tc := range []struct {
		name  string
		nic   func(*topo)
		old   *config.Setting
		calls []string
	}{
		{"no link setting", nil, ifcs(map[string]config.SettingInterface{"lan": {}}),
			[]string{"link settings eth1 forced 100/full", "link settings eth1 autoneg [10/half 10/full 100/half 100/full 1000/full]"}},
		{"autoneg", nil, lanLink(true, 0, ""),
			[]string{"link settings eth1 forced 100/full", "link settings eth1 autoneg [10/half 10/full 100/half 100/full 1000/full]"}},
		{"forced, unreported", func(tp *topo) { tp.nl.Unsaid("eth1") }, lanLink(false, 10, "half"),
			[]string{"link settings eth1 forced 100/full"}},
		{"forced, taken as autoneg", func(tp *topo) { tp.nl.TakesAsAutoneg("eth1", m1000f) }, lanLink(false, 1000, "full"),
			[]string{"link settings eth1 forced 100/full", "link settings eth1 autoneg [1000/full]"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tp := newTopo(t)
			igbNIC(tp, "eth1")
			if tc.nic != nil {
				tc.nic(tp)
			}
			tp.converge(t, tc.old)
			was, _ := tp.nl.LinkSettings("eth1")
			tp.nl.Refuses("eth1", true, forcing(m100f))
			tp.nl.ResetCalls()
			err := tp.c.ConvergeInterfaces(context.Background(), lanLink(false, 100, "full"))
			if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "the driver refused 100/full forced: invalid argument") ||
				strings.Contains(err.Error(), "not back") {
				t.Errorf("refused: %v", err)
			}
			if got := linkCalls(tp.nl.Calls()); !slices.Equal(got, tc.calls) {
				t.Errorf("calls %q, want %q", got, tc.calls)
			}
			tp.asItWas(t, "eth1", was)
			tp.nl.ResetCalls()
			if err := tp.c.ConvergeInterfaces(platform.Restoring(context.Background()), tc.old); err != nil {
				t.Fatal(err)
			}
			if got := linkCalls(tp.nl.Calls()); len(got) != 0 {
				t.Errorf("putting the old setting back set it again: %q", got)
			}
		})
	}
}

// TestRefusedUnchanged: a driver that refuses without changing a thing is
// not written to again.
func TestRefusedUnchanged(t *testing.T) {
	tp := newTopo(t)
	was := igbNIC(tp, "eth1")
	tp.nl.Refuses("eth1", false, forcing(m100f))
	if err := tp.c.ConvergeInterfaces(context.Background(), lanLink(false, 100, "full")); !errors.Is(err, ErrRefused) {
		t.Errorf("refused: %v", err)
	}
	if got := linkCalls(tp.nl.Calls()); !slices.Equal(got, []string{"link settings eth1 forced 100/full"}) {
		t.Errorf("calls %q", got)
	}
	tp.asItWas(t, "eth1", was)
}

// TestRefusedNotBack: the put back refused too. The error says the NIC is
// not back as it was, a startup converge logs it as an ERROR, and nothing
// is kept of the link.
func TestRefusedNotBack(t *testing.T) {
	refuseAll := func(platform.LinkSettings) bool { return true }
	tp := newTopo(t)
	igbNIC(tp, "eth1")
	tp.converge(t, lanLink(true, 0, ""))
	if _, ok := tp.c.linkSet["eth1"]; !ok {
		t.Fatal("nothing kept before the change")
	}
	tp.nl.Refuses("eth1", true, refuseAll)
	err := tp.c.ConvergeInterfaces(context.Background(), lanLink(false, 100, "full"))
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "the driver refused 100/full forced: invalid argument; the NIC is not back as it was (autoneg 10/half,10/full,100/half,100/full,1000/full): putting it back failed: invalid argument") {
		t.Errorf("strict: %v", err)
	}
	if _, ok := tp.c.linkSet["eth1"]; ok {
		t.Error("the link is still kept")
	}

	tp2 := newTopo(t)
	igbNIC(tp2, "eth1")
	tp2.nl.Refuses("eth1", true, refuseAll)
	var out bytes.Buffer
	saved := log.Logger
	log.Logger = zerolog.New(&out)
	defer func() { log.Logger = saved }()
	if err := tp2.c.ReconcileInterfaces(context.Background(), lanLink(false, 100, "full")); !errors.Is(err, ErrRefused) {
		t.Errorf("lenient: %v", err)
	}
	logged := false
	for l := range strings.Lines(out.String()) {
		logged = logged || strings.Contains(l, `"level":"error"`) && strings.Contains(l, "the NIC is not back as it was")
	}
	if !logged {
		t.Errorf("no ERROR:\n%s", out.String())
	}
}

// TestRefusedAtStart: the first converge, as at a start, refused: the NIC
// is put back, the rest of the interface converged, the converge failed.
func TestRefusedAtStart(t *testing.T) {
	tp := newTopo(t)
	was := igbNIC(tp, "eth1")
	tp.nl.Refuses("eth1", true, forcing(m100f))
	s := ifcs(map[string]config.SettingInterface{"lan": withLink(config.SettingInterface{IPs: []string{"10.1.0.1/24"}}, false, 100, "full")})
	if err := tp.c.ReconcileInterfaces(context.Background(), s); !errors.Is(err, ErrRefused) {
		t.Errorf("converge: %v", err)
	}
	tp.asItWas(t, "eth1", was)
	if calls := tp.nl.Calls(); !slices.Contains(calls, "addr add eth1 10.1.0.1/24") || !slices.Contains(calls, "link up eth1") {
		t.Errorf("the rest of the interface: %q", calls)
	}
}

// TestRefusedForcedUnreported: forced at a speed the driver does not report,
// there is nothing to write back; the driver leaving it so, nothing is
// wrong but the refusal.
func TestRefusedForcedUnreported(t *testing.T) {
	tp := newTopo(t)
	modes := platform.MaskOf(m10h, m10f, m100h, m100f, m1000f)
	tp.nl.SetLinkSettingsOf("eth1", platform.LinkSettings{Speed: 10, Duplex: platform.DuplexHalf, Supported: modes})
	tp.nl.Unsaid("eth1")
	tp.nl.Refuses("eth1", true, forcing(m100f))
	err := tp.c.ConvergeInterfaces(context.Background(), lanLink(false, 100, "full"))
	if !errors.Is(err, ErrRefused) || strings.Contains(err.Error(), "not back") {
		t.Errorf("refused: %v", err)
	}
	if got := linkCalls(tp.nl.Calls()); !slices.Equal(got, []string{"link settings eth1 forced 100/full"}) {
		t.Errorf("calls %q", got)
	}
}
