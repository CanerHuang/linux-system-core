package netctl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
)

// topo is a host with mgmt (eth0, locked) and lan (eth1) named, eth2 and
// eth3 unnamed, and room for four VLANs and two bridges.
type topo struct {
	c   *Controller
	nl  *fake.Linker
	run *fake.Runner
	p   *config.Params
}

func newTopo(t *testing.T) *topo {
	t.Helper()
	nl := &fake.Linker{}
	for _, dev := range []string{"eth0", "eth1", "eth2", "eth3"} {
		nl.AddLink(dev)
	}
	p := params()
	p.Network.Vlan = config.KindLimit{Max: 4}
	p.Network.Bridge = config.KindLimit{Max: 2}
	run := &fake.Runner{}
	return &topo{c: New(p, nl, platform.Systemctl{Path: "systemctl", Run: run}), nl: nl, run: run, p: p}
}

func ifcs(entries map[string]config.SettingInterface, routes ...config.SettingRoute) *config.Setting {
	return &config.Setting{Network: config.SettingNetwork{Interface: entries}, Route: routes}
}

func vlanOn(parent string, id int) config.SettingInterface {
	return config.SettingInterface{Kind: config.KindVlan, Parent: parent, VlanID: id}
}

func bridgeOf(ports ...string) config.SettingInterface {
	return config.SettingInterface{Kind: config.KindBridge, Ports: ports}
}

func (tp *topo) link(t *testing.T, name string) platform.Link {
	t.Helper()
	l, err := tp.nl.LinkByName(name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return l
}

func (tp *topo) converge(t *testing.T, s *config.Setting) {
	t.Helper()
	if err := tp.c.ConvergeInterfaces(context.Background(), s); err != nil {
		t.Fatal(err)
	}
}

// before reports whether call a was made, and made before call b.
func before(calls []string, a, b string) bool {
	i, j := slices.Index(calls, a), slices.Index(calls, b)
	return i >= 0 && j >= 0 && i < j
}

func TestCreatesVlansAndBridges(t *testing.T) {
	tp := newTopo(t)
	lan := config.SettingInterface{MTU: 9000}
	br := bridgeOf("eth2", "v101")
	br.MTU, br.IPs = 9000, []string{"192.168.10.1/24"}
	s := ifcs(map[string]config.SettingInterface{
		"lan":  lan,
		"v100": {Kind: config.KindVlan, Parent: "lan", VlanID: 100, IPs: []string{"10.100.0.1/24"}},
		"v101": vlanOn("lan", 101),
		"br0":  br,
		"vbr":  vlanOn("br0", 5),
	})
	tp.converge(t, s)

	eth1, br0 := tp.link(t, "eth1"), tp.link(t, "br0")
	for name, want := range map[string]struct {
		parent int
		id     int
	}{"v100": {eth1.Index, 100}, "v101": {eth1.Index, 101}, "vbr": {br0.Index, 5}} {
		if l := tp.link(t, name); l.Kind != "vlan" || l.ParentIndex != want.parent || l.VlanID != want.id || !l.AdminUp() {
			t.Errorf("%s = %+v, want an up vlan %d on %d", name, l, want.id, want.parent)
		}
	}
	if br0.Kind != "bridge" || !br0.AdminUp() || br0.MTU != 9000 {
		t.Errorf("br0 = %+v", br0)
	}
	for _, port := range []string{"eth2", "v101"} {
		if l := tp.link(t, port); l.MasterIndex != br0.Index || l.MTU != 9000 || !l.AdminUp() {
			t.Errorf("port %s = %+v, want up in br0 at 9000", port, l)
		}
	}
	calls := tp.nl.Calls()
	// lan goes up to 9000 before the VLAN on it does. The ports are set
	// rather than the bridge, which follows them while nobody has set it.
	for _, order := range [][2]string{
		{"link mtu eth1 9000", "link mtu v101 9000"},
		{"link add bridge br0", "link add vlan vbr on br0 id 5"},
	} {
		if !before(calls, order[0], order[1]) {
			t.Errorf("want %q before %q in %q", order[0], order[1], calls)
		}
	}
	if !slices.Contains(calls, "addr add v100 10.100.0.1/24") || !slices.Contains(calls, "addr add br0 192.168.10.1/24") {
		t.Errorf("addresses missing: %q", calls)
	}
	// eth3 is no one's: not touched.
	for _, c := range calls {
		if strings.Contains(c, "eth3") {
			t.Errorf("an unmanaged NIC was touched: %q", c)
		}
	}
	// The hotplug unit of every newly managed device is masked, once.
	if lines := tp.run.Lines(); !slices.Contains(lines, `systemctl mask ifup@v100.service`) {
		t.Errorf("ifup@v100 not masked: %q", lines)
	}

	tp.nl.ResetCalls()
	tp.run.Reset()
	tp.converge(t, s)
	if calls := tp.nl.Calls(); len(calls) != 0 {
		t.Errorf("a second converge changed something: %q", calls)
	}
	if lines := tp.run.Lines(); len(lines) != 0 {
		t.Errorf("a second converge ran systemctl: %q", lines)
	}
}

// TestBridgeMTUGoesOnPortsFirst: a bridge whose MTU was set by hand no
// longer follows its ports, so both are set, the ports first.
func TestBridgeMTUGoesOnPortsFirst(t *testing.T) {
	tp := newTopo(t)
	if err := tp.nl.LinkAddBridge("br0", nil); err != nil {
		t.Fatal(err)
	}
	_ = tp.nl.LinkSetMTU(tp.link(t, "br0").Index, 1400) // someone set it by hand
	tp.c.made["br0"] = true
	br := bridgeOf("eth2")
	br.MTU = 9000
	tp.nl.ResetCalls()
	tp.converge(t, ifcs(map[string]config.SettingInterface{"br0": br}))
	if !before(tp.nl.Calls(), "link mtu eth2 9000", "link mtu br0 9000") {
		t.Errorf("calls %q, want the port's mtu before the bridge's", tp.nl.Calls())
	}
}

func TestDeletesWhatTheSettingDropped(t *testing.T) {
	tp := newTopo(t)
	tp.converge(t, ifcs(map[string]config.SettingInterface{
		"v100": vlanOn("lan", 100), "v200": vlanOn("lan", 200), "br0": bridgeOf("eth2"),
	}))
	tp.nl.ResetCalls()
	// v200's id changes, v100 and the bridge go.
	tp.converge(t, ifcs(map[string]config.SettingInterface{"v200": vlanOn("lan", 201)}))
	calls := tp.nl.Calls()
	for _, want := range []string{"link del v100", "link del v200", "link del br0", "link add vlan v200 on eth1 id 201"} {
		if !slices.Contains(calls, want) {
			t.Errorf("missing %q in %q", want, calls)
		}
	}
	if !before(calls, "link del v200", "link add vlan v200 on eth1 id 201") {
		t.Errorf("v200 recreated before it was deleted: %q", calls)
	}
	if l := tp.link(t, "eth2"); l.MasterIndex != 0 {
		t.Errorf("eth2 still in a bridge: %+v", l)
	}
}

// TestFailedChangeIsPutBack: the server converges the old setting after a
// failed apply, and what the failed one created is deleted.
func TestFailedChangeIsPutBack(t *testing.T) {
	tp := newTopo(t)
	old := ifcs(map[string]config.SettingInterface{})
	tp.converge(t, old)
	tp.nl.Fail = map[string]error{"addr add": errors.New("refused")}
	err := tp.c.ConvergeInterfaces(context.Background(), ifcs(map[string]config.SettingInterface{
		"v1": {Kind: config.KindVlan, Parent: "lan", VlanID: 1, IPs: []string{"10.1.0.1/24"}},
	}))
	if err == nil {
		t.Fatal("the failing change converged")
	}
	tp.nl.Fail = nil
	tp.converge(t, old)
	if _, err := tp.nl.LinkByName("v1"); err == nil {
		t.Error("the vlan the failed change created is still there")
	}
}

// TestStartupDeletesNothing: with no setting before it, the first converge
// cannot tell its own leftovers from anyone else's.
func TestStartupDeletesNothing(t *testing.T) {
	tp := newTopo(t)
	if err := tp.nl.LinkAddVlan("v9", tp.link(t, "eth1").Index, 9); err != nil {
		t.Fatal(err)
	}
	if err := tp.c.ReconcileInterfaces(context.Background(), ifcs(map[string]config.SettingInterface{})); err != nil {
		t.Fatal(err)
	}
	if _, err := tp.nl.LinkByName("v9"); err != nil {
		t.Error("startup deleted a vlan it had no setting for")
	}
}

func TestExistingDeviceIsAdoptedReplacedOrLeft(t *testing.T) {
	ctx := context.Background()
	want := ifcs(map[string]config.SettingInterface{"v100": vlanOn("lan", 100)})

	t.Run("matching", func(t *testing.T) {
		tp := newTopo(t)
		_ = tp.nl.LinkAddVlan("v100", tp.link(t, "eth1").Index, 100)
		tp.nl.ResetCalls()
		tp.converge(t, want)
		if slices.ContainsFunc(tp.nl.Calls(), func(c string) bool { return strings.HasPrefix(c, "link add") || strings.HasPrefix(c, "link del") }) {
			t.Errorf("a matching vlan was recreated: %q", tp.nl.Calls())
		}
	})

	t.Run("someone else's", func(t *testing.T) {
		tp := newTopo(t)
		tp.nl.AddVirtualLink("v100", "veth")
		if err := tp.c.ReconcileInterfaces(ctx, want); err != nil {
			t.Errorf("lenient: %v, want it logged and skipped", err)
		}
		// The setting has named it since startup; that does not make it
		// this daemon's.
		err := tp.c.ConvergeInterfaces(ctx, want)
		if !errors.Is(err, ErrNameTaken) || !strings.Contains(err.Error(), "a veth device by that name exists and is not vlan 100 on lan") {
			t.Errorf("strict: %v, want ErrNameTaken", err)
		}
		tp.converge(t, ifcs(map[string]config.SettingInterface{}))
		if l := tp.link(t, "v100"); l.Kind != "veth" {
			t.Errorf("someone else's device was replaced or deleted: %+v", l)
		}
	})

	t.Run("one this daemon made, changed behind its back", func(t *testing.T) {
		tp := newTopo(t)
		tp.converge(t, want)
		tp.nl.RemoveLink("v100")
		_ = tp.nl.LinkAddVlan("v100", tp.link(t, "eth1").Index, 200)
		tp.converge(t, want)
		if l := tp.link(t, "v100"); l.VlanID != 100 {
			t.Errorf("v100 = %+v, want it recreated with id 100", l)
		}
	})
}

func TestMissingParentOrPort(t *testing.T) {
	ctx := context.Background()
	s := ifcs(map[string]config.SettingInterface{"v1": vlanOn("eth9", 1), "br0": bridgeOf("eth8")})
	tp := newTopo(t)
	err := tp.c.ConvergeInterfaces(ctx, s)
	if !errors.Is(err, ErrNotPresent) || !strings.Contains(err.Error(), "its parent eth9") {
		t.Errorf("strict: %v, want the missing parent named", err)
	}

	tp = newTopo(t)
	if err := tp.c.ReconcileInterfaces(ctx, s); err != nil {
		t.Errorf("lenient: %v", err)
	}
	if _, err := tp.nl.LinkByName("v1"); err == nil {
		t.Error("a vlan was created without its parent")
	}
	// The bridge is created anyway; its port is put in when it appears.
	if _, err := tp.nl.LinkByName("br0"); err != nil {
		t.Error("the bridge waited for a missing port")
	}
	tp.nl.AddLink("eth8")
	if err := tp.c.ConvergeLinks(ctx, s, []string{"eth8"}); err != nil {
		t.Fatal(err)
	}
	if l := tp.link(t, "eth8"); l.MasterIndex != tp.link(t, "br0").Index {
		t.Errorf("the port that appeared is not in its bridge: %+v", l)
	}
}

func TestUnlistedKindIsRefused(t *testing.T) {
	ctx := context.Background()
	s := ifcs(map[string]config.SettingInterface{"veth0": {IPs: []string{"10.5.0.1/24"}}})
	tp := newTopo(t)
	tp.nl.AddVirtualLink("veth0", "veth")
	tp.p.Network.Discover.Kinds = []string{"physical"}
	err := tp.c.ConvergeInterfaces(ctx, s)
	if !errors.Is(err, ErrNotListed) || !strings.Contains(err.Error(), "veth0 is a veth device") {
		t.Errorf("strict: %v, want ErrNotListed", err)
	}
	tp.nl.ResetCalls()
	if err := tp.c.ReconcileInterfaces(ctx, s); err != nil || len(tp.nl.Calls()) != 0 {
		t.Errorf("lenient: %v, calls %q; want it skipped untouched", err, tp.nl.Calls())
	}
	// With every kind listed, the same entry is converged.
	tp.p.Network.Discover.Kinds = nil
	tp.converge(t, s)
	if !slices.Contains(tp.nl.Calls(), "addr add veth0 10.5.0.1/24") {
		t.Errorf("calls %q", tp.nl.Calls())
	}
}

// TestReleaseLeavesTheNIC: a NIC without an alternative name that the setting
// no longer has loses the addresses and routes it was given, and is then not
// touched again.
func TestReleaseLeavesTheNIC(t *testing.T) {
	tp := newTopo(t)
	tp.converge(t, ifcs(map[string]config.SettingInterface{"eth2": {IPs: []string{"10.2.0.1/24"}}}))
	routes := []config.SettingRoute{{Destination: "10.9.0.0/16", Gateway: "10.2.0.254", Interface: "eth2"}}
	s := ifcs(map[string]config.SettingInterface{"eth2": {IPs: []string{"10.2.0.1/24"}}}, routes...)
	if err := tp.c.ConvergeRoutes(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	tp.nl.ResetCalls()

	tp.converge(t, ifcs(map[string]config.SettingInterface{}))
	calls := tp.nl.Calls()
	for _, want := range []string{"addr del eth2 10.2.0.1/24", "route del 10.9.0.0/16 via 10.2.0.254 dev eth2"} {
		if !slices.Contains(calls, want) {
			t.Errorf("missing %q in %q", want, calls)
		}
	}
	tp.nl.ResetCalls()
	tp.converge(t, ifcs(map[string]config.SettingInterface{}))
	if calls := tp.nl.Calls(); len(calls) != 0 {
		t.Errorf("a released NIC was touched again: %q", calls)
	}
}

func TestMTURefusalsNameTheParent(t *testing.T) {
	tp := newTopo(t)
	v := vlanOn("lan", 1)
	v.MTU = 9000
	err := tp.c.ConvergeInterfaces(context.Background(), ifcs(map[string]config.SettingInterface{"v1": v}))
	if !errors.Is(err, ErrMTU) || !strings.Contains(err.Error(), "v1.mtu 9000 is larger than the mtu of its parent lan") ||
		strings.Contains(err.Error(), "eth1") {
		t.Errorf("err = %v, want ErrMTU naming lan and not eth1", err)
	}

	tp = newTopo(t)
	br := bridgeOf("v2")
	br.MTU = 9000
	err = tp.c.ConvergeInterfaces(context.Background(), ifcs(map[string]config.SettingInterface{"v2": vlanOn("lan", 2), "br0": br}))
	if !errors.Is(err, ErrMTU) || !strings.Contains(err.Error(), "br0.mtu 9000 is larger than the mtu of lan, the parent of its port v2") {
		t.Errorf("err = %v, want ErrMTU naming the port's parent", err)
	}
}

// TestRelinkRecreates: a VLAN deleted behind the daemon's back comes back, and
// one that went with its parent comes back with the parent.
func TestRelinkRecreates(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	s := ifcs(map[string]config.SettingInterface{"v100": vlanOn("lan", 100)})
	tp.converge(t, s)

	tp.nl.RemoveLink("v100")
	if err := tp.c.ConvergeLinks(ctx, s, []string{"v100"}); err != nil {
		t.Fatal(err)
	}
	if _, err := tp.nl.LinkByName("v100"); err != nil {
		t.Fatal("the deleted vlan was not recreated")
	}

	tp.nl.RemoveLink("eth1") // takes v100 with it
	if err := tp.c.ConvergeLinks(ctx, s, []string{"v100"}); err != nil {
		t.Errorf("parent gone: %v, want it skipped until the parent is back", err)
	}
	tp.nl.AddLink("eth1")
	if err := tp.c.ConvergeLinks(ctx, s, []string{"lan"}); err != nil {
		t.Fatal(err)
	}
	if l, err := tp.nl.LinkByName("v100"); err != nil || l.ParentIndex != tp.link(t, "eth1").Index {
		t.Errorf("v100 after its parent came back = %+v, %v", l, err)
	}
}

func TestUndeclaredPortIsTakenOut(t *testing.T) {
	tp := newTopo(t)
	s := ifcs(map[string]config.SettingInterface{"br0": bridgeOf("eth2")})
	tp.converge(t, s)
	_ = tp.nl.LinkSetMaster(tp.link(t, "eth3").Index, tp.link(t, "br0").Index)
	tp.nl.ResetCalls()
	tp.converge(t, s)
	if calls := tp.nl.Calls(); !slices.Equal(calls, []string{"link nomaster eth3"}) {
		t.Errorf("calls %q, want eth3 taken out", calls)
	}
}

func TestStateListsManagedThenListed(t *testing.T) {
	tp := newTopo(t)
	tp.nl.AddVirtualLink("veth0", "veth")
	s := ifcs(map[string]config.SettingInterface{"v100": vlanOn("lan", 100), "eth2": {IPs: []string{"10.2.0.1/24"}}})
	tp.converge(t, s)
	var names []string
	byName := map[string]InterfaceState{}
	for _, st := range tp.c.State(s) {
		names = append(names, st.Name)
		byName[st.Name] = st
	}
	// Managed first (eth2, lan, mgmt, v100), then what is listed and not
	// managed (eth3, veth0) — not the devices behind lan and mgmt.
	if want := []string{"eth2", "lan", "mgmt", "v100", "eth3", "veth0"}; !slices.Equal(names, want) {
		t.Errorf("names = %q, want %q", names, want)
	}
	if st := byName["lan"]; st.Device != "" || !st.Managed || st.DeviceKind != "physical" {
		t.Errorf("lan = %+v, want no device and managed", st)
	}
	if st := byName["v100"]; st.Kind != config.KindVlan || st.Parent != "lan" || st.VlanID != 100 || st.DeviceKind != "vlan" {
		t.Errorf("v100 = %+v", st)
	}
	if st := byName["eth3"]; st.Managed || st.Device != "eth3" || !st.Control {
		t.Errorf("eth3 = %+v, want listed, not managed", st)
	}
	tp.p.Network.Discover.Hide = []string{"veth*"}
	for _, st := range tp.c.State(s) {
		if st.Name == "veth0" {
			t.Error("a hidden device was listed")
		}
	}
}

// The tests below each reproduce a problem the first lab round found.

// TestRefusedChangeLeavesAddresses: a NetworkSet refused for a device's kind
// changed nothing, so putting the old setting back must not remove the
// address the device already had (lab round 1, problem 1: .41 lost
// 127.0.0.1 this way).
func TestRefusedChangeLeavesAddresses(t *testing.T) {
	tp := newTopo(t)
	tp.p.Network.Discover.Kinds = []string{"physical"}
	vq9 := tp.nl.AddVirtualLink("vq9", "veth")
	tp.nl.Seed([]platform.Addr{{LinkIndex: vq9.Index, Prefix: pfx("10.15.99.1/24"), Flags: unix.IFA_F_PERMANENT}}, nil)
	old := ifcs(map[string]config.SettingInterface{})
	tp.converge(t, old)

	err := tp.c.ConvergeInterfaces(context.Background(), ifcs(map[string]config.SettingInterface{
		"vq9": {IPs: []string{"10.15.99.1/24"}},
	}))
	if !errors.Is(err, ErrNotListed) {
		t.Fatalf("err = %v, want ErrNotListed", err)
	}
	tp.nl.ResetCalls()
	if err := tp.c.ConvergeInterfaces(platform.Restoring(context.Background()), old); err != nil {
		t.Fatal(err)
	}
	if calls := tp.nl.Calls(); len(calls) != 0 {
		t.Errorf("putting back a refused change did %q", calls)
	}
	if addrs, _ := tp.nl.AddrList(vq9.Index); len(addrs) != 1 {
		t.Errorf("vq9 addresses = %v, want its own still there", addrs)
	}
}

// TestFailedChangeGivesBackWhatItTook: a change that took on a NIC, removed
// what it had, and then failed puts that back with the old setting.
func TestFailedChangeGivesBackWhatItTook(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	eth3 := tp.link(t, "eth3")
	own := platform.Route{LinkIndex: eth3.Index, Dst: pfx("10.33.0.0/16"), Gateway: netip.MustParseAddr("10.3.0.254"), Protocol: unix.RTPROT_BOOT}
	tp.nl.Seed([]platform.Addr{{LinkIndex: eth3.Index, Prefix: pfx("10.3.0.9/24"), Flags: unix.IFA_F_PERMANENT}},
		[]platform.Route{own})
	old := ifcs(map[string]config.SettingInterface{})
	tp.converge(t, old)

	next := ifcs(map[string]config.SettingInterface{"eth3": {IPs: []string{"10.3.0.1/24"}}},
		config.SettingRoute{Destination: "10.44.0.0/16", Gateway: "10.3.0.254", Interface: "eth3"})
	tp.nl.Fail = map[string]error{"route add": errors.New("refused")}
	if err := tp.c.ConvergeInterfaces(ctx, next); err != nil {
		t.Fatal(err)
	}
	if err := tp.c.ConvergeRoutes(ctx, next); err == nil {
		t.Fatal("the route that was to fail went in")
	}
	tp.nl.Fail = nil

	back := platform.Restoring(ctx)
	if err := tp.c.ConvergeInterfaces(back, old); err != nil {
		t.Fatal(err)
	}
	if err := tp.c.ConvergeRoutes(back, old); err != nil {
		t.Fatal(err)
	}
	var got []string
	addrs, _ := tp.nl.AddrList(eth3.Index)
	for _, a := range addrs {
		got = append(got, a.Prefix.String())
	}
	if !slices.Equal(got, []string{"10.3.0.9/24"}) {
		t.Errorf("eth3 addresses = %q, want only the one it had", got)
	}
	routes, _ := tp.nl.RouteList()
	if !slices.ContainsFunc(routes, func(r platform.Route) bool { return r.Dst == own.Dst && r.LinkIndex == eth3.Index }) {
		t.Errorf("routes = %+v, want eth3's own route back", routes)
	}
}

// TestLettingGoRemovesOnlyWhatWasAdded: an address the NIC already had is not
// this daemon's, even when the setting listed it.
func TestLettingGoRemovesOnlyWhatWasAdded(t *testing.T) {
	tp := newTopo(t)
	eth3 := tp.link(t, "eth3")
	tp.nl.Seed([]platform.Addr{{LinkIndex: eth3.Index, Prefix: pfx("10.3.0.9/24"), Flags: unix.IFA_F_PERMANENT}}, nil)
	tp.converge(t, ifcs(map[string]config.SettingInterface{"eth3": {IPs: []string{"10.3.0.9/24", "10.3.1.1/24"}}}))
	tp.nl.ResetCalls()
	tp.converge(t, ifcs(map[string]config.SettingInterface{}))
	if calls := tp.nl.Calls(); !slices.Equal(calls, []string{"addr del eth3 10.3.1.1/24"}) {
		t.Errorf("calls %q, want only the added address removed", calls)
	}
}

// TestLoopbackIsNeverRemoved: lo can be listed and given an address; its own
// are host-scoped and never this daemon's.
func TestLoopbackIsNeverRemoved(t *testing.T) {
	tp := newTopo(t)
	lo := tp.nl.AddLink("lo")
	lo.Flags |= unix.IFF_LOOPBACK | unix.IFF_UP
	tp.nl.SetLink(lo)
	tp.nl.Seed([]platform.Addr{
		{LinkIndex: lo.Index, Prefix: pfx("127.0.0.1/8"), Scope: unix.RT_SCOPE_HOST, Flags: unix.IFA_F_PERMANENT},
		{LinkIndex: lo.Index, Prefix: pfx("::1/128"), Scope: unix.RT_SCOPE_HOST, Flags: unix.IFA_F_PERMANENT},
	}, nil)
	tp.converge(t, ifcs(map[string]config.SettingInterface{"lo": {IPs: []string{"10.9.0.1/32"}}}))
	tp.converge(t, ifcs(map[string]config.SettingInterface{}))
	addrs, _ := tp.nl.AddrList(lo.Index)
	var got []string
	for _, a := range addrs {
		got = append(got, a.Prefix.String())
	}
	if !slices.Equal(got, []string{"127.0.0.1/8", "::1/128"}) {
		t.Errorf("lo addresses = %q, want only its own", got)
	}
}

// TestAnyMTURefusalIsErrMTU: a virtio NIC refuses 9000 with EINVAL, not
// ERANGE; it is the device's refusal all the same (lab round 1, problem 4).
func TestAnyMTURefusalIsErrMTU(t *testing.T) {
	tp := newTopo(t)
	tp.nl.Fail = map[string]error{"link mtu": fmt.Errorf("set link 2 mtu 9000: %w", unix.EINVAL)}
	err := tp.c.ConvergeInterfaces(context.Background(), ifcs(map[string]config.SettingInterface{"lan": {MTU: 9000}}))
	if !errors.Is(err, ErrMTU) || !strings.Contains(err.Error(), "network.interface.lan.mtu 9000: the device does not accept this mtu") ||
		strings.Contains(err.Error(), "eth1") {
		t.Errorf("err = %v, want ErrMTU naming lan only", err)
	}
}

// TestPuttingBackIsLenient: the old setting names a NIC that is not there;
// it was missing before the change too, so putting back does not fail on it
// (lab round 1, the put-back ERROR).
func TestPuttingBackIsLenient(t *testing.T) {
	tp := newTopo(t)
	old := ifcs(map[string]config.SettingInterface{"eth9": {IPs: []string{"10.9.0.1/24"}}},
		config.SettingRoute{Destination: "10.99.0.0/16", Gateway: "10.9.0.254", Interface: "eth9"})
	back := platform.Restoring(context.Background())
	if err := tp.c.ConvergeInterfaces(back, old); err != nil {
		t.Errorf("interfaces: %v", err)
	}
	if err := tp.c.ConvergeRoutes(back, old); err != nil {
		t.Errorf("routes: %v", err)
	}
}

// TestRouteMetrics: two routes to one destination by metric; a change of
// metric alone puts the new route in before taking the old one out; an IPv6
// route without a metric is 1024 to the kernel and is not reinstalled on
// every converge.
func TestRouteMetrics(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	s := ifcs(map[string]config.SettingInterface{
		"lan":  {IPs: []string{"192.168.1.10/24", "2001:db8:1::10/64"}},
		"eth2": {IPs: []string{"192.168.2.10/24"}},
	},
		config.SettingRoute{Destination: "0.0.0.0/0", Gateway: "192.168.1.1", Interface: "lan", Metric: 10},
		config.SettingRoute{Destination: "0.0.0.0/0", Gateway: "192.168.2.1", Interface: "eth2", Metric: 20},
		config.SettingRoute{Destination: "::/0", Gateway: "2001:db8:1::1", Interface: "lan"},
	)
	tp.converge(t, s)
	if err := tp.c.ConvergeRoutes(ctx, s); err != nil {
		t.Fatal(err)
	}
	routes, _ := tp.nl.RouteList()
	metrics := map[string]uint32{}
	for _, r := range routes {
		metrics[r.Dst.String()+" "+r.Gateway.String()] = r.Priority
	}
	if metrics["0.0.0.0/0 192.168.1.1"] != 10 || metrics["0.0.0.0/0 192.168.2.1"] != 20 || metrics["::/0 2001:db8:1::1"] != 1024 {
		t.Errorf("routes = %v", metrics)
	}

	tp.nl.ResetCalls()
	if err := tp.c.ConvergeRoutes(ctx, s); err != nil {
		t.Fatal(err)
	}
	if calls := tp.nl.Calls(); len(calls) != 0 {
		t.Errorf("a second converge touched the routes: %q", calls)
	}

	// The main line moves to metric 30: in first, out after.
	s.Route[0].Metric = 30
	if err := tp.c.ConvergeRoutes(ctx, s); err != nil {
		t.Fatal(err)
	}
	if want := []string{
		"route add 0.0.0.0/0 via 192.168.1.1 dev eth1 metric 30",
		"route del 0.0.0.0/0 via 192.168.1.1 dev eth1 metric 10",
	}; !slices.Equal(tp.nl.Calls(), want) {
		t.Errorf("calls %q, want %q", tp.nl.Calls(), want)
	}

	// Taking the backup's metric for another gateway: the kernel holds one
	// route per destination and metric, so the one in the way goes first.
	tp.nl.ResetCalls()
	s.Route = s.Route[:2]
	s.Route[1].Gateway = "192.168.2.2"
	if err := tp.c.ConvergeRoutes(ctx, s); err != nil {
		t.Fatal(err)
	}
	calls := tp.nl.Calls()
	if !before(calls, "route del 0.0.0.0/0 via 192.168.2.1 dev eth2 metric 20", "route add 0.0.0.0/0 via 192.168.2.2 dev eth2 metric 20") {
		t.Errorf("calls %q, want the route in the way removed first", calls)
	}
}

func off() *bool { f := false; return &f }

// TestDisabledInterface: down, no addresses this daemon manages, no routes —
// and the MTU still as set; enabling puts everything back. The addresses come
// off before the link goes down: down takes the IPv6 one away by itself, and
// removing it afterwards failed every disable of an interface with one
// (topic 17 lab).
func TestDisabledInterface(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	lan := config.SettingInterface{IPs: []string{"192.168.1.10/24", "2001:db8:1::10/64"}, MTU: 1400}
	s := ifcs(map[string]config.SettingInterface{"lan": lan},
		config.SettingRoute{Destination: "10.9.0.0/16", Gateway: "192.168.1.1", Interface: "lan"})
	tp.converge(t, s)
	if err := tp.c.ConvergeRoutes(ctx, s); err != nil {
		t.Fatal(err)
	}

	lan.Enabled = off()
	s.Network.Interface["lan"] = lan
	tp.nl.ResetCalls()
	tp.converge(t, s)
	if err := tp.c.ConvergeRoutes(ctx, s); err != nil {
		t.Errorf("routes on a disabled interface: %v, want them skipped quietly", err)
	}
	calls := tp.nl.Calls()
	if !before(calls, "addr del eth1 2001:db8:1::10/64", "link down eth1") ||
		!before(calls, "addr del eth1 192.168.1.10/24", "link down eth1") {
		t.Errorf("calls %q, want the addresses removed before the link goes down", calls)
	}
	eth1 := tp.link(t, "eth1")
	if eth1.AdminUp() || eth1.MTU != 1400 {
		t.Errorf("eth1 = %+v, want down at mtu 1400", eth1)
	}
	if addrs, _ := tp.nl.AddrList(eth1.Index); len(addrs) != 0 {
		t.Errorf("addresses on a disabled interface: %v", addrs)
	}
	if routes, _ := tp.nl.RouteList(); len(routes) != 0 {
		t.Errorf("routes on a disabled interface: %v", routes)
	}
	if st := stateOf(tp.c.State(s), "lan"); st.Enabled || st.AdminUp {
		t.Errorf("state = %+v", st)
	}

	lan.Enabled = nil
	s.Network.Interface["lan"] = lan
	tp.converge(t, s)
	if err := tp.c.ConvergeRoutes(ctx, s); err != nil {
		t.Fatal(err)
	}
	if addrs, _ := tp.nl.AddrList(eth1.Index); len(addrs) != 2 || !tp.link(t, "eth1").AdminUp() {
		t.Errorf("after enabling: up %v, addresses %v", tp.link(t, "eth1").AdminUp(), addrs)
	}
	if routes, _ := tp.nl.RouteList(); len(routes) != 1 {
		t.Errorf("after enabling: routes %v", routes)
	}
}

func stateOf(states []InterfaceState, name string) InterfaceState {
	for _, st := range states {
		if st.Name == name {
			return st
		}
	}
	return InterfaceState{}
}

// TestDisabledVlanAndPort: a VLAN, a bridge port; what sits on or around
// them is left to the kernel.
func TestDisabledVlanAndPort(t *testing.T) {
	tp := newTopo(t)
	v := vlanOn("lan", 100)
	v.Enabled = off()
	s := ifcs(map[string]config.SettingInterface{
		"v100": v,
		"br0":  bridgeOf("eth2", "eth3"),
		"eth2": {Enabled: off()},
	})
	tp.converge(t, s)
	for name, up := range map[string]bool{"v100": false, "eth1": true, "br0": true, "eth2": false, "eth3": true} {
		if l := tp.link(t, name); l.AdminUp() != up {
			t.Errorf("%s up = %v, want %v", name, l.AdminUp(), up)
		}
	}
	if l := tp.link(t, "eth2"); l.MasterIndex != tp.link(t, "br0").Index {
		t.Error("a disabled port left its bridge")
	}
}

// TestRelinkKeepsUpDownAsSet: an enabled interface someone set down comes back
// up, a disabled one someone set up goes back down.
func TestRelinkKeepsUpDownAsSet(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	s := ifcs(map[string]config.SettingInterface{"lan": {}, "eth2": {Enabled: off()}})
	tp.converge(t, s)

	eth1 := tp.link(t, "eth1")
	eth1.Flags &^= unix.IFF_UP
	tp.nl.SetLink(eth1)
	eth2 := tp.link(t, "eth2")
	eth2.Flags |= unix.IFF_UP
	tp.nl.SetLink(eth2)
	tp.nl.ResetCalls()
	if err := tp.c.ConvergeLinks(ctx, s, []string{"lan", "eth2"}); err != nil {
		t.Fatal(err)
	}
	calls := tp.nl.Calls()
	if !slices.Contains(calls, "link up eth1") || !slices.Contains(calls, "link down eth2") {
		t.Errorf("calls %q, want eth1 up and eth2 down again", calls)
	}
}

// TestFlapGuard: five corrections in a minute are made; the sixth is not, and
// an ERROR says why. Addresses are still converged. A change to the setting
// lifts the guard.
func TestFlapGuard(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	tp.c.now = func() time.Time { return now }
	s := ifcs(map[string]config.SettingInterface{"lan": {IPs: []string{"192.168.1.10/24"}}})
	tp.converge(t, s)

	var out bytes.Buffer
	saved := log.Logger
	log.Logger = zerolog.New(&out)
	defer func() { log.Logger = saved }()

	knockDown := func() {
		l := tp.link(t, "eth1")
		l.Flags &^= unix.IFF_UP
		tp.nl.SetLink(l)
		now = now.Add(5 * time.Second)
		if err := tp.c.ConvergeLinks(ctx, s, []string{"lan"}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 5 {
		knockDown()
		if !tp.link(t, "eth1").AdminUp() {
			t.Fatalf("correction %d was not made", i+1)
		}
	}
	knockDown()
	if tp.link(t, "eth1").AdminUp() {
		t.Error("the sixth correction within a minute was made")
	}
	if !strings.Contains(out.String(), "lan keeps being set up or down by something else") {
		t.Errorf("log:\n%s\nwant the ERROR", out.String())
	}
	// Still converging addresses.
	l := tp.link(t, "eth1")
	_ = tp.nl.AddrDel(platform.Addr{LinkIndex: l.Index, Prefix: pfx("192.168.1.10/24")})
	if err := tp.c.ConvergeLinks(ctx, s, []string{"lan"}); err != nil {
		t.Fatal(err)
	}
	if addrs, _ := tp.nl.AddrList(l.Index); len(addrs) != 1 {
		t.Errorf("addresses with the guard tripped: %v, want them converged", addrs)
	}
	// A change to the setting lifts it.
	tp.converge(t, s)
	if !tp.link(t, "eth1").AdminUp() {
		t.Error("the converge after a setting change did not set lan up")
	}
	knockDown()
	if !tp.link(t, "eth1").AdminUp() {
		t.Error("corrections did not resume after a setting change")
	}
}

// TestFlapGuardWindow: corrections more than a minute apart never add up.
func TestFlapGuardWindow(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	tp.c.now = func() time.Time { return now }
	s := ifcs(map[string]config.SettingInterface{"lan": {}})
	tp.converge(t, s)
	for i := range 10 {
		l := tp.link(t, "eth1")
		l.Flags &^= unix.IFF_UP
		tp.nl.SetLink(l)
		now = now.Add(13 * time.Second)
		if err := tp.c.ConvergeLinks(ctx, s, []string{"lan"}); err != nil {
			t.Fatal(err)
		}
		if !tp.link(t, "eth1").AdminUp() {
			t.Fatalf("correction %d, the only ones in their minute, was not made", i+1)
		}
	}
}

// TestDeviceLogIsCapped: the startup line names at most 50 devices and counts
// the rest.
func TestDeviceLogIsCapped(t *testing.T) {
	tp := newTopo(t)
	tp.p.Network.Discover.Kinds = []string{"physical"}
	for i := range 60 {
		tp.nl.AddVirtualLink(fmt.Sprintf("veth%02d", i), "veth")
	}
	var out bytes.Buffer
	saved := log.Logger
	log.Logger = zerolog.New(&out)
	defer func() { log.Logger = saved }()
	if err := tp.c.ReconcileInterfaces(context.Background(), ifcs(map[string]config.SettingInterface{})); err != nil {
		t.Fatal(err)
	}
	line := out.String()[strings.Index(out.String(), `{"level":"info","kinds"`):]
	line = line[:strings.IndexByte(line, '\n')]
	// eth2 and eth3 are listed; the 60 veths are not.
	for _, want := range []string{`"listed":2`, `"not_listed":60`, `"and 12 more"`, `"eth2 (physical): listed"`} {
		if !strings.Contains(line, want) {
			t.Errorf("log line lacks %s:\n%s", want, line)
		}
	}
	if n := strings.Count(line, "): "); n > 50 {
		t.Errorf("%d devices named, want at most 50", n)
	}
}

// TestFlapGuardIgnoresRecreation: a VLAN deleted behind the daemon's back is
// created again and set up each time; that is making it, not correcting
// someone's down, so however often it happens the guard does not trip.
func TestFlapGuardIgnoresRecreation(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	tp.c.now = func() time.Time { return now }
	s := ifcs(map[string]config.SettingInterface{"v100": vlanOn("lan", 100)})
	tp.converge(t, s)

	var out bytes.Buffer
	saved := log.Logger
	log.Logger = zerolog.New(&out)
	defer func() { log.Logger = saved }()
	for i := range 8 {
		tp.nl.RemoveLink("v100")
		now = now.Add(5 * time.Second)
		if err := tp.c.ConvergeLinks(ctx, s, []string{"v100"}); err != nil {
			t.Fatal(err)
		}
		if l, err := tp.nl.LinkByName("v100"); err != nil || !l.AdminUp() {
			t.Fatalf("recreation %d: v100 = %+v, %v; want it back and up", i+1, l, err)
		}
	}
	if strings.Contains(out.String(), "keeps being set up or down") {
		t.Errorf("the guard tripped on recreations:\n%s", out.String())
	}
}

// TestKernelRefusalsAreErrRefused: an address or route the kernel will not
// take is the host's to fix, and the error says which, naming the interface
// by its alternative name (lab round 2).
func TestKernelRefusalsAreErrRefused(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	tp.nl.Fail = map[string]error{"addr add": fmt.Errorf("add address: %w", unix.EACCES)}
	err := tp.c.ConvergeInterfaces(ctx, ifcs(map[string]config.SettingInterface{"lan": {IPs: []string{"2001:db8:1::10/64"}}}))
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "network.interface.lan: the kernel refused to add 2001:db8:1::10/64: permission denied") ||
		strings.Contains(err.Error(), "eth1") {
		t.Errorf("address: %v", err)
	}

	tp = newTopo(t)
	s := ifcs(map[string]config.SettingInterface{"lan": {IPs: []string{"192.168.1.10/24"}}},
		config.SettingRoute{Destination: "10.9.0.0/16", Gateway: "192.168.1.1", Interface: "lan", Metric: 5})
	tp.converge(t, s)
	tp.nl.Fail = map[string]error{"route add": fmt.Errorf("add route: %w", unix.EINVAL)}
	err = tp.c.ConvergeRoutes(ctx, s)
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "network.interface.lan: the kernel refused to add route 10.9.0.0/16 via 192.168.1.1 metric 5: invalid argument") {
		t.Errorf("route: %v", err)
	}
}

// TestDeletingWhatIsGoneSucceeds (topic 17 lab): an address or route the
// kernel took away by itself is what deleting it wanted, on every path that
// deletes one.
func TestDeletingWhatIsGoneSucceeds(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	s := ifcs(map[string]config.SettingInterface{"lan": {IPs: []string{"192.168.1.10/24", "2001:db8:1::10/64"}}},
		config.SettingRoute{Destination: "10.9.0.0/16", Gateway: "192.168.1.1", Interface: "lan"})
	tp.converge(t, s)
	if err := tp.c.ConvergeRoutes(ctx, s); err != nil {
		t.Fatal(err)
	}
	tp.nl.Fail = map[string]error{
		"addr del":  fmt.Errorf("delete address: %w", unix.EADDRNOTAVAIL),
		"route del": fmt.Errorf("delete route: %w", unix.ESRCH),
	}
	s = ifcs(map[string]config.SettingInterface{"lan": {IPs: []string{"192.168.1.11/24"}}})
	if err := tp.c.ConvergeInterfaces(ctx, s); err != nil {
		t.Errorf("interfaces: %v", err)
	}
	if err := tp.c.ConvergeRoutes(ctx, s); err != nil {
		t.Errorf("routes: %v", err)
	}
	// Letting go of a NIC without an alternative name deletes what this
	// daemon put on it.
	tp.nl.Fail = nil
	s = ifcs(map[string]config.SettingInterface{"eth2": {IPs: []string{"192.168.2.10/24"}}},
		config.SettingRoute{Destination: "10.8.0.0/16", Gateway: "192.168.2.1", Interface: "eth2"})
	tp.converge(t, s)
	if err := tp.c.ConvergeRoutes(ctx, s); err != nil {
		t.Fatal(err)
	}
	tp.nl.Fail = map[string]error{
		"addr del":  fmt.Errorf("delete address: %w", unix.EADDRNOTAVAIL),
		"route del": fmt.Errorf("delete route: %w", unix.ESRCH),
	}
	if err := tp.c.ConvergeInterfaces(ctx, ifcs(nil)); err != nil {
		t.Errorf("letting go of eth2: %v", err)
	}
}
