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
)

func intp(v int) *int { return &v }

// sysctls returns the kernel parameter writes among calls.
func sysctls(calls []string) []string {
	var out []string
	for _, c := range calls {
		if strings.HasPrefix(c, "sysctl ") {
			out = append(out, c)
		}
	}
	return out
}

// TestNothingWrittenTouchesNothing: with no [network.kernel] and no
// interface parameters, not one kernel parameter is written.
func TestNothingWrittenTouchesNothing(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	s := ifcs(map[string]config.SettingInterface{"lan": {IPs: []string{"192.168.1.10/24", "fd01::10/64"}}, "eth2": {}})
	if err := tp.c.ConvergeKernel(ctx, s); err != nil {
		t.Fatal(err)
	}
	tp.converge(t, s)
	if err := tp.c.ConvergeForwarding(ctx, s); err != nil {
		t.Fatal(err)
	}
	if w := sysctls(tp.nl.Calls()); len(w) > 0 {
		t.Errorf("wrote %q", w)
	}
}

// TestBoxParamsGoEverywhere: [network.kernel] goes to all, default and every
// device — rp_filter's effective value is the larger of all and the
// device's — except ipv6_forwarding, which is all alone and, being on, goes
// in with the forwarding step. A second run only reads.
func TestBoxParamsGoEverywhere(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	tp.nl.AddVirtualLink("docker0", "bridge")
	tp.nl.DropIPv6("eth3")
	_ = tp.nl.ConfSet(platform.IPv4RPFilter, "eth2", 1)
	tp.p.Network.Kernel = config.KernelParams{IPv6Forwarding: intp(1), RPFilter: intp(2),
		IgnoreRoutesWithLinkdown: intp(1), KeepAddrOnDown: intp(1)}
	tp.nl.ResetCalls()
	if err := tp.c.ConvergeKernel(ctx, nil); err != nil {
		t.Fatal(err)
	}
	for _, dev := range []string{platform.ConfAll, platform.ConfDefault, "eth0", "eth1", "eth2", "eth3", "docker0"} {
		if got := tp.nl.Conf(platform.IPv4RPFilter, dev); got != 2 {
			t.Errorf("rp_filter on %s = %d", dev, got)
		}
		if got := tp.nl.Conf(platform.IPv4IgnoreRoutesLinkdown, dev); got != 1 {
			t.Errorf("ipv4 ignore_routes_with_linkdown on %s = %d", dev, got)
		}
		want := 1
		if dev == "eth3" {
			want = -1 // no IPv6 on it: skipped
		}
		if got := tp.nl.Conf(platform.IPv6IgnoreRoutesLinkdown, dev); got != want {
			t.Errorf("ipv6 ignore_routes_with_linkdown on %s = %d", dev, got)
		}
		if got := tp.nl.Conf(platform.IPv6KeepAddrOnDown, dev); got != want {
			t.Errorf("keep_addr_on_down on %s = %d", dev, got)
		}
	}
	if w := sysctls(tp.nl.Calls()); slices.Contains(w, "sysctl ipv6/conf/all/forwarding 1") {
		t.Errorf("ipv6_forwarding = 1 went in with the rest: %q", w)
	}
	s := ifcs(map[string]config.SettingInterface{})
	if err := tp.c.ReconcileForwarding(ctx, s); err != nil {
		t.Fatal(err)
	}
	if w := sysctls(tp.nl.Calls()); slices.Contains(w, "sysctl ipv6/conf/eth1/forwarding 1") ||
		!slices.Contains(w, "sysctl ipv6/conf/all/forwarding 1") {
		t.Errorf("ipv6_forwarding writes %q, want all alone", w)
	}
	tp.nl.ResetCalls()
	if err := tp.c.ConvergeKernel(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := tp.c.ReconcileForwarding(ctx, s); err != nil {
		t.Fatal(err)
	}
	if w := sysctls(tp.nl.Calls()); len(w) > 0 {
		t.Errorf("second run wrote %q", w)
	}
}

// TestBoxParamRefused: a value the kernel will not take is an error naming
// the [network.kernel] key, and the other devices are still written.
func TestBoxParamRefused(t *testing.T) {
	tp := newTopo(t)
	tp.p.Network.Kernel = config.KernelParams{RPFilter: intp(2)}
	tp.nl.Fail = map[string]error{"sysctl ipv4/conf/eth1/rp_filter": unix.EPERM}
	err := tp.c.ConvergeKernel(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "network.kernel.rp_filter = 2: eth1") {
		t.Errorf("err = %v", err)
	}
	if tp.nl.Conf(platform.IPv4RPFilter, "eth2") != 2 {
		t.Error("one refusal stopped the rest")
	}
}

// TestOwnParamsBeforeUpAndAddresses: an interface's three go in before the
// link comes up and before its addresses; ip_forward = 1 waits for
// ConvergeForwarding, after the firewall, and a 0 does not.
func TestOwnParamsBeforeUpAndAddresses(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	s := ifcs(map[string]config.SettingInterface{
		"lan":  {IPForward: intp(1), AcceptRA: intp(2), DisableIPv6: intp(0), IPs: []string{"192.168.1.10/24", "fd01::10/64"}},
		"eth2": {IPForward: intp(0), DisableIPv6: intp(1), IPs: []string{"192.168.2.10/24"}},
	})
	_ = tp.nl.ConfSet(platform.IPv4Forwarding, "eth2", 1)
	_ = tp.nl.ConfSet(platform.IPv6Disable, "eth1", 1)
	tp.nl.ResetCalls()
	tp.converge(t, s)
	calls := tp.nl.Calls()
	for _, pair := range [][2]string{
		{"sysctl ipv6/conf/eth1/disable_ipv6 0", "link up eth1"},
		{"sysctl ipv6/conf/eth1/accept_ra 2", "link up eth1"},
		{"sysctl ipv6/conf/eth1/disable_ipv6 0", "addr add eth1 fd01::10/64"},
		{"sysctl ipv4/conf/eth2/forwarding 0", "link up eth2"},
		{"sysctl ipv6/conf/eth2/disable_ipv6 1", "link up eth2"},
	} {
		if !before(calls, pair[0], pair[1]) {
			t.Errorf("want %q before %q in %q", pair[0], pair[1], calls)
		}
	}
	if tp.nl.Conf(platform.IPv4Forwarding, "eth1") != 0 {
		t.Error("ip_forward = 1 went in before the firewall step")
	}
	if err := tp.c.ConvergeForwarding(ctx, s); err != nil {
		t.Fatal(err)
	}
	if tp.nl.Conf(platform.IPv4Forwarding, "eth1") != 1 || tp.nl.Conf(platform.IPv4Forwarding, "eth2") != 0 {
		t.Errorf("forwarding eth1 %d, eth2 %d", tp.nl.Conf(platform.IPv4Forwarding, "eth1"), tp.nl.Conf(platform.IPv4Forwarding, "eth2"))
	}

	// Taking a value out of the setting leaves the kernel's as it is.
	tp.nl.ResetCalls()
	s = ifcs(map[string]config.SettingInterface{"lan": {IPs: []string{"192.168.1.10/24", "fd01::10/64"}}, "eth2": {}})
	tp.converge(t, s)
	if err := tp.c.ConvergeForwarding(ctx, s); err != nil {
		t.Fatal(err)
	}
	if w := sysctls(tp.nl.Calls()); len(w) > 0 || tp.nl.Conf(platform.IPv6AcceptRA, "eth1") != 2 {
		t.Errorf("after taking the values out: wrote %q", w)
	}
}

// TestOwnParamRefusalIsPutBack: a parameter the kernel refuses fails the
// change, and the put-back converge returns every parameter the change wrote
// — disable_ipv6 first, so the IPv6 addresses can go back on.
func TestOwnParamRefusalIsPutBack(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	old := ifcs(map[string]config.SettingInterface{"eth2": {IPs: []string{"fd02::10/64"}}})
	tp.converge(t, old)

	s := ifcs(map[string]config.SettingInterface{
		"eth2": {DisableIPv6: intp(1)},
		"lan":  {AcceptRA: intp(0)},
		"eth3": {AcceptRA: intp(2)},
	})
	tp.nl.Fail = map[string]error{"sysctl ipv6/conf/eth3/accept_ra": unix.EPERM}
	err := tp.c.ConvergeInterfaces(ctx, s)
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "network.interface.eth3.accept_ra: the kernel refused 2: operation not permitted") {
		t.Fatalf("err = %v", err)
	}
	tp.nl.Fail = nil
	if err := tp.c.ConvergeInterfaces(platform.Restoring(ctx), old); err != nil {
		t.Fatalf("put back: %v", err)
	}
	if tp.nl.Conf(platform.IPv6Disable, "eth2") != 0 || tp.nl.Conf(platform.IPv6AcceptRA, "eth1") != 1 {
		t.Errorf("not put back: eth2 disable_ipv6 %d, eth1 accept_ra %d",
			tp.nl.Conf(platform.IPv6Disable, "eth2"), tp.nl.Conf(platform.IPv6AcceptRA, "eth1"))
	}
	if addrs, _ := tp.nl.AddrList(tp.link(t, "eth2").Index); len(addrs) != 1 {
		t.Errorf("eth2's address after the put-back: %v", addrs)
	}
}

// TestForwardingPutBack: forwarding turned on by a change that then fails
// elsewhere goes off again with the put-back.
func TestForwardingPutBack(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	old := ifcs(map[string]config.SettingInterface{"eth2": {}})
	tp.converge(t, old)
	s := ifcs(map[string]config.SettingInterface{"eth2": {IPForward: intp(1)}})
	tp.converge(t, s)
	if err := tp.c.ConvergeForwarding(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := tp.c.ConvergeInterfaces(platform.Restoring(ctx), old); err != nil {
		t.Fatal(err)
	}
	if err := tp.c.ConvergeForwarding(platform.Restoring(ctx), old); err != nil {
		t.Fatal(err)
	}
	if tp.nl.Conf(platform.IPv4Forwarding, "eth2") != 0 {
		t.Error("forwarding stayed on after the put-back")
	}
}

// TestStartupLogsAParamRefusal: at startup a refused parameter is logged and
// the interface is converged all the same.
func TestStartupLogsAParamRefusal(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	tp.nl.Fail = map[string]error{"sysctl ipv6/conf/eth2/accept_ra": unix.EPERM}
	s := ifcs(map[string]config.SettingInterface{"eth2": {AcceptRA: intp(2), IPs: []string{"192.168.2.10/24"}}})
	if err := tp.c.ReconcileInterfaces(ctx, s); err != nil {
		t.Errorf("startup: %v", err)
	}
	if addrs, _ := tp.nl.AddrList(tp.link(t, "eth2").Index); len(addrs) != 1 || !tp.link(t, "eth2").AdminUp() {
		t.Errorf("eth2 not converged: up %v, %v", tp.link(t, "eth2").AdminUp(), addrs)
	}
}

// TestNoIPv6OnTheDevice: accept_ra on a device the kernel runs no IPv6 on is
// logged and skipped, not a failure; disable_ipv6 = 1 holds there anyway.
func TestNoIPv6OnTheDevice(t *testing.T) {
	tp := newTopo(t)
	tp.nl.DropIPv6("eth2")
	tp.nl.DropIPv6("eth3")
	tp.converge(t, ifcs(map[string]config.SettingInterface{"eth2": {AcceptRA: intp(2)}, "eth3": {DisableIPv6: intp(1)}}))
}

// TestRelinkWritesEverything: a device that comes back anew gets its own
// parameters, forwarding included, and [network.kernel]'s.
func TestRelinkWritesEverything(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	tp.p.Network.Kernel = config.KernelParams{RPFilter: intp(2)}
	s := ifcs(map[string]config.SettingInterface{"v5": {Kind: config.KindVlan, Parent: "eth2", VlanID: 5,
		IPForward: intp(1), AcceptRA: intp(0)}})
	if err := tp.c.ConvergeKernel(ctx, s); err != nil {
		t.Fatal(err)
	}
	tp.converge(t, s)
	if err := tp.c.ConvergeForwarding(ctx, s); err != nil {
		t.Fatal(err)
	}
	// Someone changes default, and the VLAN is deleted behind the daemon's
	// back.
	_ = tp.nl.ConfSet(platform.IPv4RPFilter, platform.ConfDefault, 0)
	tp.nl.RemoveLink("v5")
	if err := tp.c.ConvergeLinks(ctx, s, []string{"v5"}); err != nil {
		t.Fatal(err)
	}
	if tp.nl.Conf(platform.IPv4Forwarding, "v5") != 1 || tp.nl.Conf(platform.IPv6AcceptRA, "v5") != 0 ||
		tp.nl.Conf(platform.IPv4RPFilter, "v5") != 2 {
		t.Errorf("recreated v5: forwarding %d, accept_ra %d, rp_filter %d", tp.nl.Conf(platform.IPv4Forwarding, "v5"),
			tp.nl.Conf(platform.IPv6AcceptRA, "v5"), tp.nl.Conf(platform.IPv4RPFilter, "v5"))
	}
}

// TestForwardingWaitsForTheFilter: with the setting's firewall enabled and
// the IPv4 filter not in place, no ip_forward = 1 is written — by the
// forwarding step or by a relink — and FORWARD left open by the failure stays
// harmless. With the firewall disabled in the setting it goes on as usual;
// once the filter is in place it goes on too.
func TestForwardingWaitsForTheFilter(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	inPlace := false
	tp.c.ForwardAfter(func() bool { return inPlace }, func() bool { return true })
	s := ifcs(map[string]config.SettingInterface{
		"eth2": {IPForward: intp(1)},
		"v5":   {Kind: config.KindVlan, Parent: "eth3", VlanID: 5, IPForward: intp(1)},
	})
	s.Firewall.Enabled = true
	tp.converge(t, s)
	if err := tp.c.ConvergeForwarding(ctx, s); err != nil {
		t.Fatal(err)
	}
	tp.nl.RemoveLink("v5")
	if err := tp.c.ConvergeLinks(ctx, s, []string{"v5"}); err != nil {
		t.Fatal(err)
	}
	if tp.nl.Conf(platform.IPv4Forwarding, "eth2") != 0 || tp.nl.Conf(platform.IPv4Forwarding, "v5") != 0 {
		t.Error("forwarding went on while the filter was not in place")
	}

	inPlace = true
	if err := tp.c.ConvergeForwarding(ctx, s); err != nil {
		t.Fatal(err)
	}
	if tp.nl.Conf(platform.IPv4Forwarding, "eth2") != 1 || tp.nl.Conf(platform.IPv4Forwarding, "v5") != 1 {
		t.Error("forwarding not on once the filter is in place")
	}

	tp = newTopo(t)
	tp.c.ForwardAfter(func() bool { return false }, func() bool { return false })
	s.Firewall.Enabled = false
	tp.converge(t, s)
	if err := tp.c.ConvergeForwarding(ctx, s); err != nil {
		t.Fatal(err)
	}
	if tp.nl.Conf(platform.IPv4Forwarding, "eth2") != 1 {
		t.Error("with the firewall disabled, forwarding waited for it")
	}
}

// TestIPv6ForwardingWaitsForTheFilter: an ipv6_forwarding of 1 is not written
// by the kernel parameters' step but by the forwarding step, and there only
// with the IPv6 filter in place, unless the firewall is off. One that is
// already on stays on. A 0 goes in with the rest, whatever the filter.
func TestIPv6ForwardingWaitsForTheFilter(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name         string
		on, v6, v4   bool // the setting's firewall; the families' filters
		before, want int
	}{
		{name: "in place", on: true, v6: true, want: 1},
		{name: "not in place", on: true, v4: true, want: 0},
		{name: "not in place, on already", on: true, before: 1, want: 1},
		{name: "firewall off", want: 1},
		{name: "IPv4's filter is another matter", on: true, v6: true, want: 1},
	} {
		tp := newTopo(t)
		tp.p.Network.Kernel = config.KernelParams{IPv6Forwarding: intp(1)}
		_ = tp.nl.ConfSet(platform.IPv6Forwarding, platform.ConfAll, tc.before)
		tp.c.ForwardAfter(func() bool { return tc.v4 }, func() bool { return tc.v6 })
		s := ifcs(map[string]config.SettingInterface{})
		s.Firewall.Enabled = tc.on
		if err := tp.c.ConvergeKernel(ctx, s); err != nil {
			t.Fatal(err)
		}
		if got := tp.nl.Conf(platform.IPv6Forwarding, platform.ConfAll); got != tc.before {
			t.Errorf("%s: the kernel parameters' step wrote %d", tc.name, got)
		}
		if err := tp.c.ReconcileForwarding(ctx, s); err != nil {
			t.Fatal(err)
		}
		if got := tp.nl.Conf(platform.IPv6Forwarding, platform.ConfAll); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}

	tp := newTopo(t)
	tp.p.Network.Kernel = config.KernelParams{IPv6Forwarding: intp(0)}
	_ = tp.nl.ConfSet(platform.IPv6Forwarding, platform.ConfAll, 1)
	s := ifcs(map[string]config.SettingInterface{})
	s.Firewall.Enabled = true
	tp.c.ForwardAfter(func() bool { return false }, func() bool { return false })
	if err := tp.c.ConvergeKernel(ctx, s); err != nil {
		t.Fatal(err)
	}
	if got := tp.nl.Conf(platform.IPv6Forwarding, platform.ConfAll); got != 0 {
		t.Errorf("a 0 waited for the filter: %d", got)
	}
}

// TestIPv6ForwardingFailureNeverRefusesAChange: what [network.kernel] cannot
// write fails the startup step and is only logged by a change's.
func TestIPv6ForwardingFailureNeverRefusesAChange(t *testing.T) {
	ctx := context.Background()
	tp := newTopo(t)
	tp.p.Network.Kernel = config.KernelParams{IPv6Forwarding: intp(1)}
	tp.nl.Fail = map[string]error{"sysctl ipv6/conf/all/forwarding": unix.EPERM}
	s := ifcs(map[string]config.SettingInterface{})
	if err := tp.c.ReconcileForwarding(ctx, s); err == nil || !strings.Contains(err.Error(), "network.kernel.ipv6_forwarding = 1") {
		t.Errorf("at startup: %v", err)
	}
	if err := tp.c.ConvergeForwarding(ctx, s); err != nil {
		t.Errorf("on a change: %v", err)
	}
}
