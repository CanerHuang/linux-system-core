package netctl

import (
	"context"
	"net/netip"
	"testing"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
)

// TestKernelParamsOnARealKernel runs the converges against the kernel in a
// namespace of its own, every call on the namespace's thread: [network.kernel]
// on every device, an interface's own three, IPv6 off refusing nothing the
// setting has, and forwarding, IPv4 and IPv6, on only from ConvergeForwarding.
func TestKernelParamsOnARealKernel(t *testing.T) {
	ns := startNetns(t)
	ns.ip("link add d0 type dummy", "link add d1 type dummy", "link add other0 type dummy")
	p := &config.Params{Network: config.NetworkParams{
		Physical: map[string]config.PhysicalSpec{"wan": {Device: "d0"}},
		Kernel: config.KernelParams{IPv6Forwarding: intp(1), RPFilter: intp(2),
			IgnoreRoutesWithLinkdown: intp(1), KeepAddrOnDown: intp(1)},
	}}
	s := ifcs(map[string]config.SettingInterface{
		"wan": {IPForward: intp(1), AcceptRA: intp(2), IPs: []string{"192.0.2.1/24", "2001:db8::1/64"}},
		"d1":  {IPForward: intp(0), DisableIPv6: intp(1), IPs: []string{"198.51.100.1/24"}},
	})
	ctx := context.Background()
	ns.do(func() {
		c := New(p, ns.nl, platform.Systemctl{Path: "systemctl", Run: &fake.Runner{}})
		get := func(cp platform.ConfParam, dev string) int {
			v, err := ns.nl.ConfGet(cp, dev)
			if err != nil {
				t.Errorf("%s: %v", cp.File(dev), err)
			}
			return v
		}
		if err := c.ConvergeKernel(ctx, s); err != nil {
			t.Fatalf("kernel: %v", err)
		}
		for _, dev := range []string{platform.ConfAll, platform.ConfDefault, "lo", "d0", "d1", "other0"} {
			if get(platform.IPv4RPFilter, dev) != 2 || get(platform.IPv4IgnoreRoutesLinkdown, dev) != 1 ||
				get(platform.IPv6IgnoreRoutesLinkdown, dev) != 1 || get(platform.IPv6KeepAddrOnDown, dev) != 1 {
				t.Errorf("[network.kernel] not on %s", dev)
			}
		}
		if get(platform.IPv6Forwarding, platform.ConfAll) != 0 {
			t.Error("ipv6_forwarding on before the forwarding step")
		}
		if err := c.ConvergeInterfaces(ctx, s); err != nil {
			t.Fatalf("interfaces: %v", err)
		}
		if get(platform.IPv4Forwarding, "d0") != 0 || get(platform.IPv4Forwarding, "d1") != 0 ||
			get(platform.IPv6AcceptRA, "d0") != 2 || get(platform.IPv6Disable, "d1") != 1 {
			t.Error("an interface's own parameters after ConvergeInterfaces")
		}
		if err := c.ConvergeForwarding(ctx, s); err != nil {
			t.Fatalf("forwarding: %v", err)
		}
		if get(platform.IPv4Forwarding, "d0") != 1 || get(platform.IPv4Forwarding, "other0") != 0 {
			t.Error("ip_forward = 1 on wan alone")
		}
		if get(platform.IPv6Forwarding, platform.ConfAll) != 1 {
			t.Error("ipv6_forwarding not on after the forwarding step")
		}
		d0, _ := ns.nl.LinkByName("d0")
		addrs, _ := ns.nl.AddrList(d0.Index)
		kept := false
		for _, a := range addrs {
			kept = kept || a.Prefix == netip.MustParsePrefix("2001:db8::1/64")
		}
		if !kept {
			t.Errorf("IPv6 forwarding going on after the addresses took d0's away: %v", addrs)
		}
		d1, _ := ns.nl.LinkByName("d1")
		addrs, _ = ns.nl.AddrList(d1.Index)
		for _, a := range addrs {
			if a.Prefix.Addr().Is6() {
				t.Errorf("an IPv6 address on d1 with IPv6 off: %v", a.Prefix)
			}
		}
		if err := ns.nl.AddrAdd(d1.Index, netip.MustParsePrefix("2001:db8:1::1/64")); err == nil {
			t.Error("the kernel took an IPv6 address on d1 with IPv6 off")
		}

		// Turning IPv6 back on for d1 and giving it an address works in one
		// change: disable_ipv6 goes first.
		s.Network.Interface["d1"] = config.SettingInterface{DisableIPv6: intp(0), IPs: []string{"198.51.100.1/24", "2001:db8:1::1/64"}}
		if err := c.ConvergeInterfaces(ctx, s); err != nil {
			t.Errorf("IPv6 back on with an address: %v", err)
		}
		if err := c.ConvergeKernel(ctx, s); err != nil {
			t.Errorf("second run: %v", err)
		}
	})
}
