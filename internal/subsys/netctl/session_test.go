package netctl

import (
	"errors"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
)

// noRoutes is a host whose routes cannot be read.
type noRoutes struct{ *fake.Linker }

func (noRoutes) RouteList() ([]platform.Route, error) { return nil, errors.New("netlink: no") }

// sessionHost: eth0 is mgmt, eth1 is lan (disabled by the setting), eth2 is
// no one's. What each has now, and the routes, are below.
func sessionHost(t *testing.T, routes ...config.SettingRoute) (*config.Params, *config.Setting, *fake.Linker) {
	t.Helper()
	nl := &fake.Linker{}
	eth0, eth1, eth2 := nl.AddLink("eth0"), nl.AddLink("eth1"), nl.AddLink("eth2")
	off := false
	s := &config.Setting{Network: config.SettingNetwork{Interface: map[string]config.SettingInterface{
		"mgmt": {IPs: []string{"192.168.1.41/16", "2001:db8:1::41/64"}},
		"lan":  {Enabled: &off, IPs: []string{"10.1.0.1/24"}},
	}}, Route: routes}
	perm := uint32(unix.IFA_F_PERMANENT)
	addr := func(l platform.Link, p string, scope uint8, flags uint32) platform.Addr {
		return platform.Addr{LinkIndex: l.Index, Prefix: netip.MustParsePrefix(p), Scope: scope, Flags: flags}
	}
	route := func(l platform.Link, dst string, proto uint8) platform.Route {
		return platform.Route{LinkIndex: l.Index, Dst: netip.MustParsePrefix(dst), Protocol: proto}
	}
	nl.Seed([]platform.Addr{
		addr(eth0, "192.168.1.41/24", 0, perm),
		addr(eth0, "192.168.1.99/24", 0, 0), // a DHCP lease: IPv4 all the same
		addr(eth0, "2001:db8:1::41/64", 0, perm),
		addr(eth0, "2001:db8:1::99/64", 0, perm),
		addr(eth0, "2001:db8:9::5/64", 0, 0), // autoconfigured
		addr(eth0, "fe80::1/64", unix.RT_SCOPE_LINK, perm),
		addr(eth1, "10.1.0.1/24", 0, perm),
		addr(eth2, "172.16.0.5/16", 0, perm),
		addr(eth2, "2001:db8:2::5/64", 0, perm),
	}, []platform.Route{
		route(eth0, "192.168.1.0/24", unix.RTPROT_KERNEL),
		route(eth0, "0.0.0.0/0", unix.RTPROT_STATIC),
		route(eth0, "8.8.0.0/16", unix.RTPROT_STATIC),
		route(eth2, "172.16.0.0/16", unix.RTPROT_KERNEL),
		route(eth2, "9.0.0.0/8", unix.RTPROT_STATIC),
		route(eth0, "2001:db8:1::/64", unix.RTPROT_KERNEL),
		route(eth0, "::/0", unix.RTPROT_STATIC),
		route(eth0, "2001:db8:a::/48", unix.RTPROT_RA),
		route(eth2, "2001:db8:2::/64", unix.RTPROT_KERNEL),
	})
	return params(), s, nl
}

func TestSessionLocal(t *testing.T) {
	p, s, nl := sessionHost(t)
	for _, tc := range []struct{ local, device, want string }{
		// The setting has it, under another prefix length.
		{"192.168.1.41", "eth0", SessionKept},
		{"::ffff:192.168.1.41", "eth0", SessionKept},
		{"2001:db8:1::41", "eth0", SessionKept},
		// IPv6 that is the kernel's own stays.
		{"fe80::1", "eth0", SessionKept},
		{"2001:db8:9::5", "eth0", SessionKept},
		// Anything else on a managed interface goes, a DHCP IPv4 lease too.
		{"192.168.1.99", "eth0", SessionRemoved},
		{"2001:db8:1::99", "eth0", SessionRemoved},
		// A disabled interface keeps nothing, not even what the setting has.
		{"10.1.0.1", "eth1", SessionRemoved},
		{"172.16.0.5", "eth2", SessionUnmanaged},
		{"2001:db8:2::5", "eth2", SessionUnmanaged},
		{"203.0.113.1", "", SessionUnknown},
		{"2001:db8:ff::1", "", SessionUnknown},
	} {
		device, got, _ := Session(p, s, nl, netip.MustParseAddr(tc.local), netip.MustParseAddr("192.168.1.9"))
		if device != tc.device || got != tc.want {
			t.Errorf("local %s: %q %s, want %q %s", tc.local, device, got, tc.device, tc.want)
		}
	}
}

func TestSessionPeer(t *testing.T) {
	defaults := []config.SettingRoute{
		{Destination: "10.9.0.0/16", Gateway: "192.168.1.254", Interface: "mgmt"},
		{Destination: "2001:db8:5::/48", Gateway: "2001:db8:1::1", Interface: "mgmt"},
		// On the disabled interface: not there after the start.
		{Destination: "10.20.0.0/16", Gateway: "10.1.0.254", Interface: "lan"},
	}
	withDefault := append(append([]config.SettingRoute(nil), defaults...),
		config.SettingRoute{Destination: "0.0.0.0/0", Gateway: "192.168.1.1", Interface: "mgmt"},
		config.SettingRoute{Destination: "::/0", Gateway: "2001:db8:1::1", Interface: "mgmt"})
	for _, tc := range []struct {
		peer   string
		routes []config.SettingRoute
		want   string
	}{
		// In the network of an address the setting has: /16 there, though
		// the host has it as /24 now.
		{"192.168.200.9", defaults, SessionOnlink},
		{"2001:db8:1::9", defaults, SessionOnlink},
		// The link-local network stays with fe80::1.
		{"fe80::9", defaults, SessionOnlink},
		{"10.9.3.4", defaults, SessionRouted},
		{"2001:db8:5:1::9", defaults, SessionRouted},
		// A default route in the setting covers everything.
		{"203.0.113.9", withDefault, SessionRouted},
		{"2001:db8:7::9", withDefault, SessionRouted},
		// A route from a router advertisement stays.
		{"2001:db8:a:1::9", defaults, SessionRouted},
		// The host's default routes are on mgmt and not in the setting: gone.
		{"203.0.113.9", defaults, SessionUnrouted},
		{"2001:db8:7::9", defaults, SessionUnrouted},
		// The disabled interface's network and routes are gone.
		{"10.1.0.9", defaults, SessionUnrouted},
		{"10.20.0.9", defaults, SessionUnrouted},
		// The way there is on a device no one manages.
		{"172.16.9.9", defaults, SessionUnmanaged},
		{"2001:db8:2::9", defaults, SessionUnmanaged},
		// mgmt's 8.8.0.0/16 is more specific and goes; eth2's 9.0.0.0/8 does not
		// cover it, but what is on eth2 after the start is looked at too.
		{"9.1.2.3", defaults, SessionUnmanaged},
	} {
		p, s, nl := sessionHost(t, tc.routes...)
		if _, _, got := Session(p, s, nl, netip.MustParseAddr("192.168.1.41"), netip.MustParseAddr(tc.peer)); got != tc.want {
			t.Errorf("peer %s: %s, want %s", tc.peer, got, tc.want)
		}
	}
}

// TestSessionUnknown: what the host has cannot be read.
func TestSessionUnknown(t *testing.T) {
	p, s, nl := sessionHost(t)
	device, local, peer := Session(p, s, noRoutes{nl}, netip.MustParseAddr("192.168.1.41"), netip.MustParseAddr("192.168.1.9"))
	if device != "eth0" || local != SessionKept || peer != SessionUnknown {
		t.Errorf("no routes: %q %s %s", device, local, peer)
	}
}
