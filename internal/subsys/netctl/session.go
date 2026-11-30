package netctl

import (
	"net/netip"

	"golang.org/x/sys/unix"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

// What a start with a setting does to the two ends of a connection to this
// host, as systemcore -check reports them.
const (
	// The local address stays: the setting has it, or it is of a kind the
	// daemon leaves alone (an IPv6 link-local or autoconfigured one) on an
	// interface that stays enabled.
	SessionKept = "kept"
	// The local address goes: it is on an interface the daemon manages,
	// which is disabled or does not have it.
	SessionRemoved = "removed"
	// The address, or the route to the peer, is on a device the daemon does
	// not manage, and so is left as it is.
	SessionUnmanaged = "unmanaged"
	// The peer is in the network of an address the managed interfaces keep.
	SessionOnlink = "onlink"
	// The peer is covered by a route that stays: one of the setting's, or
	// one learned from a router advertisement on a managed interface.
	SessionRouted = "routed"
	// Nothing would route back to the peer.
	SessionUnrouted = "unrouted"
	// What the host has could not be read, or the local address is not on it.
	SessionUnknown = "unknown"
)

// Session says what a daemon started with s would do to a connection from
// peer to this host's local address: whether local stays — and on which
// device it is now, "" when it is on none — and whether there is still a
// route back to peer. It follows what the converge does: on a managed
// interface every address and route the setting does not have goes, but for
// the kernel's own — IPv6 link-local and autoconfigured addresses, connected
// routes, routes from router advertisements — and nothing on any other device
// is touched.
func Session(p *config.Params, s *config.Setting, nl platform.Linker, local, peer netip.Addr) (device, localState, peerState string) {
	local, peer = local.Unmap().WithZone(""), peer.Unmap().WithZone("")
	links, lerr := nl.LinkList()
	addrs, aerr := nl.AddrDump()
	routes, rerr := nl.RouteList()
	if lerr != nil || aerr != nil {
		return "", SessionUnknown, SessionUnknown
	}
	pl := newPlan(p, s)
	nameOf := map[int]string{}
	for _, l := range links {
		nameOf[l.Index] = l.Name
	}
	// memberAt is the managed interface on the device of an ifindex, or nil.
	memberAt := func(index int) *member {
		name, ok := pl.byDevice[nameOf[index]]
		if !ok {
			return nil
		}
		return pl.members[name]
	}

	localState = SessionUnknown
	for _, a := range addrs {
		if a.Prefix.Addr().Unmap() == local {
			device, localState = nameOf[a.LinkIndex], localAfter(memberAt(a.LinkIndex), a, local)
			break
		}
	}

	if rerr != nil || !peer.IsValid() {
		return device, localState, SessionUnknown
	}
	return device, localState, peerAfter(pl, s, addrs, routes, memberAt, peer)
}

// localAfter is Session's answer for local, address a on the device of m.
func localAfter(m *member, a platform.Addr, local netip.Addr) string {
	switch {
	case m == nil:
		return SessionUnmanaged
	case !m.want.On():
		return SessionRemoved
	case wants(m, local) || !managedAddr(a):
		return SessionKept
	}
	return SessionRemoved
}

// wants reports whether m's setting has address a, whatever the prefix
// length.
func wants(m *member, a netip.Addr) bool {
	for _, ip := range m.want.IPs {
		if pfx, err := netip.ParsePrefix(ip); err == nil && pfx.Addr().Unmap() == a {
			return true
		}
	}
	return false
}

// peerAfter is Session's answer for peer.
func peerAfter(pl *plan, s *config.Setting, addrs []platform.Addr, routes []platform.Route,
	memberAt func(int) *member, peer netip.Addr) string {
	// The route the host takes to peer now: when it is on a device the
	// daemon does not manage, it stays.
	var best *platform.Route
	for i, r := range routes {
		if r.Dst.Addr().Is4() != peer.Is4() || !r.Dst.Contains(peer) {
			continue
		}
		if best == nil || r.Dst.Bits() > best.Dst.Bits() || r.Dst.Bits() == best.Dst.Bits() && r.Metric() < best.Metric() {
			best = &routes[i]
		}
	}
	if best != nil && memberAt(best.LinkIndex) == nil {
		return SessionUnmanaged
	}

	// The networks of the addresses the enabled managed interfaces have after
	// the start: the setting's, and the kernel's own they keep.
	for _, m := range pl.members {
		if !m.want.On() {
			continue
		}
		for _, ip := range m.want.IPs {
			if pfx, err := netip.ParsePrefix(ip); err == nil && pfx.Masked().Contains(peer) {
				return SessionOnlink
			}
		}
	}
	for _, a := range addrs {
		if m := memberAt(a.LinkIndex); m != nil && m.want.On() && !managedAddr(a) && a.Prefix.Masked().Contains(peer) {
			return SessionOnlink
		}
	}
	// The setting's routes on enabled interfaces, and the routes from router
	// advertisements the managed interfaces keep.
	for _, r := range s.Route {
		m, ok := pl.members[r.Interface]
		if !ok || !m.want.On() {
			continue
		}
		if dst, err := netip.ParsePrefix(r.Destination); err == nil && dst.Addr().Is4() == peer.Is4() && dst.Contains(peer) {
			return SessionRouted
		}
	}
	for _, r := range routes {
		if m := memberAt(r.LinkIndex); m != nil && m.want.On() && r.Protocol == unix.RTPROT_RA &&
			r.Dst.Addr().Is4() == peer.Is4() && r.Dst.Contains(peer) {
			return SessionRouted
		}
	}
	// A less specific route on a device the daemon does not manage.
	for _, r := range routes {
		if memberAt(r.LinkIndex) == nil && r.Dst.Addr().Is4() == peer.Is4() && r.Dst.Contains(peer) {
			return SessionUnmanaged
		}
	}
	return SessionUnrouted
}
