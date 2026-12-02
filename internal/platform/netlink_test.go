package platform

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// inNetns runs fn on a thread moved into a fresh network namespace, with a
// Netlink opened there. Nothing it does can reach the host's own interfaces:
// sockets keep the namespace they were created in, and the thread is thrown
// away afterwards rather than returned to the scheduler.
func inNetns(t *testing.T, fn func(n *Netlink)) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a network namespace")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // never unlocked: the thread dies with this goroutine
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			t.Errorf("unshare: %v", err)
			return
		}
		n, err := NewNetlink()
		if err != nil {
			t.Errorf("NewNetlink: %v", err)
			return
		}
		defer n.Close()
		fn(n)
	}()
	<-done
}

// addDummy creates a dummy link. Only tests need to create links, so the
// IFLA_LINKINFO encoding lives here.
func addDummy(t *testing.T, n *Netlink, name string) Link {
	t.Helper()
	data, err := encodeAttrs(ifinfomsg(0, 0, 0), func(ae *netlink.AttributeEncoder) {
		ae.String(unix.IFLA_IFNAME, name)
		ae.Nested(unix.IFLA_LINKINFO, func(nae *netlink.AttributeEncoder) error {
			nae.String(unix.IFLA_INFO_KIND, "dummy")
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.execute(unix.RTM_NEWLINK, netlink.Acknowledge|netlink.Create|netlink.Excl, data); err != nil {
		t.Fatalf("create dummy %s: %v", name, err)
	}
	l, err := n.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// addBridge creates a bridge, and setMaster moves a link into one (or out,
// with master 0). Like addDummy, they exist for tests only.
func addBridge(t *testing.T, n *Netlink, name string) Link {
	t.Helper()
	data, err := encodeAttrs(ifinfomsg(0, 0, 0), func(ae *netlink.AttributeEncoder) {
		ae.String(unix.IFLA_IFNAME, name)
		ae.Nested(unix.IFLA_LINKINFO, func(nae *netlink.AttributeEncoder) error {
			nae.String(unix.IFLA_INFO_KIND, "bridge")
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.execute(unix.RTM_NEWLINK, netlink.Acknowledge|netlink.Create|netlink.Excl, data); err != nil {
		t.Skipf("create bridge %s: %v", name, err)
	}
	l, err := n.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func setMaster(t *testing.T, n *Netlink, index, master int) {
	t.Helper()
	data, err := encodeAttrs(ifinfomsg(index, 0, 0), func(ae *netlink.AttributeEncoder) {
		ae.Uint32(unix.IFLA_MASTER, uint32(master))
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.execute(unix.RTM_NEWLINK, netlink.Acknowledge, data); err != nil {
		t.Fatalf("set master of link %d to %d: %v", index, master, err)
	}
}

func delLink(t *testing.T, n *Netlink, index int) {
	t.Helper()
	if _, err := n.execute(unix.RTM_DELLINK, netlink.Acknowledge, ifinfomsg(index, 0, 0)); err != nil {
		t.Fatalf("delete link %d: %v", index, err)
	}
}

func TestLinkByName(t *testing.T) {
	inNetns(t, func(n *Netlink) {
		if _, err := n.LinkByName("nope0"); !errors.Is(err, ErrLinkNotFound) {
			t.Errorf("missing link: got %v, want ErrLinkNotFound", err)
		}
		d := addDummy(t, n, "sct0")
		if d.Name != "sct0" || d.Index == 0 || d.AdminUp() {
			t.Errorf("new dummy = %+v, want named, indexed, down", d)
		}
		if err := n.LinkSetUp(d.Index); err != nil {
			t.Fatal(err)
		}
		if err := n.LinkSetMTU(d.Index, 1400); err != nil {
			t.Fatal(err)
		}
		d, _ = n.LinkByName("sct0")
		if !d.AdminUp() || !d.Carrier() || d.MTU != 1400 {
			t.Errorf("after up + mtu: %+v (admin %v carrier %v)", d, d.AdminUp(), d.Carrier())
		}
	})
}

func TestAddresses(t *testing.T) {
	inNetns(t, func(n *Netlink) {
		d := addDummy(t, n, "sct0")
		if err := n.LinkSetUp(d.Index); err != nil {
			t.Fatal(err)
		}
		want := []netip.Prefix{
			netip.MustParsePrefix("192.168.80.135/24"), // host bits kept (INV-11)
			netip.MustParsePrefix("2001:db8::5/64"),
		}
		for _, p := range want {
			if err := n.AddrAdd(d.Index, p); err != nil {
				t.Fatal(err)
			}
		}
		got := globalPrefixes(t, n, d.Index)
		if !slices.Equal(got, want) {
			t.Errorf("addresses = %v, want %v", got, want)
		}
		addrs, _ := n.AddrList(d.Index)
		for _, a := range addrs {
			if a.Prefix == want[0] && !a.Permanent() {
				t.Errorf("%s is not permanent: flags %#x", a.Prefix, a.Flags)
			}
		}
		if err := n.AddrDel(Addr{LinkIndex: d.Index, Prefix: want[0]}); err != nil {
			t.Fatal(err)
		}
		if got := globalPrefixes(t, n, d.Index); !slices.Equal(got, want[1:]) {
			t.Errorf("after delete = %v, want %v", got, want[1:])
		}
	})
}

// globalPrefixes leaves out the link-local v6 address the kernel adds.
func globalPrefixes(t *testing.T, n *Netlink, index int) []netip.Prefix {
	t.Helper()
	addrs, err := n.AddrList(index)
	if err != nil {
		t.Fatal(err)
	}
	var out []netip.Prefix
	for _, a := range addrs {
		if a.Scope == unix.RT_SCOPE_UNIVERSE {
			out = append(out, a.Prefix)
		}
	}
	return out
}

func TestRoutes(t *testing.T) {
	inNetns(t, func(n *Netlink) {
		d := addDummy(t, n, "sct0")
		if err := n.LinkSetUp(d.Index); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{"10.9.0.1/24", "2001:db8::1/64"} {
			if err := n.AddrAdd(d.Index, netip.MustParsePrefix(p)); err != nil {
				t.Fatal(err)
			}
		}
		added := []Route{
			{LinkIndex: d.Index, Dst: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("10.9.0.254")},
			{LinkIndex: d.Index, Dst: netip.MustParsePrefix("172.16.0.0/12"), Gateway: netip.MustParseAddr("10.9.0.253")},
			{LinkIndex: d.Index, Dst: netip.MustParsePrefix("2001:db8:1::/48"), Gateway: netip.MustParseAddr("2001:db8::fe")},
		}
		for _, r := range added {
			if err := n.RouteAdd(r); err != nil {
				t.Fatal(err)
			}
		}
		routes, err := n.RouteList()
		if err != nil {
			t.Fatal(err)
		}
		find := func(r Route) (Route, bool) {
			for _, have := range routes {
				if have.LinkIndex == r.LinkIndex && have.Dst == r.Dst && have.Gateway == r.Gateway {
					return have, true
				}
			}
			return Route{}, false
		}
		for _, r := range added {
			have, ok := find(r)
			if !ok {
				t.Errorf("route %s via %s missing from %+v", r.Dst, r.Gateway, routes)
				continue
			}
			if have.Protocol != unix.RTPROT_BOOT {
				t.Errorf("%s: protocol %d, want boot", r.Dst, have.Protocol)
			}
		}
		// The connected route is the kernel's, and says so.
		connected, ok := find(Route{LinkIndex: d.Index, Dst: netip.MustParsePrefix("10.9.0.0/24")})
		if !ok || connected.Protocol != unix.RTPROT_KERNEL {
			t.Errorf("connected route = %+v, %v; want protocol kernel", connected, ok)
		}

		del, _ := find(added[1])
		if err := n.RouteDel(del); err != nil {
			t.Fatal(err)
		}
		if routes, err = n.RouteList(); err != nil {
			t.Fatal(err)
		}
		if _, ok := find(added[1]); ok {
			t.Error("deleted route is still listed")
		}
		if _, ok := find(added[0]); !ok {
			t.Error("default route went with the deleted one")
		}
	})
}

func TestWatchLinks(t *testing.T) {
	inNetns(t, func(n *Netlink) {
		ctx, cancel := context.WithCancel(context.Background())
		events, err := n.WatchLinks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		next := func() LinkEvent {
			select {
			case ev := <-events:
				return ev
			case <-time.After(5 * time.Second):
				t.Fatal("no link event")
				return LinkEvent{}
			}
		}
		if ev := next(); !ev.Resync {
			t.Errorf("first event = %+v, want a resync", ev)
		}
		d := addDummy(t, n, "sct0")
		if err := n.LinkSetUp(d.Index); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			ev := next()
			if ev.Link.Name == "sct0" && ev.Link.AdminUp() {
				break
			}
		}
		cancel()
		for range events { // the channel closes once the watch has stopped
		}
	})
}

// TestWatchLinksIgnoresBridgePortRemoval checks that only a device that is
// really gone is reported deleted. Leaving a bridge also sends RTM_DELLINK,
// and taking that for a deletion would make a converge out of nothing.
func TestWatchLinksIgnoresBridgePortRemoval(t *testing.T) {
	inNetns(t, func(n *Netlink) {
		br := addBridge(t, n, "sctbr0")
		d := addDummy(t, n, "sct0")
		setMaster(t, n, d.Index, br.Index)

		ctx, cancel := context.WithCancel(context.Background())
		events, err := n.WatchLinks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			cancel()
			for range events {
			}
		}()
		<-events // resync

		setMaster(t, n, d.Index, 0)
		quiet := time.After(300 * time.Millisecond)
	drain:
		for {
			select {
			case ev := <-events:
				if ev.Deleted {
					t.Errorf("leaving the bridge reported %q deleted", ev.Link.Name)
				}
			case <-quiet:
				break drain
			}
		}

		delLink(t, n, d.Index)
		timeout := time.After(5 * time.Second)
		for {
			select {
			case ev := <-events:
				if ev.Deleted && ev.Link.Name == "sct0" {
					return
				}
			case <-timeout:
				t.Fatal("no deletion event for sct0")
			}
		}
	})
}

// TestVlansAndBridges covers the topology calls against the kernel, including
// the MTU rules netctl relies on: a VLAN starts at its parent's MTU and cannot
// be raised above it, and it goes when its parent does.
func TestVlansAndBridges(t *testing.T) {
	inNetns(t, func(n *Netlink) {
		parent := addDummy(t, n, "sct0")
		if err := n.LinkAddVlan("sct0.100", parent.Index, 100); err != nil {
			t.Fatal(err)
		}
		v, err := n.LinkByName("sct0.100")
		if err != nil {
			t.Fatal(err)
		}
		if v.Kind != "vlan" || v.ParentIndex != parent.Index || v.VlanID != 100 || v.MTU != parent.MTU || v.AdminUp() {
			t.Errorf("new vlan = %+v, want vlan 100 on %d at mtu %d, down", v, parent.Index, parent.MTU)
		}
		if err := n.LinkAddVlan("sct0.100", parent.Index, 101); !errors.Is(err, unix.EEXIST) {
			t.Errorf("a taken name: %v, want EEXIST", err)
		}
		if err := n.LinkSetMTU(v.Index, parent.MTU+1); !errors.Is(err, unix.ERANGE) {
			t.Errorf("vlan above its parent: %v, want ERANGE", err)
		}

		if err := n.LinkAddBridge("scbr0", nil); err != nil {
			t.Fatal(err)
		}
		br, err := n.LinkByName("scbr0")
		if err != nil {
			t.Fatal(err)
		}
		if br.Kind != "bridge" || br.Physical() {
			t.Errorf("new bridge = %+v", br)
		}
		port := addDummy(t, n, "sct1")
		if err := n.LinkSetMaster(port.Index, br.Index); err != nil {
			t.Fatal(err)
		}
		if port, _ = n.LinkByName("sct1"); port.MasterIndex != br.Index {
			t.Errorf("port master = %d, want %d", port.MasterIndex, br.Index)
		}
		if err := n.LinkSetMaster(port.Index, 0); err != nil {
			t.Fatal(err)
		}
		if port, _ = n.LinkByName("sct1"); port.MasterIndex != 0 {
			t.Errorf("released port master = %d, want 0", port.MasterIndex)
		}

		links, err := n.LinkList()
		if err != nil {
			t.Fatal(err)
		}
		kinds := map[string]string{}
		for _, l := range links {
			kinds[l.Name] = l.Kind
			if l.Name == "lo" && (!l.Loopback() || l.Physical()) {
				t.Errorf("lo = %+v, want the loopback", l)
			}
		}
		for name, want := range map[string]string{"lo": "", "sct0": "dummy", "sct0.100": "vlan", "scbr0": "bridge", "sct1": "dummy"} {
			if got, ok := kinds[name]; !ok || got != want {
				t.Errorf("LinkList: %s kind %q (listed %v), want %q", name, got, ok, want)
			}
		}

		if err := n.LinkDel(parent.Index); err != nil {
			t.Fatal(err)
		}
		if _, err := n.LinkByName("sct0.100"); !errors.Is(err, ErrLinkNotFound) {
			t.Errorf("vlan after its parent was deleted: %v, want gone", err)
		}
	})
}

// TestRouteMetrics pins what netctl's route identity rests on: routes to one
// destination coexist when their metrics differ and are refused when they do
// not, and an IPv6 route added without a metric is stored at 1024.
func TestRouteMetrics(t *testing.T) {
	inNetns(t, func(n *Netlink) {
		d := addDummy(t, n, "sct0")
		if err := n.LinkSetUp(d.Index); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{"10.9.0.1/24", "2001:db8::1/64"} {
			if err := n.AddrAdd(d.Index, netip.MustParsePrefix(p)); err != nil {
				t.Fatal(err)
			}
		}
		def := netip.MustParsePrefix("0.0.0.0/0")
		main := Route{LinkIndex: d.Index, Dst: def, Gateway: netip.MustParseAddr("10.9.0.254"), Priority: 10}
		backup := Route{LinkIndex: d.Index, Dst: def, Gateway: netip.MustParseAddr("10.9.0.253"), Priority: 20}
		for _, r := range []Route{main, backup} {
			if err := n.RouteAdd(r); err != nil {
				t.Fatal(err)
			}
		}
		clash := Route{LinkIndex: d.Index, Dst: def, Gateway: netip.MustParseAddr("10.9.0.252"), Priority: 20}
		if err := n.RouteAdd(clash); !errors.Is(err, unix.EEXIST) {
			t.Errorf("a second route at metric 20: %v, want EEXIST", err)
		}
		v6 := Route{LinkIndex: d.Index, Dst: netip.MustParsePrefix("2001:db8:1::/48"), Gateway: netip.MustParseAddr("2001:db8::fe")}
		if err := n.RouteAdd(v6); err != nil {
			t.Fatal(err)
		}
		routes, err := n.RouteList()
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]uint32{}
		for _, r := range routes {
			if r.LinkIndex == d.Index && r.Protocol == unix.RTPROT_BOOT {
				got[r.Dst.String()+" via "+r.Gateway.String()] = r.Priority
			}
		}
		want := map[string]uint32{"0.0.0.0/0 via 10.9.0.254": 10, "0.0.0.0/0 via 10.9.0.253": 20, "2001:db8:1::/48 via 2001:db8::fe": 1024}
		if !maps.Equal(got, want) {
			t.Errorf("routes = %v, want %v", got, want)
		}
		if v6.Metric() != 1024 {
			t.Errorf("Metric() of an IPv6 route without one = %d, want 1024", v6.Metric())
		}
		// A delete names the metric, so the backup goes and the main stays.
		if err := n.RouteDel(backup); err != nil {
			t.Fatal(err)
		}
		routes, _ = n.RouteList()
		if !slices.ContainsFunc(routes, func(r Route) bool { return r.Priority == 10 && r.Dst == def }) ||
			slices.ContainsFunc(routes, func(r Route) bool { return r.Priority == 20 && r.Dst == def }) {
			t.Errorf("after deleting the backup: %+v", routes)
		}
	})
}

// TestLinkSetDown: down clears IFF_UP and the kernel takes the link's routes
// with it, which is what netctl's disabled interfaces rely on.
func TestLinkSetDown(t *testing.T) {
	inNetns(t, func(n *Netlink) {
		d := addDummy(t, n, "sct0")
		if err := n.LinkSetUp(d.Index); err != nil {
			t.Fatal(err)
		}
		if err := n.AddrAdd(d.Index, netip.MustParsePrefix("10.9.0.1/24")); err != nil {
			t.Fatal(err)
		}
		if err := n.RouteAdd(Route{LinkIndex: d.Index, Dst: netip.MustParsePrefix("172.16.0.0/12"), Gateway: netip.MustParseAddr("10.9.0.254")}); err != nil {
			t.Fatal(err)
		}
		if err := n.LinkSetDown(d.Index); err != nil {
			t.Fatal(err)
		}
		if d, _ = n.LinkByName("sct0"); d.AdminUp() {
			t.Error("still up after LinkSetDown")
		}
		routes, _ := n.RouteList()
		if slices.ContainsFunc(routes, func(r Route) bool { return r.LinkIndex == d.Index && r.Protocol == unix.RTPROT_BOOT }) {
			t.Errorf("a route survived the link going down: %+v", routes)
		}
	})
}

// TestDeletingWhatIsNotThere pins the errnos netctl takes as "already gone":
// an IPv6 address the link took with it when it went down, and a route that
// is no longer there.
func TestDeletingWhatIsNotThere(t *testing.T) {
	inNetns(t, func(n *Netlink) {
		d := addDummy(t, n, "sct0")
		if err := n.LinkSetUp(d.Index); err != nil {
			t.Fatal(err)
		}
		v6 := netip.MustParsePrefix("fd17:9::1/64")
		if err := n.AddrAdd(d.Index, v6); err != nil {
			t.Fatal(err)
		}
		if err := n.LinkSetDown(d.Index); err != nil {
			t.Fatal(err)
		}
		if err := n.AddrDel(Addr{LinkIndex: d.Index, Prefix: v6}); !errors.Is(err, unix.EADDRNOTAVAIL) {
			t.Errorf("deleting the v6 address down took: %v, want EADDRNOTAVAIL", err)
		}
		for _, dst := range []string{"172.16.0.0/12", "fd18::/64"} {
			r := Route{LinkIndex: d.Index, Dst: netip.MustParsePrefix(dst)}
			if err := n.RouteDel(r); !errors.Is(err, unix.ESRCH) {
				t.Errorf("deleting route %s that is not there: %v, want ESRCH", dst, err)
			}
		}
	})
}

// addrAssignType reads /sys/class/net/<name>/addr_assign_type as the
// namespace of the calling thread sees it: a sysfs mounted in a mount
// namespace of the thread's own shows the devices of its network namespace.
// It reports false when that cannot be set up here.
func addrAssignType(t *testing.T, name string) (string, bool) {
	t.Helper()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		t.Logf("unshare a mount namespace: %v", err)
		return "", false
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Logf("make the mounts private: %v", err)
		return "", false
	}
	dir := t.TempDir()
	if err := unix.Mount("sysfs", dir, "sysfs", 0, ""); err != nil {
		t.Logf("mount sysfs: %v", err)
		return "", false
	}
	defer unix.Unmount(dir, unix.MNT_DETACH)
	b, err := os.ReadFile(filepath.Join(dir, "class/net", name, "addr_assign_type"))
	if err != nil {
		t.Logf("read addr_assign_type: %v", err)
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// TestBridgeMAC pins the kernel behaviour netctl rests on: a bridge created
// with an address keeps it as one set by hand (addr_assign_type 3, which
// udev leaves alone) whatever ports come and go, takes a new one while up
// without its ports changing, and refuses a multicast address.
func TestBridgeMAC(t *testing.T) {
	inNetns(t, func(n *Netlink) {
		mac := net.HardwareAddr{0x02, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e}
		if err := n.LinkAddBridge("scbr0", mac); err != nil {
			t.Skipf("create bridge: %v", err)
		}
		br, err := n.LinkByName("scbr0")
		if err != nil {
			t.Fatal(err)
		}
		if br.MAC != "02:1a:2b:3c:4d:5e" || br.PermMAC != "" {
			t.Errorf("new bridge mac %q perm %q, want 02:1a:2b:3c:4d:5e and none", br.MAC, br.PermMAC)
		}
		port := addDummy(t, n, "sct1")
		if port.MAC == "" || port.PermMAC != "" {
			t.Errorf("dummy mac %q perm %q, want one, and no permanent one", port.MAC, port.PermMAC)
		}
		if err := n.LinkSetMaster(port.Index, br.Index); err != nil {
			t.Fatal(err)
		}
		if err := n.LinkSetUp(br.Index); err != nil {
			t.Fatal(err)
		}
		if br, _ = n.LinkByName("scbr0"); br.MAC != "02:1a:2b:3c:4d:5e" {
			t.Errorf("bridge mac after a port went in: %q", br.MAC)
		}
		other := net.HardwareAddr{0x0a, 0x00, 0x00, 0x00, 0x00, 0x01}
		if err := n.LinkSetMAC(br.Index, other); err != nil {
			t.Fatalf("set the mac of a bridge that is up: %v", err)
		}
		br, _ = n.LinkByName("scbr0")
		p, _ := n.LinkByName("sct1")
		if br.MAC != "0a:00:00:00:00:01" || !br.AdminUp() || p.MasterIndex != br.Index || p.MAC != port.MAC {
			t.Errorf("after LinkSetMAC: bridge %+v, port %+v", br, p)
		}
		if err := n.LinkSetMaster(p.Index, 0); err != nil {
			t.Fatal(err)
		}
		if br, _ = n.LinkByName("scbr0"); br.MAC != "0a:00:00:00:00:01" {
			t.Errorf("bridge mac after its port left: %q", br.MAC)
		}
		if err := n.LinkSetMAC(br.Index, net.HardwareAddr{0x01, 0, 0x5e, 0, 0, 1}); !errors.Is(err, unix.EADDRNOTAVAIL) {
			t.Errorf("a multicast mac: %v, want EADDRNOTAVAIL", err)
		}
		if typ, ok := addrAssignType(t, "scbr0"); ok && typ != "3" {
			t.Errorf("addr_assign_type = %s, want 3 (set)", typ)
		}
	})
}

// TestParseLinkAddresses reads IFLA_ADDRESS and IFLA_PERM_ADDRESS, which no
// device in a fresh namespace has both of.
func TestParseLinkAddresses(t *testing.T) {
	data, err := encodeAttrs(ifinfomsg(7, 0, 0), func(ae *netlink.AttributeEncoder) {
		ae.String(unix.IFLA_IFNAME, "eth0")
		ae.Bytes(unix.IFLA_ADDRESS, []byte{0x02, 0xAB, 0, 0, 0, 1})
		ae.Bytes(unix.IFLA_PERM_ADDRESS, []byte{0x08, 0x35, 0x71, 0x34, 0xC7, 0xD5})
	})
	if err != nil {
		t.Fatal(err)
	}
	l, err := parseLink(data)
	if err != nil {
		t.Fatal(err)
	}
	if l.MAC != "02:ab:00:00:00:01" || l.PermMAC != "08:35:71:34:c7:d5" {
		t.Errorf("mac %q perm %q", l.MAC, l.PermMAC)
	}
}

// TestLinkStats: the counters a link dump carries are the device's, the ones
// /proc/net/dev shows.
func TestLinkStats(t *testing.T) {
	inNetns(t, func(n *Netlink) {
		d := addDummy(t, n, "sct0")
		// No IPv6, so nothing but what the test sends goes out on it.
		if err := n.ConfSet(IPv6Disable, "sct0", 1); err != nil {
			t.Fatal(err)
		}
		if err := n.LinkSetUp(d.Index); err != nil {
			t.Fatal(err)
		}
		if err := n.AddrAdd(d.Index, netip.MustParsePrefix("10.9.9.1/24")); err != nil {
			t.Fatal(err)
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		to := &unix.SockaddrInet4{Port: 9, Addr: [4]byte{10, 9, 9, 2}}
		for range 3 {
			if err := unix.Sendto(fd, make([]byte, 100), 0, to); err != nil {
				t.Fatal(err)
			}
		}
		l, err := n.LinkByName("sct0")
		if err != nil {
			t.Fatal(err)
		}
		// 100 bytes of payload, 8 of UDP, 20 of IPv4 and 14 of Ethernet.
		if l.Stats.TxPackets != 3 || l.Stats.TxBytes != 3*142 || l.Stats.RxPackets != 0 {
			t.Errorf("stats %+v", l.Stats)
		}
		links, err := n.LinkList()
		if err != nil {
			t.Fatal(err)
		}
		for _, other := range links {
			if other.Name == "sct0" && other.Stats != l.Stats {
				t.Errorf("dump %+v, get %+v", other.Stats, l.Stats)
			}
		}
	})
}
