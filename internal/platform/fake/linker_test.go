package fake

import (
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"

	"systemcore/internal/platform"
)

// TestLinkerFollowsKernelMTURules pins the fake to what the kernel does with
// VLAN and bridge MTUs (measured on 5.15 and 6.1).
func TestLinkerFollowsKernelMTURules(t *testing.T) {
	f := &Linker{}
	eth := f.AddLink("eth0")
	if err := f.LinkAddVlan("eth0.5", eth.Index, 5); err != nil {
		t.Fatal(err)
	}
	vlan, _ := f.LinkByName("eth0.5")
	if vlan.MTU != 1500 || vlan.Kind != "vlan" || vlan.ParentIndex != eth.Index || vlan.VlanID != 5 {
		t.Fatalf("new vlan = %+v", vlan)
	}
	// A VLAN cannot go above its parent.
	if err := f.LinkSetMTU(vlan.Index, 9000); !errors.Is(err, unix.ERANGE) {
		t.Errorf("vlan above parent: %v, want ERANGE", err)
	}
	// Raising the parent leaves the VLAN; lowering it below pulls the VLAN
	// down, and raising it again does not bring the VLAN back up.
	_ = f.LinkSetMTU(eth.Index, 9000)
	if v, _ := f.LinkByName("eth0.5"); v.MTU != 1500 {
		t.Errorf("vlan after parent raised = %d, want 1500", v.MTU)
	}
	_ = f.LinkSetMTU(eth.Index, 1400)
	_ = f.LinkSetMTU(eth.Index, 9000)
	if v, _ := f.LinkByName("eth0.5"); v.MTU != 1400 {
		t.Errorf("vlan after parent lowered and raised = %d, want 1400", v.MTU)
	}

	// A bridge follows its smallest port until its own MTU is set.
	if err := f.LinkAddBridge("br0", nil); err != nil {
		t.Fatal(err)
	}
	br, _ := f.LinkByName("br0")
	p1, p2 := f.AddLink("p1"), f.AddLink("p2")
	_ = f.LinkSetMTU(p1.Index, 9000)
	_ = f.LinkSetMTU(p2.Index, 9000)
	_ = f.LinkSetMaster(p1.Index, br.Index)
	_ = f.LinkSetMaster(p2.Index, br.Index)
	if b, _ := f.LinkByName("br0"); b.MTU != 9000 {
		t.Errorf("bridge with two 9000 ports = %d, want 9000", b.MTU)
	}
	_ = f.LinkSetMTU(p2.Index, 2000)
	if b, _ := f.LinkByName("br0"); b.MTU != 2000 {
		t.Errorf("bridge after a port went to 2000 = %d, want 2000", b.MTU)
	}
	_ = f.LinkSetMTU(br.Index, 1500)
	_ = f.LinkSetMTU(p2.Index, 9000)
	if b, _ := f.LinkByName("br0"); b.MTU != 1500 {
		t.Errorf("bridge set by hand then a port raised = %d, want it to stay 1500", b.MTU)
	}

	// Deleting a parent takes its VLANs; deleting a bridge releases its ports.
	_ = f.LinkDel(eth.Index)
	if _, err := f.LinkByName("eth0.5"); err == nil {
		t.Error("vlan outlived its parent")
	}
	_ = f.LinkDel(br.Index)
	if p, _ := f.LinkByName("p1"); p.MasterIndex != 0 {
		t.Errorf("port of a deleted bridge has master %d", p.MasterIndex)
	}
}

// TestLinkerFollowsKernelConfRules pins the fake's /proc/sys/net to what the
// kernel does (measured on 5.15): a new device starts from default, a change
// to all reaches every device only for the parameters the kernel pushes
// down, and disable_ipv6 and keep_addr_on_down act on the addresses.
func TestLinkerFollowsKernelConfRules(t *testing.T) {
	f := &Linker{}
	eth := f.AddLink("eth0")
	if got := f.Conf(platform.IPv6AcceptRA, "eth0"); got != 1 {
		t.Errorf("accept_ra of a new device = %d, want the kernel's 1", got)
	}
	_ = f.ConfSet(platform.IPv4RPFilter, platform.ConfDefault, 2)
	f.AddLink("eth1")
	if f.Conf(platform.IPv4RPFilter, "eth0") != 0 || f.Conf(platform.IPv4RPFilter, "eth1") != 2 {
		t.Errorf("rp_filter eth0 %d, eth1 %d; want 0 and the default 2",
			f.Conf(platform.IPv4RPFilter, "eth0"), f.Conf(platform.IPv4RPFilter, "eth1"))
	}
	_ = f.ConfSet(platform.IPv4RPFilter, platform.ConfAll, 1)
	_ = f.ConfSet(platform.IPv4Forwarding, platform.ConfAll, 1)
	if f.Conf(platform.IPv4RPFilter, "eth0") != 0 || f.Conf(platform.IPv4Forwarding, "eth0") != 1 ||
		f.Conf(platform.IPv4Forwarding, platform.ConfDefault) != 1 {
		t.Error("all: rp_filter stays on the device, forwarding is pushed down")
	}

	_ = f.LinkSetUp(eth.Index)
	_ = f.AddrAdd(eth.Index, netip.MustParsePrefix("10.0.0.1/24"))
	_ = f.AddrAdd(eth.Index, netip.MustParsePrefix("fd00::1/64"))
	_ = f.ConfSet(platform.IPv6KeepAddrOnDown, platform.ConfAll, 1)
	_ = f.LinkSetDown(eth.Index)
	if addrs, _ := f.AddrList(eth.Index); len(addrs) != 2 {
		t.Errorf("keep_addr_on_down on all: addresses after down %v", addrs)
	}
	_ = f.ConfSet(platform.IPv6Disable, "eth0", 1)
	if addrs, _ := f.AddrList(eth.Index); len(addrs) != 1 || addrs[0].Prefix.Addr().Is6() {
		t.Errorf("disable_ipv6: addresses %v, want the v4 one only", addrs)
	}
	if err := f.AddrAdd(eth.Index, netip.MustParsePrefix("fd00::2/64")); !errors.Is(err, unix.EACCES) {
		t.Errorf("v6 address with IPv6 off: %v, want EACCES", err)
	}

	f.DropIPv6("eth1")
	if _, err := f.ConfGet(platform.IPv6AcceptRA, "eth1"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ipv6 parameter of a device without IPv6: %v", err)
	}
	if _, err := f.ConfGet(platform.IPv4RPFilter, "eth9"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a device that is not there: %v", err)
	}
	f.RemoveLink("eth0")
	f.AddLink("eth0")
	if f.Conf(platform.IPv6Disable, "eth0") != 0 {
		t.Error("a device created again kept the old one's values")
	}

	f.Fail = map[string]error{"sysctl ipv6/conf/eth0/accept_ra": unix.EPERM}
	if err := f.ConfSet(platform.IPv6AcceptRA, "eth0", 2); !errors.Is(err, unix.EPERM) {
		t.Errorf("Fail by file: %v", err)
	}
	if err := f.ConfSet(platform.IPv6AcceptRA, "eth1", 2); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Fail by file failed another device: %v", err)
	}
}

// TestLinkerFollowsKernelMACRules pins the fake to what the kernel does with
// bridge addresses (the netns test TestBridgeMAC in platform).
func TestLinkerFollowsKernelMACRules(t *testing.T) {
	f := &Linker{}
	p1, p2 := f.AddLink("p1"), f.AddLink("p2")
	if p1.MAC == "" || p1.PermMAC != p1.MAC || p1.MAC == p2.MAC {
		t.Fatalf("links %+v %+v", p1, p2)
	}
	if err := f.LinkAddBridge("br0", nil); err != nil {
		t.Fatal(err)
	}
	br, _ := f.LinkByName("br0")
	if br.PermMAC != "" {
		t.Errorf("a bridge with a permanent address: %+v", br)
	}
	_ = f.LinkSetMaster(p2.Index, br.Index)
	_ = f.LinkSetMaster(p1.Index, br.Index)
	if b, _ := f.LinkByName("br0"); b.MAC != p1.MAC {
		t.Errorf("a bridge created without an address has %q, want its smallest port's %q", b.MAC, p1.MAC)
	}
	if err := f.LinkSetMAC(br.Index, mustMAC(t, "02:00:00:00:00:01")); err != nil {
		t.Fatal(err)
	}
	_ = f.LinkSetMaster(p1.Index, 0)
	if b, _ := f.LinkByName("br0"); b.MAC != "02:00:00:00:00:01" {
		t.Errorf("a bridge given an address has %q after a port left", b.MAC)
	}
	if err := f.LinkAddBridge("br1", mustMAC(t, "02:00:00:00:00:02")); err != nil {
		t.Fatal(err)
	}
	b1, _ := f.LinkByName("br1")
	_ = f.LinkSetMaster(p1.Index, b1.Index)
	if b, _ := f.LinkByName("br1"); b.MAC != "02:00:00:00:00:02" {
		t.Errorf("a bridge created with an address has %q after a port went in", b.MAC)
	}
	if err := f.LinkSetMAC(br.Index, mustMAC(t, "01:00:5e:00:00:01")); !errors.Is(err, unix.EADDRNOTAVAIL) {
		t.Errorf("a multicast address: %v", err)
	}
	if err := f.LinkAddBridge("br2", mustMAC(t, "00:00:00:00:00:00")); !errors.Is(err, unix.EADDRNOTAVAIL) {
		t.Errorf("an all-zero address: %v", err)
	}
	if v := func() string { _ = f.LinkAddVlan("p2.5", p2.Index, 5); l, _ := f.LinkByName("p2.5"); return l.MAC }(); v != p2.MAC {
		t.Errorf("a vlan has %q, not its parent's %q", v, p2.MAC)
	}
}

func mustMAC(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	mac, err := net.ParseMAC(s)
	if err != nil {
		t.Fatal(err)
	}
	return mac
}
