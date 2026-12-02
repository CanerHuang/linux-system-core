package platform

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// ErrLinkNotFound is a device name the kernel does not know.
var ErrLinkNotFound = errors.New("no such network device")

// Link is the part of RTM_NEWLINK the daemon looks at.
type Link struct {
	Index int
	Name  string
	// Flags are the IFF_* bits of ifi_flags.
	Flags     uint32
	MTU       int
	OperState uint8
	// Kind is IFLA_INFO_KIND: "vlan", "bridge", "veth", "dummy" and so on.
	// A physical NIC has none.
	Kind string
	// ParentIndex is IFLA_LINK: a VLAN's parent, a veth's peer; 0 when
	// there is none.
	ParentIndex int
	// VlanID is the 802.1Q id of a VLAN, 0 for anything else.
	VlanID int
	// MasterIndex is IFLA_MASTER: the bridge this link is a port of, or 0.
	MasterIndex int
	// MAC is IFLA_ADDRESS, the link-layer address the device has now, in
	// lowercase hex separated by colons; empty for a device without one,
	// such as a tun.
	MAC string
	// PermMAC is IFLA_PERM_ADDRESS, the address the hardware came with, in
	// the same form. The kernel sends it only for a device that has one: a
	// NIC, not a bridge, a veth or a VLAN.
	PermMAC string
	// Stats are the device's counters from IFLA_STATS64, the ones
	// /proc/net/dev shows: since boot, or since the device was created.
	Stats LinkStats
}

// LinkStats is the first part of struct rtnl_link_stats64.
type LinkStats struct {
	RxPackets, TxPackets uint64
	RxBytes, TxBytes     uint64
	RxErrors, TxErrors   uint64
	RxDropped, TxDropped uint64
}

// parseStats64 reads the counters LinkStats has from the start of a struct
// rtnl_link_stats64; a shorter one leaves them zero.
func parseStats64(b []byte) LinkStats {
	if len(b) < 8*8 {
		return LinkStats{}
	}
	v := func(i int) uint64 { return ne.Uint64(b[i*8:]) }
	return LinkStats{
		RxPackets: v(0), TxPackets: v(1),
		RxBytes: v(2), TxBytes: v(3),
		RxErrors: v(4), TxErrors: v(5),
		RxDropped: v(6), TxDropped: v(7),
	}
}

// Loopback is IFF_LOOPBACK.
func (l Link) Loopback() bool { return l.Flags&unix.IFF_LOOPBACK != 0 }

// Physical reports a link that looks like a NIC: no kind, and not the
// loopback. Virtual devices — veth, dummy, tun, a VLAN, a bridge — all carry
// a kind.
func (l Link) Physical() bool { return l.Kind == "" && !l.Loopback() }

// DeviceKind names what the link is: "physical", "loopback", or its link
// kind.
func (l Link) DeviceKind() string {
	switch {
	case l.Kind != "":
		return l.Kind
	case l.Loopback():
		return "loopback"
	}
	return "physical"
}

// AdminUp is IFF_UP: the interface is administratively enabled.
func (l Link) AdminUp() bool { return l.Flags&unix.IFF_UP != 0 }

// Carrier is IFF_LOWER_UP: the physical layer reports a link. It is read
// rather than IFF_RUNNING because the latter also folds in dormancy, which
// is not what "is the cable in" means.
func (l Link) Carrier() bool { return l.Flags&unix.IFF_LOWER_UP != 0 }

// IF_OPER_* from linux/if.h (RFC 2863 operstate). x/sys does not export them.
const (
	ifOperUnknown uint8 = iota
	ifOperNotpresent
	ifOperDown
	ifOperLowerlayerdown
	ifOperTesting
	ifOperDormant
	ifOperUp
)

// OperStatus is RFC 2863 operstate as the kernel names it.
func (l Link) OperStatus() string {
	switch l.OperState {
	case ifOperNotpresent:
		return "notpresent"
	case ifOperDown:
		return "down"
	case ifOperLowerlayerdown:
		return "lowerlayerdown"
	case ifOperTesting:
		return "testing"
	case ifOperDormant:
		return "dormant"
	case ifOperUp:
		return "up"
	default:
		return "unknown"
	}
}

// Addr is one address on a link. Prefix keeps the host bits: 192.168.1.150/24
// is an address, not the network 192.168.1.0/24.
type Addr struct {
	LinkIndex int
	Prefix    netip.Prefix
	Scope     uint8
	// Flags are the IFA_F_* bits, taken from IFA_FLAGS when the kernel sends
	// it (the 8-bit ifa_flags cannot hold the newer ones).
	Flags uint32
}

// Permanent reports an address that was configured rather than learned:
// IPv6 autoconfiguration and DHCP-style addresses carry a lifetime and lack
// this flag.
func (a Addr) Permanent() bool { return a.Flags&unix.IFA_F_PERMANENT != 0 }

// Route is one unicast route. Dst is the zero-length prefix of its family for
// a default route.
type Route struct {
	LinkIndex int
	Dst       netip.Prefix
	// Gateway is the zero Addr for a directly connected route.
	Gateway  netip.Addr
	Table    uint32
	Protocol uint8
	Scope    uint8
	Type     uint8
	Priority uint32
}

// Metric is Priority as the kernel stores it: an IPv6 route added without one
// gets 1024, an IPv4 route 0.
func (r Route) Metric() uint32 {
	if r.Priority == 0 && r.Dst.Addr().Is6() {
		return 1024
	}
	return r.Priority
}

// LinkEvent is a change to some link. Resync means events were lost — the
// socket overflowed or had to be reopened — and the receiver must re-read
// every link it cares about instead of trusting what it has.
type LinkEvent struct {
	Resync  bool
	Deleted bool
	Link    Link
}

// Linker is the kernel network configuration netctl uses: netlink, and the
// per-device parameters under /proc/sys/net. The real one is Netlink; tests
// use an in-memory fake.
type Linker interface {
	LinkByName(name string) (Link, error)
	// LinkList returns every link in the namespace.
	LinkList() ([]Link, error)
	LinkSetUp(index int) error
	// LinkSetDown clears IFF_UP. The kernel then drops every route on the
	// link and, with keep_addr_on_down = 0, its IPv6 addresses.
	LinkSetDown(index int) error
	LinkSetMTU(index, mtu int) error
	// LinkAddVlan creates a VLAN, down, on the link parentIndex.
	LinkAddVlan(name string, parentIndex, id int) error
	// LinkAddBridge creates a bridge, down, with the kernel's defaults. A
	// mac is the bridge's address from the start, set in the same message,
	// so nothing — udev's MACAddressPolicy among others — changes it after;
	// nil leaves it to the kernel.
	LinkAddBridge(name string, mac net.HardwareAddr) error
	// LinkSetMAC sets a link's link-layer address. A bridge takes it while
	// up, and its ports stay as they are.
	LinkSetMAC(index int, mac net.HardwareAddr) error
	// LinkDel deletes a link. VLANs on it go with it, and a bridge's ports
	// are released.
	LinkDel(index int) error
	// LinkSetMaster makes index a port of masterIndex, or releases it from
	// its bridge when masterIndex is 0.
	LinkSetMaster(index, masterIndex int) error
	// AddrList returns the addresses of one link, both families.
	AddrList(index int) ([]Addr, error)
	// AddrDump returns every address on every link: one request, however
	// many links there are.
	AddrDump() ([]Addr, error)
	AddrAdd(index int, p netip.Prefix) error
	AddrDel(a Addr) error
	// RouteList returns the unicast routes of the main table, both families.
	RouteList() ([]Route, error)
	RouteAdd(r Route) error
	RouteDel(r Route) error
	// WatchLinks streams link changes until ctx ends, then closes the
	// channel. The first event is always a Resync.
	WatchLinks(ctx context.Context) (<-chan LinkEvent, error)

	// LinkSettings reads a device's speed, duplex, autonegotiation and
	// modes (ETHTOOL_GLINKSETTINGS); ErrLinkSettingsUnsupported when its
	// driver has none. SetLinkSettings writes settings LinkSettings read
	// and Adjust changed.
	LinkSettings(name string) (LinkSettings, error)
	SetLinkSettings(name string, ls LinkSettings) error

	// ConfGet and ConfSet read and write the per-device parameters under
	// /proc/sys/net of the same namespace. A device without the parameter
	// is fs.ErrNotExist; a value the kernel does not keep is ErrConfNotKept.
	ConfGet(p ConfParam, dev string) (int, error)
	ConfSet(p ConfParam, dev string, v int) error
}

// Netlink is the real Linker: rtnetlink messages encoded here and carried by
// github.com/mdlayher/netlink. The library is deliberately low level, so the
// three message headers below are written out by hand; they are fixed by the
// kernel ABI and have not changed in decades.
type Netlink struct {
	c *netlink.Conn
	// ioctl is a socket of the same namespace for SIOCETHTOOL; nwords is
	// the size of the kernel's link mode masks once it has said.
	ioctl  int
	nwords atomic.Int32
}

var _ Linker = (*Netlink)(nil)

// NewNetlink opens the request socket. One socket serves every request:
// Execute serializes request and reply, so concurrent callers are safe.
func NewNetlink() (*Netlink, error) {
	c, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return nil, fmt.Errorf("open rtnetlink: %w", err)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("open a socket for ethtool: %w", err)
	}
	return &Netlink{c: c, ioctl: fd}, nil
}

// Close releases the request sockets. Watches have their own sockets and end
// with their contexts.
func (n *Netlink) Close() error {
	unix.Close(n.ioctl)
	return n.c.Close()
}

func (n *Netlink) LinkSettings(name string) (LinkSettings, error) {
	ls, nwords, err := linkSettings(n.ioctl, name, int(n.nwords.Load()))
	if nwords > 0 {
		n.nwords.Store(int32(nwords))
	}
	return ls, err
}

func (n *Netlink) SetLinkSettings(name string, ls LinkSettings) error {
	return setLinkSettings(n.ioctl, name, ls)
}

const (
	ifinfomsgLen = 16
	ifaddrmsgLen = 8
	rtmsgLen     = 12
)

var ne = binary.NativeEndian

func ifinfomsg(index int, flags, change uint32) []byte {
	b := make([]byte, ifinfomsgLen)
	b[0] = unix.AF_UNSPEC
	ne.PutUint32(b[4:], uint32(index))
	ne.PutUint32(b[8:], flags)
	ne.PutUint32(b[12:], change)
	return b
}

func (n *Netlink) execute(typ uint16, flags netlink.HeaderFlags, data []byte) ([]netlink.Message, error) {
	return n.c.Execute(netlink.Message{
		Header: netlink.Header{Type: netlink.HeaderType(typ), Flags: netlink.Request | flags},
		Data:   data,
	})
}

func encodeAttrs(head []byte, fill func(ae *netlink.AttributeEncoder)) ([]byte, error) {
	ae := netlink.NewAttributeEncoder()
	fill(ae)
	attrs, err := ae.Encode()
	if err != nil {
		return nil, err
	}
	return append(head, attrs...), nil
}

// ---- links ----

func (n *Netlink) LinkByName(name string) (Link, error) {
	data, err := encodeAttrs(ifinfomsg(0, 0, 0), func(ae *netlink.AttributeEncoder) {
		ae.String(unix.IFLA_IFNAME, name)
	})
	if err != nil {
		return Link{}, err
	}
	msgs, err := n.execute(unix.RTM_GETLINK, 0, data)
	if errors.Is(err, unix.ENODEV) {
		return Link{}, fmt.Errorf("%s: %w", name, ErrLinkNotFound)
	}
	if err != nil {
		return Link{}, fmt.Errorf("get link %s: %w", name, err)
	}
	for _, m := range msgs {
		if m.Header.Type == unix.RTM_NEWLINK {
			return parseLink(m.Data)
		}
	}
	return Link{}, fmt.Errorf("get link %s: no RTM_NEWLINK in reply", name)
}

func (n *Netlink) LinkList() ([]Link, error) {
	msgs, err := n.execute(unix.RTM_GETLINK, netlink.Dump, ifinfomsg(0, 0, 0))
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	out := make([]Link, 0, len(msgs))
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWLINK {
			continue
		}
		l, err := parseLink(m.Data)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

func parseLink(b []byte) (Link, error) {
	if len(b) < ifinfomsgLen {
		return Link{}, fmt.Errorf("short ifinfomsg: %d bytes", len(b))
	}
	l := Link{
		Index: int(int32(ne.Uint32(b[4:]))),
		Flags: ne.Uint32(b[8:]),
		// A driver that never reports operstate leaves the attribute out;
		// that is "unknown", not "notpresent" (which is 1, not 0).
		OperState: ifOperUnknown,
	}
	ad, err := netlink.NewAttributeDecoder(b[ifinfomsgLen:])
	if err != nil {
		return Link{}, err
	}
	for ad.Next() {
		switch ad.Type() {
		case unix.IFLA_IFNAME:
			l.Name = ad.String()
		case unix.IFLA_MTU:
			l.MTU = int(ad.Uint32())
		case unix.IFLA_OPERSTATE:
			l.OperState = ad.Uint8()
		case unix.IFLA_LINK:
			l.ParentIndex = int(int32(ad.Uint32()))
		case unix.IFLA_MASTER:
			l.MasterIndex = int(ad.Uint32())
		case unix.IFLA_ADDRESS:
			l.MAC = net.HardwareAddr(ad.Bytes()).String()
		case unix.IFLA_PERM_ADDRESS:
			l.PermMAC = net.HardwareAddr(ad.Bytes()).String()
		case unix.IFLA_STATS64:
			l.Stats = parseStats64(ad.Bytes())
		case unix.IFLA_LINKINFO:
			ad.Nested(func(nad *netlink.AttributeDecoder) error {
				parseLinkInfo(nad, &l)
				return nil
			})
		}
	}
	return l, ad.Err()
}

func parseLinkInfo(ad *netlink.AttributeDecoder, l *Link) {
	for ad.Next() {
		switch ad.Type() {
		case unix.IFLA_INFO_KIND:
			l.Kind = ad.String()
		case unix.IFLA_INFO_DATA:
			// The data's layout depends on the kind, which the kernel sends
			// first; only a VLAN's is read.
			if l.Kind != "vlan" {
				continue
			}
			ad.Nested(func(nad *netlink.AttributeDecoder) error {
				for nad.Next() {
					if nad.Type() == unix.IFLA_VLAN_ID {
						l.VlanID = int(nad.Uint16())
					}
				}
				return nil
			})
		}
	}
}

func (n *Netlink) LinkSetUp(index int) error {
	_, err := n.execute(unix.RTM_NEWLINK, netlink.Acknowledge, ifinfomsg(index, unix.IFF_UP, unix.IFF_UP))
	if err != nil {
		return fmt.Errorf("set link %d up: %w", index, err)
	}
	return nil
}

func (n *Netlink) LinkSetDown(index int) error {
	_, err := n.execute(unix.RTM_NEWLINK, netlink.Acknowledge, ifinfomsg(index, 0, unix.IFF_UP))
	if err != nil {
		return fmt.Errorf("set link %d down: %w", index, err)
	}
	return nil
}

func (n *Netlink) LinkSetMTU(index, mtu int) error {
	data, err := encodeAttrs(ifinfomsg(index, 0, 0), func(ae *netlink.AttributeEncoder) {
		ae.Uint32(unix.IFLA_MTU, uint32(mtu))
	})
	if err != nil {
		return err
	}
	if _, err := n.execute(unix.RTM_NEWLINK, netlink.Acknowledge, data); err != nil {
		return fmt.Errorf("set link %d mtu %d: %w", index, mtu, err)
	}
	return nil
}

// LinkAddVlan and LinkAddBridge refuse a name that is taken (NLM_F_EXCL):
// the caller decides what to do with a device it did not create.
func (n *Netlink) LinkAddVlan(name string, parentIndex, id int) error {
	data, err := encodeAttrs(ifinfomsg(0, 0, 0), func(ae *netlink.AttributeEncoder) {
		ae.String(unix.IFLA_IFNAME, name)
		ae.Uint32(unix.IFLA_LINK, uint32(parentIndex))
		ae.Nested(unix.IFLA_LINKINFO, func(nae *netlink.AttributeEncoder) error {
			nae.String(unix.IFLA_INFO_KIND, "vlan")
			nae.Nested(unix.IFLA_INFO_DATA, func(dae *netlink.AttributeEncoder) error {
				dae.Uint16(unix.IFLA_VLAN_ID, uint16(id))
				return nil
			})
			return nil
		})
	})
	if err != nil {
		return err
	}
	if _, err := n.execute(unix.RTM_NEWLINK, netlink.Acknowledge|netlink.Create|netlink.Excl, data); err != nil {
		return fmt.Errorf("add vlan %s id %d on link %d: %w", name, id, parentIndex, err)
	}
	return nil
}

func (n *Netlink) LinkAddBridge(name string, mac net.HardwareAddr) error {
	data, err := encodeAttrs(ifinfomsg(0, 0, 0), func(ae *netlink.AttributeEncoder) {
		ae.String(unix.IFLA_IFNAME, name)
		if mac != nil {
			ae.Bytes(unix.IFLA_ADDRESS, mac)
		}
		ae.Nested(unix.IFLA_LINKINFO, func(nae *netlink.AttributeEncoder) error {
			nae.String(unix.IFLA_INFO_KIND, "bridge")
			return nil
		})
	})
	if err != nil {
		return err
	}
	if _, err := n.execute(unix.RTM_NEWLINK, netlink.Acknowledge|netlink.Create|netlink.Excl, data); err != nil {
		return fmt.Errorf("add bridge %s: %w", name, err)
	}
	return nil
}

func (n *Netlink) LinkSetMAC(index int, mac net.HardwareAddr) error {
	data, err := encodeAttrs(ifinfomsg(index, 0, 0), func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.IFLA_ADDRESS, mac)
	})
	if err != nil {
		return err
	}
	if _, err := n.execute(unix.RTM_NEWLINK, netlink.Acknowledge, data); err != nil {
		return fmt.Errorf("set link %d address %s: %w", index, mac, err)
	}
	return nil
}

func (n *Netlink) LinkDel(index int) error {
	if _, err := n.execute(unix.RTM_DELLINK, netlink.Acknowledge, ifinfomsg(index, 0, 0)); err != nil {
		return fmt.Errorf("delete link %d: %w", index, err)
	}
	return nil
}

func (n *Netlink) LinkSetMaster(index, masterIndex int) error {
	data, err := encodeAttrs(ifinfomsg(index, 0, 0), func(ae *netlink.AttributeEncoder) {
		ae.Uint32(unix.IFLA_MASTER, uint32(masterIndex))
	})
	if err != nil {
		return err
	}
	if _, err := n.execute(unix.RTM_NEWLINK, netlink.Acknowledge, data); err != nil {
		return fmt.Errorf("set master of link %d to %d: %w", index, masterIndex, err)
	}
	return nil
}

// ---- addresses ----

func family(a netip.Addr) uint8 {
	if a.Is4() {
		return unix.AF_INET
	}
	return unix.AF_INET6
}

func ifaddrmsg(p netip.Prefix, index int) []byte {
	b := make([]byte, ifaddrmsgLen)
	b[0] = family(p.Addr())
	b[1] = uint8(p.Bits())
	b[3] = unix.RT_SCOPE_UNIVERSE
	ne.PutUint32(b[4:], uint32(index))
	return b
}

func (n *Netlink) AddrList(index int) ([]Addr, error) {
	all, err := n.AddrDump()
	if err != nil {
		return nil, err
	}
	// The dump is not filtered by index without strict checking, which
	// older kernels lack; filtering here works everywhere.
	var out []Addr
	for _, a := range all {
		if a.LinkIndex == index {
			out = append(out, a)
		}
	}
	return out, nil
}

func (n *Netlink) AddrDump() ([]Addr, error) {
	head := make([]byte, ifaddrmsgLen)
	head[0] = unix.AF_UNSPEC
	msgs, err := n.execute(unix.RTM_GETADDR, netlink.Dump, head)
	if err != nil {
		return nil, fmt.Errorf("list addresses: %w", err)
	}
	var out []Addr
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWADDR {
			continue
		}
		a, err := parseAddr(m.Data)
		if err != nil {
			return nil, err
		}
		if a.Prefix.IsValid() {
			out = append(out, a)
		}
	}
	return out, nil
}

func parseAddr(b []byte) (Addr, error) {
	if len(b) < ifaddrmsgLen {
		return Addr{}, fmt.Errorf("short ifaddrmsg: %d bytes", len(b))
	}
	bits := int(b[1])
	a := Addr{Flags: uint32(b[2]), Scope: b[3], LinkIndex: int(ne.Uint32(b[4:]))}
	var address, local netip.Addr
	ad, err := netlink.NewAttributeDecoder(b[ifaddrmsgLen:])
	if err != nil {
		return Addr{}, err
	}
	for ad.Next() {
		switch ad.Type() {
		case unix.IFA_ADDRESS:
			address, _ = netip.AddrFromSlice(ad.Bytes())
		case unix.IFA_LOCAL:
			local, _ = netip.AddrFromSlice(ad.Bytes())
		case unix.IFA_FLAGS:
			a.Flags = ad.Uint32()
		}
	}
	if err := ad.Err(); err != nil {
		return Addr{}, err
	}
	// On a point-to-point v4 link IFA_ADDRESS is the peer and IFA_LOCAL is
	// ours; elsewhere they are equal, and v6 sends only IFA_ADDRESS.
	ip := local
	if !ip.IsValid() {
		ip = address
	}
	if ip.IsValid() {
		a.Prefix = netip.PrefixFrom(ip.Unmap(), bits)
	}
	return a, nil
}

func encodeAddr(p netip.Prefix, index int) ([]byte, error) {
	ip := p.Addr().AsSlice()
	return encodeAttrs(ifaddrmsg(p, index), func(ae *netlink.AttributeEncoder) {
		ae.Bytes(unix.IFA_LOCAL, ip)
		ae.Bytes(unix.IFA_ADDRESS, ip)
		// The v4 broadcast is set, which `ip addr add` leaves unset unless
		// told, so that a subnet broadcast reaches the box.
		if p.Addr().Is4() && p.Bits() < 31 {
			ae.Bytes(unix.IFA_BROADCAST, broadcast(p))
		}
	})
}

func broadcast(p netip.Prefix) []byte {
	b := p.Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := binary.BigEndian.Uint32(b[:]) | host
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, v)
	return out
}

func (n *Netlink) AddrAdd(index int, p netip.Prefix) error {
	data, err := encodeAddr(p, index)
	if err != nil {
		return err
	}
	if _, err := n.execute(unix.RTM_NEWADDR, netlink.Acknowledge|netlink.Create|netlink.Excl, data); err != nil {
		return fmt.Errorf("add address %s to link %d: %w", p, index, err)
	}
	return nil
}

func (n *Netlink) AddrDel(a Addr) error {
	data, err := encodeAddr(a.Prefix, a.LinkIndex)
	if err != nil {
		return err
	}
	if _, err := n.execute(unix.RTM_DELADDR, netlink.Acknowledge, data); err != nil {
		return fmt.Errorf("delete address %s from link %d: %w", a.Prefix, a.LinkIndex, err)
	}
	return nil
}

// ---- routes ----

func (n *Netlink) RouteList() ([]Route, error) {
	head := make([]byte, rtmsgLen)
	head[0] = unix.AF_UNSPEC
	msgs, err := n.execute(unix.RTM_GETROUTE, netlink.Dump, head)
	if err != nil {
		return nil, fmt.Errorf("list routes: %w", err)
	}
	var out []Route
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWROUTE {
			continue
		}
		r, ok, err := parseRoute(m.Data)
		if err != nil {
			return nil, err
		}
		if ok && r.Table == unix.RT_TABLE_MAIN && r.Type == unix.RTN_UNICAST {
			out = append(out, r)
		}
	}
	return out, nil
}

// parseRoute reports ok=false for routes this daemon cannot represent: a
// multipath route has no single output interface.
func parseRoute(b []byte) (Route, bool, error) {
	if len(b) < rtmsgLen {
		return Route{}, false, fmt.Errorf("short rtmsg: %d bytes", len(b))
	}
	fam := b[0]
	r := Route{
		Table:    uint32(b[4]),
		Protocol: b[5],
		Scope:    b[6],
		Type:     b[7],
	}
	var dst netip.Addr
	ad, err := netlink.NewAttributeDecoder(b[rtmsgLen:])
	if err != nil {
		return Route{}, false, err
	}
	for ad.Next() {
		switch ad.Type() {
		case unix.RTA_DST:
			dst, _ = netip.AddrFromSlice(ad.Bytes())
		case unix.RTA_GATEWAY:
			r.Gateway, _ = netip.AddrFromSlice(ad.Bytes())
		case unix.RTA_OIF:
			r.LinkIndex = int(ad.Uint32())
		case unix.RTA_PRIORITY:
			r.Priority = ad.Uint32()
		case unix.RTA_TABLE:
			r.Table = ad.Uint32()
		}
	}
	if err := ad.Err(); err != nil {
		return Route{}, false, err
	}
	if !dst.IsValid() {
		if fam == unix.AF_INET {
			dst = netip.IPv4Unspecified()
		} else {
			dst = netip.IPv6Unspecified()
		}
	}
	r.Dst = netip.PrefixFrom(dst.Unmap(), int(b[1]))
	r.Gateway = r.Gateway.Unmap()
	return r, r.LinkIndex != 0, nil
}

func encodeRoute(r Route, scope uint8) ([]byte, error) {
	head := make([]byte, rtmsgLen)
	head[0] = family(r.Dst.Addr())
	head[1] = uint8(r.Dst.Bits())
	table := r.Table
	if table == 0 {
		table = unix.RT_TABLE_MAIN
	}
	if table < 256 {
		head[4] = uint8(table)
	}
	head[5] = r.Protocol
	head[6] = scope
	head[7] = r.Type
	return encodeAttrs(head, func(ae *netlink.AttributeEncoder) {
		if r.Dst.Bits() > 0 {
			ae.Bytes(unix.RTA_DST, r.Dst.Masked().Addr().AsSlice())
		}
		if r.Gateway.IsValid() {
			ae.Bytes(unix.RTA_GATEWAY, r.Gateway.AsSlice())
		}
		ae.Uint32(unix.RTA_OIF, uint32(r.LinkIndex))
		if r.Priority != 0 {
			ae.Uint32(unix.RTA_PRIORITY, r.Priority)
		}
		ae.Uint32(unix.RTA_TABLE, table)
	})
}

// RouteAdd installs a static route in the main table. Protocol defaults to
// RTPROT_BOOT, which is what `ip route add` uses, so the route looks like any
// other administratively added one.
func (n *Netlink) RouteAdd(r Route) error {
	if r.Protocol == 0 {
		r.Protocol = unix.RTPROT_BOOT
	}
	if r.Type == 0 {
		r.Type = unix.RTN_UNICAST
	}
	scope := uint8(unix.RT_SCOPE_UNIVERSE)
	if !r.Gateway.IsValid() {
		scope = unix.RT_SCOPE_LINK
	}
	data, err := encodeRoute(r, scope)
	if err != nil {
		return err
	}
	if _, err := n.execute(unix.RTM_NEWROUTE, netlink.Acknowledge|netlink.Create|netlink.Excl, data); err != nil {
		return fmt.Errorf("add route %s via %s on link %d: %w", r.Dst, r.Gateway, r.LinkIndex, err)
	}
	return nil
}

// RouteDel removes a route as RouteList reported it. Scope is sent as
// RT_SCOPE_NOWHERE, which the kernel treats as "any scope" when matching.
func (n *Netlink) RouteDel(r Route) error {
	data, err := encodeRoute(r, unix.RT_SCOPE_NOWHERE)
	if err != nil {
		return err
	}
	if _, err := n.execute(unix.RTM_DELROUTE, netlink.Acknowledge, data); err != nil {
		return fmt.Errorf("delete route %s via %s on link %d: %w", r.Dst, r.Gateway, r.LinkIndex, err)
	}
	return nil
}

// ---- link events ----

// watchReadBuffer is the receive buffer of the event socket. A burst of
// events larger than this (every VF of a NIC flapping at once) overflows it,
// and the kernel reports ENOBUFS; the watcher answers with a Resync, so the
// size only decides how often that happens, not whether anything is lost.
const watchReadBuffer = 1 << 20

// WatchLinks subscribes to RTNLGRP_LINK on a socket of its own. A receive
// error other than ENOBUFS closes that socket and opens a new one after a
// second; either way the receiver gets a Resync, because events in between
// are gone.
func (n *Netlink) WatchLinks(ctx context.Context) (<-chan LinkEvent, error) {
	c, err := dialLinkEvents()
	if err != nil {
		return nil, err
	}
	ch := make(chan LinkEvent, 16)
	go func() {
		defer close(ch)
		send := func(ev LinkEvent) bool {
			select {
			case ch <- ev:
				return true
			case <-ctx.Done():
				return false
			}
		}
		for {
			stop := context.AfterFunc(ctx, func() { c.Close() })
			if !send(LinkEvent{Resync: true}) {
				stop()
				c.Close()
				return
			}
			n.receiveLinkEvents(ctx, c, send)
			stop()
			c.Close()
			for {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
				if c, err = dialLinkEvents(); err == nil {
					break
				}
			}
		}
	}()
	return ch, nil
}

func dialLinkEvents() (*netlink.Conn, error) {
	c, err := netlink.Dial(unix.NETLINK_ROUTE, &netlink.Config{Groups: unix.RTMGRP_LINK})
	if err != nil {
		return nil, fmt.Errorf("subscribe to link events: %w", err)
	}
	// Best effort: a smaller buffer only means more resyncs.
	_ = c.SetReadBuffer(watchReadBuffer)
	return c, nil
}

// receiveLinkEvents returns when the socket fails for a reason other than
// overflow, or when the receiver is gone.
func (n *Netlink) receiveLinkEvents(ctx context.Context, c *netlink.Conn, send func(LinkEvent) bool) {
	for {
		msgs, err := c.Receive()
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, unix.ENOBUFS) {
			if !send(LinkEvent{Resync: true}) {
				return
			}
			continue
		}
		if err != nil {
			return
		}
		for _, m := range msgs {
			if m.Header.Type != unix.RTM_NEWLINK && m.Header.Type != unix.RTM_DELLINK {
				continue
			}
			// The bridge reports its ports on the same group with family
			// AF_BRIDGE, and a port leaving its bridge comes as RTM_DELLINK
			// while the device stays. The AF_UNSPEC message that goes with
			// every real change is the one to read.
			if len(m.Data) > 0 && m.Data[0] == unix.AF_BRIDGE {
				continue
			}
			l, err := parseLink(m.Data)
			if err != nil {
				continue
			}
			if !send(LinkEvent{Deleted: m.Header.Type == unix.RTM_DELLINK, Link: l}) {
				return
			}
		}
	}
}
