package fake

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"

	"golang.org/x/sys/unix"

	"systemcore/internal/platform"
)

// Linker is an in-memory network stack: links, addresses and main-table
// routes, with every mutation recorded as a line such as
// "addr add eth0 10.0.0.1/24".
//
// Routes follow the kernel's rule of one route per destination and metric,
// and store an IPv6 route's missing metric as 1024. Deleting an address or
// route that is not there fails as in the kernel, with EADDRNOTAVAIL and
// ESRCH.
//
// VLANs and bridges follow the kernel's MTU rules: a VLAN starts at its
// parent's MTU, cannot be raised above it (ERANGE), and is pulled down when
// the parent is lowered below it; a bridge follows the smallest MTU of its
// ports until its own MTU is set, and then keeps that.
//
// Link-layer addresses too: a link from AddLink has one of its own, which is
// also its permanent address; a VLAN takes its parent's; a bridge created
// without one follows the smallest address among its ports, and one created
// with an address, or given one by LinkSetMAC, keeps it. A multicast or
// all-zero address is refused with EADDRNOTAVAIL.
type Linker struct {
	// Fail makes the named operation ("addr add", "route del", ...) return
	// the error instead of doing anything.
	Fail map[string]error

	mu       sync.Mutex
	links    []platform.Link
	addrs    []platform.Addr
	routes   []platform.Route
	calls    []string
	watchers []*watcher
	lastIdx  int
	// fixedMTU holds the bridges whose MTU has been set by hand, fixedMAC
	// the bridges whose address has.
	fixedMTU map[int]bool
	fixedMAC map[int]bool
	// conf is /proc/sys/net/*/conf, by "all", "default" and device name.
	conf map[string]map[platform.ConfParam]int
	// ethtool is the link settings of the devices that have them; unsaid
	// those whose driver does not report a forced speed and duplex; asAutoneg
	// the forced mode a driver takes as autonegotiation advertising it alone.
	ethtool   map[string]platform.LinkSettings
	unsaid    map[string]bool
	asAutoneg map[string]platform.LinkMode
	// readBack is the error the read right after the next set of a device
	// fails with, once; unread holds it from that set to that read.
	readBack, unread map[string]error
	// refuse is, by device, what its driver refuses beyond what any does.
	refuse map[string]refusal
}

// refusal is link settings a driver refuses, and whether it turns
// autonegotiation off on its way to refusing them.
type refusal struct {
	refuses    func(platform.LinkSettings) bool
	autonegOff bool
}

var _ platform.Linker = (*Linker)(nil)

// AddLink creates a link that is down, with MTU 1500 and carrier present, and
// an address of its own, 52:54:00:00:xx:xx from its index, which is also its
// permanent one. Indexes are never reused, as in the kernel, so a link removed
// and added again comes back with a new one.
func (f *Linker) AddLink(name string) platform.Link {
	f.mu.Lock()
	f.lastIdx++
	mac := macOf(0x52, f.lastIdx)
	l := platform.Link{Index: f.lastIdx, Name: name, Flags: unix.IFF_LOWER_UP, MTU: 1500, MAC: mac, PermMAC: mac}
	f.links = append(f.links, l)
	f.bornLocked(name)
	f.mu.Unlock()
	f.emit(platform.LinkEvent{Link: l})
	return l
}

// AddVirtualLink creates a link of the given kind that this fake's callers
// did not create themselves: a veth, a dummy, or a VLAN someone else made.
func (f *Linker) AddVirtualLink(name, kind string) platform.Link {
	f.mu.Lock()
	f.lastIdx++
	l := platform.Link{Index: f.lastIdx, Name: name, Kind: kind, Flags: unix.IFF_LOWER_UP, MTU: 1500, MAC: macOf(0x0a, f.lastIdx)}
	f.links = append(f.links, l)
	f.bornLocked(name)
	f.mu.Unlock()
	f.emit(platform.LinkEvent{Link: l})
	return l
}

// RemoveLink deletes a link the way the kernel does, and emits the events a
// kernel would.
func (f *Linker) RemoveLink(name string) {
	f.mu.Lock()
	var evs []platform.LinkEvent
	if l, ok := f.byNameLocked(name); ok {
		evs = f.delLocked(l.Index)
	}
	f.mu.Unlock()
	f.emitAll(evs)
}

// delLocked removes a link with its addresses and routes, the VLANs on it,
// and its ports' membership, and returns the events that makes.
func (f *Linker) delLocked(index int) []platform.LinkEvent {
	var evs []platform.LinkEvent
	for _, l := range slices.Clone(f.links) {
		if l.Kind == "vlan" && l.ParentIndex == index {
			evs = append(evs, f.delLocked(l.Index)...)
		}
	}
	for i := range f.links {
		if f.links[i].MasterIndex == index {
			f.links[i].MasterIndex = 0
			evs = append(evs, platform.LinkEvent{Link: f.links[i]})
		}
	}
	var gone platform.Link
	f.links = slices.DeleteFunc(f.links, func(l platform.Link) bool {
		if l.Index == index {
			gone = l
			return true
		}
		return false
	})
	f.dropLocked(index, true)
	delete(f.fixedMTU, index)
	delete(f.fixedMAC, index)
	delete(f.conf, gone.Name)
	return append(evs, platform.LinkEvent{Deleted: true, Link: gone})
}

func (f *Linker) byNameLocked(name string) (platform.Link, bool) {
	for _, l := range f.links {
		if l.Name == name {
			return l, true
		}
	}
	return platform.Link{}, false
}

func (f *Linker) byIndexLocked(index int) *platform.Link {
	for i := range f.links {
		if f.links[i].Index == index {
			return &f.links[i]
		}
	}
	return nil
}

// followPortsLocked sets a bridge whose MTU was never set by hand to the
// smallest MTU among its ports.
func (f *Linker) followPortsLocked(bridge int) {
	br := f.byIndexLocked(bridge)
	if br == nil || br.Kind != "bridge" || f.fixedMTU[bridge] {
		return
	}
	smallest := 0
	for _, l := range f.links {
		if l.MasterIndex == bridge && (smallest == 0 || l.MTU < smallest) {
			smallest = l.MTU
		}
	}
	if smallest != 0 {
		br.MTU = smallest
	}
}

// macOf is the address a link of this fake starts with: the first byte, then
// 00:00:00 and the index.
func macOf(first byte, index int) string {
	return net.HardwareAddr{first, 0x54, 0, 0, byte(index >> 8), byte(index)}.String()
}

// followPortMACsLocked sets a bridge whose address was never set to the
// smallest address among its ports, as the kernel does.
func (f *Linker) followPortMACsLocked(bridge int) {
	br := f.byIndexLocked(bridge)
	if br == nil || br.Kind != "bridge" || f.fixedMAC[bridge] {
		return
	}
	smallest := ""
	for _, l := range f.links {
		if l.MasterIndex == bridge && l.MAC != "" && (smallest == "" || l.MAC < smallest) {
			smallest = l.MAC
		}
	}
	if smallest != "" {
		br.MAC = smallest
	}
}

// usableMAC is what the kernel takes as a device's address: unicast and not
// all zero.
func usableMAC(mac net.HardwareAddr) bool {
	if len(mac) == 0 || mac[0]&1 != 0 {
		return false
	}
	for _, b := range mac {
		if b != 0 {
			return true
		}
	}
	return false
}

// SetStats sets the counters of the link name. The kernel sends no event for
// them, and neither does this.
func (f *Linker) SetStats(name string, st platform.LinkStats) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.links {
		if f.links[i].Name == name {
			f.links[i].Stats = st
		}
	}
}

// SetLinkSettingsOf gives the device name link settings, as a NIC's driver
// would have them; a device without is ErrLinkSettingsUnsupported.
func (f *Linker) SetLinkSettingsOf(name string, ls platform.LinkSettings) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ethtool == nil {
		f.ethtool = map[string]platform.LinkSettings{}
	}
	f.ethtool[name] = ls
}

// Unsaid makes the driver of name report no speed and duplex while its link
// is forced, as many do without a link.
func (f *Linker) Unsaid(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unsaid == nil {
		f.unsaid = map[string]bool{}
	}
	f.unsaid[name] = true
}

// TakesAsAutoneg makes the driver of name take m forced as autonegotiation
// advertising m alone, as igb does with 1000/full: the set succeeds and the
// link reads back autonegotiating.
func (f *Linker) TakesAsAutoneg(name string, m platform.LinkMode) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.asAutoneg == nil {
		f.asAutoneg = map[string]platform.LinkMode{}
	}
	f.asAutoneg[name] = m
}

// FailReadBack makes the read of name's link settings right after its next
// successful set fail with err, once.
func (f *Linker) FailReadBack(name string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readBack == nil {
		f.readBack = map[string]error{}
	}
	f.readBack[name] = err
}

// Refuses makes the driver of name refuse, with EINVAL, the link settings
// refuses says it does; with autonegOff it turns autonegotiation off first
// and leaves it so, advertising nothing, as igb does with a speed it cannot
// force.
func (f *Linker) Refuses(name string, autonegOff bool, refuses func(platform.LinkSettings) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuse == nil {
		f.refuse = map[string]refusal{}
	}
	f.refuse[name] = refusal{refuses: refuses, autonegOff: autonegOff}
}

func (f *Linker) LinkSettings(name string) (platform.LinkSettings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.Fail["link settings get"]; err != nil {
		return platform.LinkSettings{}, err
	}
	if err, ok := f.unread[name]; ok {
		delete(f.unread, name)
		return platform.LinkSettings{}, err
	}
	ls, ok := f.ethtool[name]
	if !ok {
		return platform.LinkSettings{}, fmt.Errorf("%s: %w", name, platform.ErrLinkSettingsUnsupported)
	}
	if f.unsaid[name] && !ls.Autoneg {
		ls.Speed, ls.Duplex = 0, ""
	}
	return ls, nil
}

// SetLinkSettings records "link settings <name> autoneg <modes>" or "link
// settings <name> forced <speed>/<duplex>". It refuses, with EINVAL, what a
// driver would — a forced speed and duplex among none of the modes of a NIC
// that has some, and autonegotiation that advertises no mode — and what
// Refuses names. The link then runs at the fastest mode advertised, or the
// forced one; a mode TakesAsAutoneg names is taken as autonegotiation
// advertising it.
func (f *Linker) SetLinkSettings(name string, ls platform.LinkSettings) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := fmt.Sprintf("%s forced %d/%s", name, ls.Speed, ls.Duplex)
	if ls.Autoneg {
		line = fmt.Sprintf("%s autoneg %v", name, ls.Advertising.Modes())
	}
	if err := f.record("link settings", line); err != nil {
		return err
	}
	have, ok := f.ethtool[name]
	if !ok {
		return fmt.Errorf("%s: %w", name, platform.ErrLinkSettingsUnsupported)
	}
	if r, ok := f.refuse[name]; ok && r.refuses(ls) {
		if r.autonegOff {
			have.Autoneg, have.Advertising = false, nil
			f.ethtool[name] = have
		}
		return fmt.Errorf("%s: link settings: %w", name, unix.EINVAL)
	}
	modes := have.Supported.Modes()
	if m, ok := f.asAutoneg[name]; ok && !ls.Autoneg && m == (platform.LinkMode{Speed: ls.Speed, Duplex: ls.Duplex}) {
		ls.Autoneg, ls.Advertising = true, platform.MaskOf(m)
	}
	if ls.Autoneg {
		adv := ls.Advertising.Modes()
		if len(adv) == 0 {
			return fmt.Errorf("%s: link settings: %w", name, unix.EINVAL)
		}
		ls.Speed, ls.Duplex = adv[len(adv)-1].Speed, adv[len(adv)-1].Duplex
	} else if len(modes) > 0 && !slices.Contains(modes, platform.LinkMode{Speed: ls.Speed, Duplex: ls.Duplex}) {
		return fmt.Errorf("%s: link settings: %w", name, unix.EINVAL)
	}
	ls.Supported = have.Supported
	f.ethtool[name] = ls
	if err, ok := f.readBack[name]; ok {
		delete(f.readBack, name)
		if f.unread == nil {
			f.unread = map[string]error{}
		}
		f.unread[name] = err
	}
	return nil
}

// SetLink overwrites a link's state and emits the event a kernel would.
//
// Taking IFF_UP away does to the link what the kernel does with
// keep_addr_on_down = 0: every route on it and its IPv6 addresses go, and
// they do not come back with IFF_UP. Carrier changes take nothing away.
func (f *Linker) SetLink(l platform.Link) {
	f.mu.Lock()
	for i := range f.links {
		if f.links[i].Index == l.Index {
			if f.links[i].AdminUp() && !l.AdminUp() {
				f.dropLocked(l.Index, false)
			}
			f.links[i] = l
		}
	}
	f.mu.Unlock()
	f.emit(platform.LinkEvent{Link: l})
}

func (f *Linker) dropLocked(index int, v4 bool) {
	f.routes = slices.DeleteFunc(f.routes, func(r platform.Route) bool { return r.LinkIndex == index })
	f.addrs = slices.DeleteFunc(f.addrs, func(a platform.Addr) bool {
		return a.LinkIndex == index && (v4 || a.Prefix.Addr().Is6())
	})
}

func (f *Linker) emitAll(evs []platform.LinkEvent) {
	for _, ev := range evs {
		f.emit(ev)
	}
}

type watcher struct {
	in   chan platform.LinkEvent
	done chan struct{}
}

// emit hands ev to every running watch. It blocks until each has taken it,
// so a test that changes a link and then waits sees the events in order.
func (f *Linker) emit(ev platform.LinkEvent) {
	f.mu.Lock()
	watchers := slices.Clone(f.watchers)
	f.mu.Unlock()
	for _, w := range watchers {
		select {
		case w.in <- ev:
		case <-w.done:
		}
	}
}

// Seed adds addresses and routes without recording calls, to set up the
// state a test starts from.
func (f *Linker) Seed(addrs []platform.Addr, routes []platform.Route) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addrs = append(f.addrs, addrs...)
	f.routes = append(f.routes, routes...)
}

// Calls returns the recorded mutations in order.
func (f *Linker) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// ResetCalls forgets the recorded mutations.
func (f *Linker) ResetCalls() {
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
}

// Addrs returns every address, in insertion order.
func (f *Linker) Addrs() []platform.Addr {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]platform.Addr(nil), f.addrs...)
}

// Routes returns every route, in insertion order.
func (f *Linker) Routes() []platform.Route {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]platform.Route(nil), f.routes...)
}

func (f *Linker) record(op, line string) error {
	f.calls = append(f.calls, op+" "+line)
	return f.Fail[op]
}

func (f *Linker) nameOf(index int) string {
	for _, l := range f.links {
		if l.Index == index {
			return l.Name
		}
	}
	return fmt.Sprintf("if%d", index)
}

func (f *Linker) LinkByName(name string) (platform.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if l, ok := f.byNameLocked(name); ok {
		return l, nil
	}
	return platform.Link{}, fmt.Errorf("%s: %w", name, platform.ErrLinkNotFound)
}

func (f *Linker) LinkList() ([]platform.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.links), nil
}

func (f *Linker) LinkAddVlan(name string, parentIndex, id int) error {
	f.mu.Lock()
	if err := f.record("link add", fmt.Sprintf("vlan %s on %s id %d", name, f.nameOf(parentIndex), id)); err != nil {
		f.mu.Unlock()
		return err
	}
	parent := f.byIndexLocked(parentIndex)
	if _, taken := f.byNameLocked(name); taken || parent == nil {
		f.mu.Unlock()
		if taken {
			return fmt.Errorf("add vlan %s: %w", name, unix.EEXIST)
		}
		return fmt.Errorf("add vlan %s: %w", name, unix.ENODEV)
	}
	f.lastIdx++
	l := platform.Link{Index: f.lastIdx, Name: name, Kind: "vlan", ParentIndex: parentIndex, VlanID: id,
		MTU: parent.MTU, Flags: parent.Flags & unix.IFF_LOWER_UP, MAC: parent.MAC}
	f.links = append(f.links, l)
	f.bornLocked(name)
	f.mu.Unlock()
	f.emit(platform.LinkEvent{Link: l})
	return nil
}

// LinkAddBridge records "link add bridge <name>" whether or not mac is given;
// LinkByName tells what address the bridge got.
func (f *Linker) LinkAddBridge(name string, mac net.HardwareAddr) error {
	f.mu.Lock()
	if err := f.record("link add", "bridge "+name); err != nil {
		f.mu.Unlock()
		return err
	}
	if _, taken := f.byNameLocked(name); taken {
		f.mu.Unlock()
		return fmt.Errorf("add bridge %s: %w", name, unix.EEXIST)
	}
	if mac != nil && !usableMAC(mac) {
		f.mu.Unlock()
		return fmt.Errorf("add bridge %s: %w", name, unix.EADDRNOTAVAIL)
	}
	f.lastIdx++
	l := platform.Link{Index: f.lastIdx, Name: name, Kind: "bridge", MTU: 1500, MAC: macOf(0x1a, f.lastIdx)}
	if mac != nil {
		l.MAC = mac.String()
		if f.fixedMAC == nil {
			f.fixedMAC = map[int]bool{}
		}
		f.fixedMAC[l.Index] = true
	}
	f.links = append(f.links, l)
	f.bornLocked(name)
	f.mu.Unlock()
	f.emit(platform.LinkEvent{Link: l})
	return nil
}

func (f *Linker) LinkDel(index int) error {
	f.mu.Lock()
	if err := f.record("link del", f.nameOf(index)); err != nil {
		f.mu.Unlock()
		return err
	}
	if f.byIndexLocked(index) == nil {
		f.mu.Unlock()
		return fmt.Errorf("delete link %d: %w", index, unix.ENODEV)
	}
	evs := f.delLocked(index)
	f.mu.Unlock()
	f.emitAll(evs)
	return nil
}

func (f *Linker) LinkSetMaster(index, masterIndex int) error {
	f.mu.Lock()
	op, line := "link master", f.nameOf(index)+" "+f.nameOf(masterIndex)
	if masterIndex == 0 {
		op, line = "link nomaster", f.nameOf(index)
	}
	if err := f.record(op, line); err != nil {
		f.mu.Unlock()
		return err
	}
	l := f.byIndexLocked(index)
	if l == nil || masterIndex != 0 && f.byIndexLocked(masterIndex) == nil {
		f.mu.Unlock()
		return fmt.Errorf("set master of link %d: %w", index, unix.ENODEV)
	}
	was := l.MasterIndex
	l.MasterIndex = masterIndex
	ev := platform.LinkEvent{Link: *l}
	f.followPortsLocked(was)
	f.followPortsLocked(masterIndex)
	f.followPortMACsLocked(was)
	f.followPortMACsLocked(masterIndex)
	f.mu.Unlock()
	f.emit(ev)
	return nil
}

// LinkSetMAC records "link mac <name> <address>".
func (f *Linker) LinkSetMAC(index int, mac net.HardwareAddr) error {
	f.mu.Lock()
	if err := f.record("link mac", f.nameOf(index)+" "+mac.String()); err != nil {
		f.mu.Unlock()
		return err
	}
	l := f.byIndexLocked(index)
	if l == nil {
		f.mu.Unlock()
		return fmt.Errorf("set link %d address: %w", index, unix.ENODEV)
	}
	if !usableMAC(mac) {
		f.mu.Unlock()
		return fmt.Errorf("set link %d address %s: %w", index, mac, unix.EADDRNOTAVAIL)
	}
	l.MAC = mac.String()
	if l.Kind == "bridge" {
		if f.fixedMAC == nil {
			f.fixedMAC = map[int]bool{}
		}
		f.fixedMAC[index] = true
	}
	ev := platform.LinkEvent{Link: *l}
	f.mu.Unlock()
	f.emit(ev)
	return nil
}

func (f *Linker) LinkSetUp(index int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("link up", f.nameOf(index)); err != nil {
		return err
	}
	for i := range f.links {
		if f.links[i].Index == index {
			f.links[i].Flags |= unix.IFF_UP
		}
	}
	return nil
}

// LinkSetDown does what the kernel does on admin down: the routes on the link
// go, and its IPv6 addresses unless keep_addr_on_down is on for it or for
// all.
func (f *Linker) LinkSetDown(index int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("link down", f.nameOf(index)); err != nil {
		return err
	}
	if l := f.byIndexLocked(index); l != nil && l.AdminUp() {
		l.Flags &^= unix.IFF_UP
		f.routes = slices.DeleteFunc(f.routes, func(r platform.Route) bool { return r.LinkIndex == index })
		if !f.keepAddrOnDownLocked(l.Name) {
			f.dropLocked(index, false)
		}
	}
	return nil
}

func (f *Linker) LinkSetMTU(index, mtu int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("link mtu", fmt.Sprintf("%s %d", f.nameOf(index), mtu)); err != nil {
		return err
	}
	l := f.byIndexLocked(index)
	if l == nil {
		return fmt.Errorf("set link %d mtu %d: %w", index, mtu, unix.ENODEV)
	}
	if l.Kind == "vlan" {
		if parent := f.byIndexLocked(l.ParentIndex); parent != nil && mtu > parent.MTU {
			return fmt.Errorf("set link %d mtu %d: %w", index, mtu, unix.ERANGE)
		}
	}
	if l.Kind == "bridge" {
		if f.fixedMTU == nil {
			f.fixedMTU = map[int]bool{}
		}
		f.fixedMTU[index] = true
	}
	l.MTU = mtu
	master := l.MasterIndex
	for i := range f.links {
		if c := &f.links[i]; c.Kind == "vlan" && c.ParentIndex == index && c.MTU > mtu {
			c.MTU = mtu
		}
	}
	f.followPortsLocked(master)
	return nil
}

func (f *Linker) AddrList(index int) ([]platform.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []platform.Addr
	for _, a := range f.addrs {
		if a.LinkIndex == index {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *Linker) AddrDump() ([]platform.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.addrs), nil
}

func (f *Linker) AddrAdd(index int, p netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("addr add", f.nameOf(index)+" "+p.String()); err != nil {
		return err
	}
	if p.Addr().Is6() && f.ipv6OffLocked(f.nameOf(index)) {
		return fmt.Errorf("add address %s: %w", p, unix.EACCES)
	}
	f.addrs = append(f.addrs, platform.Addr{LinkIndex: index, Prefix: p, Flags: unix.IFA_F_PERMANENT})
	return nil
}

func (f *Linker) AddrDel(a platform.Addr) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("addr del", f.nameOf(a.LinkIndex)+" "+a.Prefix.String()); err != nil {
		return err
	}
	n := len(f.addrs)
	f.addrs = slices.DeleteFunc(f.addrs, func(have platform.Addr) bool {
		return have.LinkIndex == a.LinkIndex && have.Prefix == a.Prefix
	})
	if len(f.addrs) == n {
		return fmt.Errorf("delete address %s: %w", a.Prefix, unix.EADDRNOTAVAIL)
	}
	return nil
}

func (f *Linker) RouteList() ([]platform.Route, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]platform.Route(nil), f.routes...), nil
}

func routeLine(f *Linker, r platform.Route) string {
	line := r.Dst.String()
	if r.Gateway.IsValid() {
		line += " via " + r.Gateway.String()
	}
	line += " dev " + f.nameOf(r.LinkIndex)
	if r.Priority != 0 {
		line += fmt.Sprintf(" metric %d", r.Priority)
	}
	return line
}

func (f *Linker) RouteAdd(r platform.Route) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("route add", routeLine(f, r)); err != nil {
		return err
	}
	if r.Protocol == 0 {
		r.Protocol = unix.RTPROT_BOOT
	}
	// The kernel holds one route per destination and metric, whatever the
	// gateway or device.
	for _, have := range f.routes {
		if have.Dst.Masked() == r.Dst.Masked() && have.Metric() == r.Metric() {
			return fmt.Errorf("add route %s: %w", r.Dst, unix.EEXIST)
		}
	}
	r.Priority = r.Metric()
	f.routes = append(f.routes, r)
	return nil
}

func (f *Linker) RouteDel(r platform.Route) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("route del", routeLine(f, r)); err != nil {
		return err
	}
	n := len(f.routes)
	f.routes = slices.DeleteFunc(f.routes, func(have platform.Route) bool {
		return have.LinkIndex == r.LinkIndex && have.Dst == r.Dst && have.Gateway == r.Gateway &&
			have.Metric() == r.Metric()
	})
	if len(f.routes) == n {
		return fmt.Errorf("delete route %s: %w", r.Dst, unix.ESRCH)
	}
	return nil
}

// WatchLinks starts with a Resync, then delivers what AddLink, RemoveLink
// and SetLink emit. Several watches may run at once, as on a real socket.
func (f *Linker) WatchLinks(ctx context.Context) (<-chan platform.LinkEvent, error) {
	w := &watcher{in: make(chan platform.LinkEvent), done: make(chan struct{})}
	out := make(chan platform.LinkEvent, 16)
	f.mu.Lock()
	f.watchers = append(f.watchers, w)
	f.mu.Unlock()
	out <- platform.LinkEvent{Resync: true}
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				f.mu.Lock()
				f.watchers = slices.DeleteFunc(f.watchers, func(have *watcher) bool { return have == w })
				f.mu.Unlock()
				close(w.done) // unblocks an emit that raced the cancel
				return
			case ev := <-w.in:
				select {
				case out <- ev:
				case <-ctx.Done():
				}
			}
		}
	}()
	return out, nil
}
