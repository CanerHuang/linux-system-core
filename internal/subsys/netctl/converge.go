package netctl

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

// ConvergeInterfaces brings every managed interface to the setting. VLANs and
// bridges the previous setting had and this one does not, or has with a
// different parent or VLAN id, are deleted; the ones it has are created and
// their ports put in; then every interface is set up, gets its MTU when one
// is set, and exactly the configured addresses.
//
// It is the operator's path — a gRPC change, an import, a reset — and it is
// strict: an interface that is not on the host, is of a kind
// [network.discover] does not list, or whose name a foreign device holds,
// fails the converge, and the caller puts the old setting back.
//
// Netlink edits are cheap and do not restart anything, so it is a diff:
// unchanged addresses are never touched, and a connection using one survives.
//
// Addresses are compared with their host bits (INV-11): 192.168.80.135/24 is
// not 192.168.80.1/24. Only addresses this daemon could have configured are
// candidates for removal — global scope, and for IPv6 permanent ones. The
// link-local address the kernel adds to every v6 link, and the ones it
// autoconfigures from router advertisements, are the kernel's.
//
// Extras are removed before the missing ones are added. The other order breaks
// a renumbering within one subnet: the new address joins as a secondary, and
// deleting the old primary takes every secondary of that subnet with it
// unless promote_secondaries happens to be on.
func (c *Controller) ConvergeInterfaces(ctx context.Context, s *config.Setting) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Putting the host back (platform.Restoring) is lenient — whatever the
	// old setting names and the host lacks was missing before the change too
	// — and a device it stops managing gets back the addresses and routes it
	// had before the failed change took it on.
	restoring := platform.IsRestoring(ctx)
	return c.converge(s, restoring, restoring)
}

// ReconcileInterfaces is ConvergeInterfaces for the startup converge, and is
// lenient: what is missing or in the way is logged and skipped, and taken up
// when it appears. A NIC that is not plugged in must not keep the rest of the
// box from coming up.
func (c *Controller) ReconcileInterfaces(ctx context.Context, s *config.Setting) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	err := c.converge(s, true, false)
	c.logDevices()
	return err
}

// logDevices writes one line about the devices without an alternative name,
// other than the VLANs and bridges this daemon makes: how many are listed and
// how many not, and for up to logDevicesMax of them, the kind as
// [network.discover].kinds spells it and whether it is listed or why not. It
// is how whoever writes the params file finds out what the host has, and
// catches a misspelt kind.
func (c *Controller) logDevices() {
	links, err := c.nl.LinkList()
	if err != nil {
		log.Warn().Err(err).Msg("netctl: cannot list links to report them")
		return
	}
	pl := c.managed.Load()
	n := c.p.Network
	var devices []string
	listed := 0
	for _, l := range links {
		if name, ok := pl.byDevice[l.Name]; ok && (pl.members[name].alias || pl.members[name].created()) {
			continue
		}
		var why string
		switch _, shadowed := n.Physical[l.Name]; {
		case shadowed:
			why = "named like an alternative name"
		case n.Discover.Hides(l.Name):
			why = "hidden by hide"
		case !n.Discover.Lists(l.DeviceKind()):
			why = "kind not in kinds"
		default:
			why = "listed"
			listed++
		}
		devices = append(devices, fmt.Sprintf("%s (%s): %s", l.Name, l.DeviceKind(), why))
	}
	slices.Sort(devices)
	total := len(devices)
	if total > logDevicesMax {
		devices = append(devices[:logDevicesMax], fmt.Sprintf("and %d more", total-logDevicesMax))
	}
	log.Info().Strs("kinds", n.Discover.Kinds).Strs("hide", n.Discover.Hide).
		Int("listed", listed).Int("not_listed", total-listed).Strs("devices", devices).
		Msg("netctl: devices without an alternative name")
}

// logDevicesMax caps the devices logDevices names, so a host with a thousand
// of them gets a line, not a page.
const logDevicesMax = 50

func (c *Controller) converge(s *config.Setting, lenient, restore bool) error {
	// Recorded first, so that a change that fails half way and is put back
	// is compared against what it was trying to do, and what it created goes.
	old := c.applied
	c.applied = s
	// A change to the setting is also what lifts the flap guard.
	clear(c.flaps)
	clear(c.stopped)
	pl := newPlan(c.p, s)
	c.managed.Store(pl)

	// Put back first what the failed change wrote to the kernel parameters:
	// the addresses being put back may need IPv6 on again.
	var errs []error
	if restore {
		errs = c.restoreConf()
	} else {
		clear(c.confPrior)
		c.warnAcceptRA(pl)
	}
	r := &run{c: c, pl: pl, lenient: lenient, skip: map[string]bool{}, record: !lenient}
	if old != nil {
		r.removeGone(old, s)
	}
	r.releaseUnplanned(restore)
	r.topology()
	r.links()
	return errors.Join(append(errs, r.errs...)...)
}

// ConvergeLinks converges the named interfaces, everything that depends on
// them, and the routes on all of those, and nothing else: it is what puts
// back what the kernel removed when a link went down or away, so the other
// links are none of its business. It creates what is missing but deletes
// nothing, and it is lenient like the startup converge.
func (c *Controller) ConvergeLinks(ctx context.Context, s *config.Setting, names []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	pl := newPlan(c.p, s)
	c.managed.Store(pl)
	// The firewall has long been up: forwarding goes on with the rest, unless
	// its filter is not in place.
	only := pl.affected(names)
	held := c.held4(s, pl, sortedKeys(only))
	r := &run{c: c, pl: pl, lenient: true, only: only, skip: map[string]bool{}, forward: !held}
	r.topology()
	r.links()
	// A device that came back anew starts from default; [network.kernel]
	// has its own value for it.
	var devices []string
	for _, name := range sortedKeys(r.only) {
		if !r.skip[name] {
			devices = append(devices, pl.members[name].device)
		}
	}
	if err := c.writeBox(false, devices); err != nil {
		r.errs = append(r.errs, err)
	}
	return errors.Join(append(r.errs, c.convergeRoutes(s, pl, r.only, true))...)
}

// run is one converge: the plan it works to, and what it found on the way.
type run struct {
	c  *Controller
	pl *plan
	// lenient logs and skips what the host is missing or has in the way.
	lenient bool
	// only, when set, limits the run to these members.
	only map[string]bool
	// skip holds members that could not be brought to the plan, so that
	// nothing more is tried on them or on what needs them.
	skip map[string]bool
	errs []error
	// addrs is every address on the host, by link index, read once per run
	// rather than once per interface.
	addrs map[int][]platform.Addr
	// forward lets an ip_forward of 1 go in with the rest of an interface's
	// parameters: the firewall is up already.
	forward bool
	// record keeps what the interfaces' own kernel parameters were before
	// this run wrote them, for a change that fails to put back.
	record bool
}

func (r *run) in(m *member) bool { return r.only == nil || r.only[m.name] }

// fail records why m could not be converged and skips it from here on.
func (r *run) fail(m *member, err error) {
	r.skip[m.name] = true
	if r.lenient && lenient(err) {
		ev := log.Warn()
		if !errors.Is(err, ErrNotPresent) {
			ev = log.Error()
		}
		ev.Err(err).Str("interface", m.name).Str("device", m.device).
			Msg("netctl: skipping the interface until it can be converged")
		return
	}
	r.errs = append(r.errs, err)
}

// lookup reads m's device, reporting false when it is not there.
func (r *run) lookup(m *member) (platform.Link, bool) {
	link, err := r.c.nl.LinkByName(m.device)
	if errors.Is(err, platform.ErrLinkNotFound) {
		return platform.Link{}, false
	}
	if err != nil {
		r.fail(m, opErr(m, "read link", err))
		return platform.Link{}, false
	}
	return link, true
}

// removeGone deletes the VLANs and bridges old had that s does not, or has
// with a different parent or VLAN id. VLANs go first: one may be on a bridge
// that is going too.
func (r *run) removeGone(old, s *config.Setting) {
	names := sortedKeys(old.Network.Interface)
	for _, name := range names {
		was, now := old.Network.Interface[name], s.Network.Interface[name]
		if was.Kind == config.KindVlan &&
			(now.Kind != config.KindVlan || now.Parent != was.Parent || now.VlanID != was.VlanID) {
			r.remove(name, config.KindVlan)
		}
	}
	for _, name := range names {
		was, now := old.Network.Interface[name], s.Network.Interface[name]
		if was.Kind == config.KindBridge && now.Kind != config.KindBridge {
			r.remove(name, config.KindBridge)
		}
	}
}

// remove deletes the VLAN or bridge name, when this daemon made it and a
// device of that kind is still there under it.
func (r *run) remove(name, kind string) {
	if !r.c.made[name] {
		return
	}
	m := &member{name: name, device: name, kind: kind}
	link, ok := r.lookup(m)
	if !ok || link.Kind != kind {
		delete(r.c.made, name)
		return
	}
	if err := r.c.nl.LinkDel(link.Index); err != nil {
		r.errs = append(r.errs, opErr(m, "delete "+kind, err))
		return
	}
	delete(r.c.made, name)
	delete(r.c.held, name)
	log.Info().Str("interface", name).Str("kind", kind).Msg("netctl: deleted an interface the setting no longer has")
}

// releaseUnplanned lets go of every device this daemon was managing that the
// plan no longer has: a NIC without an alternative name taken out of the
// setting, a port taken out of its bridge. What this daemon put on it is
// removed; when restore is set, what it found there is put back too.
//
// Only what was actually done counts, never what a setting said: a change
// that was refused before it touched a device leaves it alone, and an
// address the device already had when the setting named it is not this
// daemon's to remove.
func (r *run) releaseUnplanned(restore bool) {
	for _, dev := range sortedKeys(r.c.held) {
		if _, planned := r.pl.byDevice[dev]; !planned {
			r.release(dev, restore)
		}
	}
}

func (r *run) release(dev string, restore bool) {
	h := r.c.held[dev]
	delete(r.c.held, dev)
	m := &member{name: dev, device: dev}
	link, ok := r.lookup(m)
	if !ok {
		return
	}
	addrs, err := r.c.nl.AddrList(link.Index)
	if err != nil {
		r.errs = append(r.errs, opErr(m, "list addresses", err))
		return
	}
	present := map[netip.Prefix]bool{}
	for _, a := range addrs {
		present[a.Prefix] = true
		if !h.addedAddrs[a.Prefix] || !managedAddr(a) {
			continue
		}
		if err := r.c.nl.AddrDel(a); err != nil && !gone(err) {
			r.errs = append(r.errs, refused(dev, "remove "+a.Prefix.String(), err))
			continue
		}
		delete(present, a.Prefix)
		log.Info().Str("interface", dev).Stringer("ip", a.Prefix).Msg("netctl: removed an address this daemon set on an interface it no longer manages")
	}
	routes, err := r.c.nl.RouteList()
	if err != nil {
		r.errs = append(r.errs, opErr(m, "list routes", err))
		return
	}
	have := map[routeID]bool{}
	for _, rt := range routes {
		if rt.LinkIndex != link.Index {
			continue
		}
		id := idOf(rt)
		have[id] = true
		if !h.addedRoutes[id] {
			continue
		}
		if err := r.c.nl.RouteDel(rt); err != nil && !gone(err) {
			r.errs = append(r.errs, refused(dev, "remove route "+routeText(rt), err))
			continue
		}
		delete(have, id)
	}
	if restore {
		for _, a := range h.foundAddrs {
			if present[a.Prefix] {
				continue
			}
			if err := r.c.nl.AddrAdd(link.Index, a.Prefix); err != nil {
				r.errs = append(r.errs, refused(dev, "put back "+a.Prefix.String(), err))
				continue
			}
			log.Info().Str("interface", dev).Stringer("ip", a.Prefix).Msg("netctl: put back an address the interface had before a failed change")
		}
		for _, rt := range h.foundRoutes {
			if have[idOf(rt)] {
				continue
			}
			rt.LinkIndex = link.Index
			if err := r.c.nl.RouteAdd(rt); err != nil {
				r.errs = append(r.errs, refused(dev, "put back route "+routeText(rt), err))
			}
		}
	}
	log.Info().Str("interface", dev).Msg("netctl: no longer managing the interface")
}

// topology makes the devices match the plan: devices that exist on their own
// are checked, bridges and VLANs created, and ports put into their bridges.
func (r *run) topology() {
	for _, m := range r.pl.ordered() {
		if !r.in(m) {
			continue
		}
		switch m.kind {
		case config.KindBridge:
			r.ensureBridge(m)
		case config.KindVlan:
			r.ensureVlan(m)
		default:
			r.checkExisting(m)
		}
	}
	for _, m := range r.pl.ordered() {
		if r.in(m) && m.kind == config.KindBridge && !r.skip[m.name] {
			r.ensurePorts(m)
		}
	}
}

// checkExisting checks a device this daemon does not create: it has to be
// there, and without an alternative name it has to be of a kind
// [network.discover] lists.
func (r *run) checkExisting(m *member) {
	link, ok := r.lookup(m)
	if !ok {
		if !r.skip[m.name] {
			r.fail(m, hostErr(ErrNotPresent, "network.interface.%s: %v", m.name, ErrNotPresent))
		}
		return
	}
	if !m.alias && !r.c.p.Network.Discover.Lists(link.DeviceKind()) {
		r.fail(m, hostErr(ErrNotListed, "network.interface.%s is a %s device, which [network.discover].kinds does not list",
			m.name, link.DeviceKind()))
	}
}

// adopt decides what to do with a device already holding m's name: keep it
// when it is what the plan wants, delete it when it is one this daemon made
// and it has changed, and leave it — failing m — when it is someone else's.
// It reports whether m still has to be created.
func (r *run) adopt(m *member, link platform.Link, fits bool, want string) bool {
	if fits {
		r.c.made[m.name] = true
		return false
	}
	if !r.c.made[m.name] {
		r.fail(m, hostErr(ErrNameTaken, "network.interface.%s: a %s device by that name exists and is not %s",
			m.name, link.DeviceKind(), want))
		return false
	}
	if err := r.c.nl.LinkDel(link.Index); err != nil {
		r.fail(m, opErr(m, "delete the old device", err))
		return false
	}
	log.Info().Str("interface", m.name).Msg("netctl: deleted a device this daemon made, to create it again as the setting has it")
	return true
}

// ensureBridge creates bridge m with the setting's mac in the same message,
// so udev never gets to give it one of its own. A bridge that is there
// already, one made before or one found on the host and taken on, gets the
// setting's mac when it has another; that changes nothing else on it.
func (r *run) ensureBridge(m *member) {
	mac := wantMAC(m)
	if link, ok := r.lookup(m); ok {
		if !r.adopt(m, link, link.Kind == config.KindBridge, "a bridge") {
			if !r.skip[m.name] {
				r.bridgeMAC(m, link, mac)
			}
			return
		}
	} else if r.skip[m.name] {
		return
	}
	if err := r.c.nl.LinkAddBridge(m.device, mac); err != nil {
		r.fail(m, opErr(m, "create bridge", err))
		return
	}
	r.c.made[m.name] = true
	log.Info().Str("interface", m.name).Stringer("mac", mac).Msg("netctl: created bridge")
}

// wantMAC is the setting's mac for bridge m, nil when it has none.
func wantMAC(m *member) net.HardwareAddr {
	if m.want.MAC == "" {
		return nil
	}
	mac, err := config.ParseMAC(m.want.MAC)
	if err != nil {
		return nil
	}
	return mac
}

// bridgeMAC gives bridge m the mac when it has another. A refusal is the
// converge's error, and the bridge is converged all the same: it works with
// whatever address it has.
func (r *run) bridgeMAC(m *member, link platform.Link, mac net.HardwareAddr) {
	if mac == nil || link.MAC == mac.String() {
		return
	}
	if err := r.c.nl.LinkSetMAC(link.Index, mac); err != nil {
		r.errs = append(r.errs, refused(m.name, "set the mac "+mac.String(), err))
		return
	}
	log.Info().Str("interface", m.name).Str("from", link.MAC).Stringer("to", mac).Msg("netctl: bridge mac set")
}

func (r *run) ensureVlan(m *member) {
	parent := r.pl.members[m.want.Parent]
	if parent == nil || r.skip[parent.name] {
		r.fail(m, hostErr(ErrNotPresent, "network.interface.%s: its parent %s is %v", m.name, m.want.Parent, ErrNotPresent))
		return
	}
	pl, ok := r.lookup(parent)
	if !ok {
		r.fail(m, hostErr(ErrNotPresent, "network.interface.%s: its parent %s is %v", m.name, m.want.Parent, ErrNotPresent))
		return
	}
	if link, ok := r.lookup(m); ok {
		fits := link.Kind == config.KindVlan && link.ParentIndex == pl.Index && link.VlanID == m.want.VlanID
		want := fmt.Sprintf("vlan %d on %s", m.want.VlanID, m.want.Parent)
		if !r.adopt(m, link, fits, want) {
			return
		}
	} else if r.skip[m.name] {
		return
	}
	if err := r.c.nl.LinkAddVlan(m.device, pl.Index, m.want.VlanID); err != nil {
		r.fail(m, opErr(m, "create vlan", err))
		return
	}
	r.c.made[m.name] = true
	log.Info().Str("interface", m.name).Str("parent", m.want.Parent).Int("vlan_id", m.want.VlanID).Msg("netctl: created vlan")
}

// ensurePorts puts the declared ports into bridge m and takes out any other.
func (r *run) ensurePorts(m *member) {
	br, ok := r.lookup(m)
	if !ok {
		return
	}
	want := map[int]bool{}
	for _, name := range m.want.Ports {
		port := r.pl.members[name]
		if port == nil || r.skip[port.name] {
			continue
		}
		link, ok := r.lookup(port)
		if !ok {
			r.fail(port, hostErr(ErrNotPresent, "network.interface.%s: port %s is %v", m.name, name, ErrNotPresent))
			continue
		}
		want[link.Index] = true
		if link.MasterIndex == br.Index {
			continue
		}
		if err := r.c.nl.LinkSetMaster(link.Index, br.Index); err != nil {
			r.fail(port, opErr(port, "add to bridge "+m.name, err))
			continue
		}
		log.Info().Str("interface", name).Str("bridge", m.name).Msg("netctl: added port to bridge")
	}
	links, err := r.c.nl.LinkList()
	if err != nil {
		r.errs = append(r.errs, opErr(m, "list links", err))
		return
	}
	for _, l := range links {
		if l.MasterIndex != br.Index || want[l.Index] {
			continue
		}
		if err := r.c.nl.LinkSetMaster(l.Index, 0); err != nil {
			r.errs = append(r.errs, opErr(m, "take a port out", err))
			continue
		}
		log.Info().Str("bridge", m.name).Str("device", l.Name).Msg("netctl: took a port the setting does not have out of the bridge")
	}
}

// links sets every member up, applies MTUs in dependency order, and
// converges addresses; then takes every device managed for the first time
// over from the template entries of [network.takeover].
func (r *run) links() {
	all, err := r.c.nl.AddrDump()
	if err != nil {
		r.errs = append(r.errs, fmt.Errorf("network: list addresses: %w", err))
		return
	}
	r.addrs = map[int][]platform.Addr{}
	for _, a := range all {
		r.addrs[a.LinkIndex] = append(r.addrs[a.LinkIndex], a)
	}
	for _, m := range r.pl.ordered() {
		if !r.in(m) || r.skip[m.name] {
			continue
		}
		if err := r.link(m); err != nil {
			r.fail(m, err)
			continue
		}
		r.c.takeOverDevice(m.device)
	}
}

func (r *run) link(m *member) error {
	link, ok := r.lookup(m)
	if !ok {
		return hostErr(ErrNotPresent, "network.interface.%s: %v", m.name, ErrNotPresent)
	}
	h := r.hold(m, link)
	logger := log.With().Str("interface", m.name).Str("device", m.device).Logger()

	// A device under a new ifindex is a new device — created, or recreated
	// after it was deleted — and setting it up is part of making it, not a
	// correction.
	fresh := r.c.seenIndex[m.device] != link.Index
	r.c.seenIndex[m.device] = link.Index
	// The interface's own kernel parameters go in before the link comes up
	// and before its addresses do.
	if err := r.ownConf(m); err != nil {
		return err
	}
	// So does a NIC's speed: set after the link is up, it would negotiate
	// twice. A disabled NIC gets it too. A strict run fails on a refusal; a
	// lenient one reports it and converges the rest of the interface.
	if err := r.linkSettings(m, link); err != nil {
		if !r.lenient {
			return err
		}
		log.Error().Err(err).Str("interface", m.name).Str("device", m.device).
			Msg("netctl: the link settings could not be set; converging the rest")
		r.errs = append(r.errs, err)
	}
	// A disabled interface keeps none of its addresses. They come off while
	// the link is still up: setting it down takes the IPv6 ones away by
	// itself, and they would otherwise be removed from under the converge.
	on := m.want.On()
	if !on {
		if err := r.c.convergeAddrs(m, link, r.addrs[link.Index], h, nil); err != nil {
			return err
		}
	}
	if err := r.upDown(m, link, fresh); err != nil {
		return err
	}
	// Zero means "not managed": the device keeps whatever MTU it has. Setting
	// 0 would be refused by the kernel, and quietly setting 1500 would be a
	// hidden default.
	switch {
	case m.kind == config.KindBridge && m.want.MTU != 0:
		if err := r.bridgeMTU(m, link); err != nil {
			return err
		}
	case m.want.MTU != 0 && link.MTU != m.want.MTU:
		if err := r.c.nl.LinkSetMTU(link.Index, m.want.MTU); err != nil {
			if errors.Is(err, unix.ERANGE) && m.kind == config.KindVlan {
				return hostErr(ErrMTU, "network.interface.%s.mtu %d is larger than the mtu of its parent %s",
					m.name, m.want.MTU, m.want.Parent)
			}
			return mtuErr(m, m.name, m.want.MTU, err)
		}
		logger.Info().Int("from", link.MTU).Int("to", m.want.MTU).Msg("netctl: mtu set")
	}
	// An MTU raised to 1280 or more starts IPv6 on the device, and with it
	// the parameters it had nowhere to go before.
	if m.want.MTU != 0 && link.MTU != m.want.MTU {
		if err := r.ownConf(m); err != nil {
			return err
		}
	}
	if !on {
		return nil
	}
	return r.c.convergeAddrs(m, link, r.addrs[link.Index], h, m.want.IPs)
}

// linkSettings gives a NIC the autoneg, speed and duplex the setting has,
// when it has them. The NIC's are read first and only set when they differ:
// each set makes the link negotiate again, which drops it for a moment.
//
// What the driver reports can differ from the setting while the NIC is set
// as it says: many drivers do not report a forced speed while there is no
// link, and some take a setting another way — igb takes 1000/full forced as
// autonegotiation advertising 1000/full alone. Such a NIC is left alone when
// this daemon set this very device to the same setting last and the NIC
// still has what the driver reported right after (see
// platform.LinkSettings.SameSettingsFor); otherwise, and once after a start,
// it is set.
//
// A speed and duplex the NIC reports no mode for is not sent to the driver.
// One the driver refuses, the NIC is put back as it was read (see
// putBackLink), and what was kept of it stays when it is.
func (r *run) linkSettings(m *member, link platform.Link) error {
	want, ok := m.want.LinkWant()
	if !ok || m.kind != "" {
		delete(r.c.linkSet, m.device)
		return nil
	}
	cur, err := r.c.nl.LinkSettings(m.device)
	if errors.Is(err, platform.ErrLinkNotFound) {
		return hostErr(ErrNotPresent, "network.interface.%s: %v", m.name, ErrNotPresent)
	}
	if errors.Is(err, platform.ErrLinkSettingsUnsupported) {
		return hostErr(ErrRefused, "network.interface.%s: its driver has no link settings, so it cannot be set to %v", m.name, want)
	}
	if err != nil {
		return opErr(m, "read the link settings", err)
	}
	next, changed, err := cur.Adjust(want)
	if err != nil {
		return hostErr(ErrRefused, "network.interface.%s: cannot be set to %v: %v", m.name, want, err)
	}
	if !changed {
		r.c.linkSet[m.device] = linkSet{want: want, index: link.Index, read: cur}
		return nil
	}
	last, kept := r.c.linkSet[m.device]
	if kept && last.want == want && last.index == link.Index && cur.SameSettingsFor(last.read, want) {
		return nil
	}
	delete(r.c.linkSet, m.device)
	if err := r.c.nl.SetLinkSettings(m.device, next); err != nil {
		var errno unix.Errno
		if !errors.As(err, &errno) && !errors.Is(err, platform.ErrLinkSettingsUnsupported) {
			return opErr(m, "set the link settings", err)
		}
		refused := fmt.Sprintf("network.interface.%s: the driver refused %v: %v", m.name, want, linkCause(err))
		if err := r.putBackLink(m, cur); err != nil {
			return hostErr(ErrRefused, "%s; %v", refused, err)
		}
		if kept {
			r.c.linkSet[m.device] = last
		}
		return hostErr(ErrRefused, "%s", refused)
	}
	// What the driver has once set is what the next converge compares with.
	// Unread, nothing is kept and the next converge sets it again.
	line := log.Info().Str("interface", m.name).Stringer("link", want)
	if after, err := r.c.nl.LinkSettings(m.device); err != nil {
		line = line.AnErr("read_back", err)
	} else {
		r.c.linkSet[m.device] = linkSet{want: want, index: link.Index, read: after}
		if !after.SameSettingsFor(next, want) {
			line = line.Stringer("reported", after)
		}
	}
	line.Msg("netctl: link settings set")
	return nil
}

// putBackLink puts a NIC whose driver refused a setting back to was, its
// settings as read before: a driver may change them on its way to refusing —
// igb turns autonegotiation off first. It writes only when they differ, which
// makes the link negotiate again. The error says how the NIC is not back.
func (r *run) putBackLink(m *member, was platform.LinkSettings) error {
	now, err := r.c.nl.LinkSettings(m.device)
	if err == nil && now.SameSettings(was) {
		return nil
	}
	if !was.Restorable() {
		if err != nil {
			return fmt.Errorf("the NIC may not be back as it was (%v): its link settings could not be read: %v", was, err)
		}
		return fmt.Errorf("the NIC is not back as it was (%v): it reads %v, and a speed the driver did not report cannot be written back", was, now)
	}
	if err := r.c.nl.SetLinkSettings(m.device, was); err != nil {
		return fmt.Errorf("the NIC is not back as it was (%v): putting it back failed: %v", was, linkCause(err))
	}
	now, err = r.c.nl.LinkSettings(m.device)
	switch {
	case err != nil:
		return fmt.Errorf("the NIC may not be back as it was (%v): put back, its link settings could not be read: %v", was, err)
	case !now.SameSettings(was):
		return fmt.Errorf("the NIC is not back as it was (%v): put back, it reads %v", was, now)
	}
	log.Info().Str("interface", m.name).Stringer("link", was).Msg("netctl: link settings put back after the driver refused")
	return nil
}

// linkCause is the reason in an error from setting the link settings,
// without the device the platform puts in front.
func linkCause(err error) error {
	if cause := errors.Unwrap(err); cause != nil {
		return cause
	}
	return err
}

// linkSet is the link this daemon last had a device on, by its ifindex — a
// device made again is another — with the settings the driver reported then.
type linkSet struct {
	want  platform.LinkWant
	index int
	read  platform.LinkSettings
}

// ownConf writes m's own kernel parameters. A refusal fails m in a strict
// run; a lenient one logs it and carries on with the interface.
func (r *run) ownConf(m *member) error {
	err := r.memberConf(m)
	if err == nil || !r.lenient {
		return err
	}
	log.Error().Err(err).Str("interface", m.name).Str("device", m.device).
		Msg("netctl: a kernel parameter of the interface could not be written; converging the rest")
	return nil
}

// upDown sets the link up or down as the setting has it. In a relink of a
// device that has been there all along — so something else changed its
// IFF_UP — the flap guard may hold the correction back. A fresh device is
// set as the setting has it every time, however often it comes back.
func (r *run) upDown(m *member, link platform.Link, fresh bool) error {
	on := m.want.On()
	if link.AdminUp() == on || r.only != nil && !fresh && !r.c.mayCorrect(m) {
		return nil
	}
	logger := log.With().Str("interface", m.name).Str("device", m.device).Logger()
	if on {
		if err := r.c.nl.LinkSetUp(link.Index); err != nil {
			return opErr(m, "set up", err)
		}
		logger.Info().Msg("netctl: link set up")
		return nil
	}
	if err := r.c.nl.LinkSetDown(link.Index); err != nil {
		return opErr(m, "set down", err)
	}
	logger.Info().Msg("netctl: link set down; the interface is disabled")
	return nil
}

// The flap guard: an interface whose up / down has been corrected after a
// link event more than flapLimit times in flapWindow is something else's to
// fight over, and correcting it again would only keep the two going. Fixed,
// like Settle: no operator has a reason to tune it.
const (
	flapWindow = 60 * time.Second
	flapLimit  = 5
)

// mayCorrect counts one more up / down correction of m and reports whether it
// may go ahead. Once the guard trips, m's up / down is left alone — its
// addresses and routes are still converged — until the next change to the
// setting, or a restart.
func (c *Controller) mayCorrect(m *member) bool {
	if c.stopped[m.device] {
		return false
	}
	now := c.now()
	recent := slices.DeleteFunc(c.flaps[m.device], func(at time.Time) bool { return now.Sub(at) >= flapWindow })
	if len(recent) >= flapLimit {
		c.stopped[m.device] = true
		c.flaps[m.device] = recent
		log.Error().Str("interface", m.name).Str("device", m.device).
			Msgf("netctl: %s keeps being set up or down by something else; no longer correcting it until the next setting change", m.name)
		return false
	}
	c.flaps[m.device] = append(recent, now)
	return true
}

// hold returns what this daemon has done to m's device, starting the record
// — with what the device has now — the first time it is converged.
func (r *run) hold(m *member, link platform.Link) *holding {
	if h := r.c.held[m.device]; h != nil {
		return h
	}
	h := &holding{addedAddrs: map[netip.Prefix]bool{}, addedRoutes: map[routeID]bool{}}
	for _, a := range r.addrs[link.Index] {
		if managedAddr(a) {
			h.foundAddrs = append(h.foundAddrs, a)
		}
	}
	if routes, err := r.c.nl.RouteList(); err == nil {
		for _, rt := range routes {
			if rt.LinkIndex == link.Index && managedRoute(rt) {
				h.foundRoutes = append(h.foundRoutes, rt)
			}
		}
	}
	r.c.held[m.device] = h
	return h
}

// bridgeMTU sets a bridge's MTU on every port first, then on the bridge: the
// kernel keeps the two apart, and a bridge above its ports silently drops
// every frame too big for them.
func (r *run) bridgeMTU(m *member, br platform.Link) error {
	mtu := m.want.MTU
	for _, name := range m.want.Ports {
		port := r.pl.members[name]
		if port == nil || r.skip[port.name] {
			continue
		}
		link, ok := r.lookup(port)
		if !ok || link.MTU == mtu {
			continue
		}
		if err := r.c.nl.LinkSetMTU(link.Index, mtu); err != nil {
			if errors.Is(err, unix.ERANGE) && port.kind == config.KindVlan {
				return hostErr(ErrMTU, "network.interface.%s.mtu %d is larger than the mtu of %s, the parent of its port %s",
					m.name, mtu, port.want.Parent, name)
			}
			return mtuErr(port, m.name, mtu, err)
		}
		log.Info().Str("interface", name).Int("to", mtu).Str("bridge", m.name).Msg("netctl: port mtu set to the bridge's")
	}
	// The ports may have pulled a bridge that was never set by hand along.
	if cur, ok := r.lookup(m); ok {
		br = cur
	}
	if br.MTU == mtu {
		return nil
	}
	if err := r.c.nl.LinkSetMTU(br.Index, mtu); err != nil {
		return mtuErr(m, m.name, mtu, err)
	}
	log.Info().Str("interface", m.name).Int("from", br.MTU).Int("to", mtu).Msg("netctl: mtu set")
	return nil
}

// convergeAddrs makes have, the addresses on link, exactly ips, and keeps h's
// record of which ones this daemon added.
func (c *Controller) convergeAddrs(m *member, link platform.Link, have []platform.Addr, h *holding, ips []string) error {
	logger := log.With().Str("interface", m.name).Str("device", m.device).Logger()
	wanted := make(map[netip.Prefix]bool, len(ips))
	for _, cidr := range ips {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return fmt.Errorf("network.interface.%s.ips: %w", m.name, err)
		}
		wanted[p] = true
	}
	present := map[netip.Prefix]bool{}
	for _, a := range have {
		present[a.Prefix] = true
		if wanted[a.Prefix] || !managedAddr(a) {
			continue
		}
		if err := c.nl.AddrDel(a); err != nil && !gone(err) {
			return refused(m.name, "remove "+a.Prefix.String(), err)
		}
		delete(h.addedAddrs, a.Prefix)
		logger.Info().Stringer("ip", a.Prefix).Msg("netctl: removed address")
	}
	for _, cidr := range ips {
		p := netip.MustParsePrefix(cidr)
		if present[p] {
			continue
		}
		if err := c.nl.AddrAdd(link.Index, p); err != nil {
			return refused(m.name, "add "+p.String(), err)
		}
		h.addedAddrs[p] = true
		logger.Info().Stringer("ip", p).Msg("netctl: added address")
	}
	return nil
}

func managedAddr(a platform.Addr) bool {
	if a.Scope != unix.RT_SCOPE_UNIVERSE {
		return false
	}
	return a.Prefix.Addr().Is4() || a.Permanent()
}
