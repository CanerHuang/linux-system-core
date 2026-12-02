package netctl

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/rs/zerolog/log"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

// InterfaceState is one interface as the API reports it: what the setting
// says next to the link's live state.
type InterfaceState struct {
	Name string
	// Device is the kernel's name, reported only for an interface without
	// an alternative name: one that has one is known by it alone.
	Device string
	// Kind is the setting's: "" for a device that exists on its own, or
	// vlan / bridge. DeviceKind is what the kernel says the device is
	// (physical, loopback, veth, ...), empty when it is not present.
	Kind       string
	DeviceKind string
	Parent     string
	VlanID     int
	Ports      []string
	// Managed is false for a listed device nothing has configured yet.
	Managed bool
	// Enabled is the setting's; AdminUp is what the link is.
	Enabled bool
	IPs     []string
	Control bool
	// IPForward, AcceptRA and DisableIPv6 are the setting's, nil when it
	// leaves them to the kernel; not what the kernel holds.
	IPForward   *int
	AcceptRA    *int
	DisableIPv6 *int
	// MTUSetting is the setting's mtu, 0 when it leaves the MTU alone; MTU
	// below is the kernel's.
	MTUSetting int
	// Autoneg, Speed and Duplex are the setting's link settings; nil, 0 and
	// "" when it leaves the link alone.
	Autoneg *bool
	Speed   int
	Duplex  string

	// Present is false when the device does not exist; the rest of the live
	// fields are then zero and OperStatus is "notpresent".
	Present    bool
	MTU        int
	AdminUp    bool
	Carrier    bool
	OperStatus string
	// MAC is the device's address as the kernel has it, whatever the
	// setting says.
	MAC string
	// LinkSpeed (Mb/s), LinkDuplex and LinkModes are what a physical NIC's
	// driver reports: the speed and duplex the link runs at, and the modes
	// it can run at, "1000/full" and so on from the slowest. Zero and empty
	// for anything else, or when the driver says nothing.
	LinkSpeed  int
	LinkDuplex string
	LinkModes  []string

	// device, index and stats are the device's, for Counters.
	device string
	index  int
	stats  platform.LinkStats
}

// State reads every managed interface, and then every device that is listed
// but not managed yet: without an alternative name, not the device behind
// one, not hidden, and of a kind [network.discover] lists. A device that
// cannot be read is reported as not present rather than failing the whole
// call: one missing NIC should not hide the others.
func (c *Controller) State(s *config.Setting) []InterfaceState {
	links, err := c.nl.LinkList()
	if err != nil {
		log.Warn().Err(err).Msg("netctl: cannot list links; reporting every interface as not present")
	}
	states := c.stateOf(s, links)
	for i := range states {
		c.linkState(&states[i])
	}
	return states
}

// linkState reads a present physical NIC's link settings into st; a driver
// that has none, or a read that fails, leaves them zero.
func (c *Controller) linkState(st *InterfaceState) {
	if !st.Present || st.DeviceKind != "physical" {
		return
	}
	ls, err := c.nl.LinkSettings(st.device)
	if err != nil {
		return
	}
	st.LinkSpeed, st.LinkDuplex = ls.Speed, ls.Duplex
	for _, m := range ls.Supported.Modes() {
		st.LinkModes = append(st.LinkModes, m.String())
	}
}

// Counters is one interface's kernel counters, for the resource sample.
type Counters struct {
	// Name is the one State reports the interface by, or for a device
	// [monitor] extra_interfaces lists, its device name.
	Name string
	// Present is false when the device is not there; the rest is then zero.
	Present bool
	// Index is the device's ifindex: a device made again under the same name
	// has a new one.
	Index int
	Stats platform.LinkStats
	// Carrier and DeviceKind are as State has them.
	Carrier    bool
	DeviceKind string
	// SpeedMbps is the speed a physical NIC's link runs at; 0 for any other
	// device, one without a link, or a driver that does not say.
	SpeedMbps int
	// MonitorOnly marks a device [monitor] extra_interfaces lists: it is
	// not one of State's interfaces.
	MonitorOnly bool
}

// Counters lists, in State's order and by State's names, every interface's
// counters, from one link dump, and after them every other device [monitor]
// extra_interfaces lists, by device name. A dump that fails is logged at
// debug level, every interface then not present: the resource sample runs
// every cpu_sample_interval and must not fill the log.
//
// The speed is asked of the physical NICs that have a link, and of nothing
// else: one ioctl each.
func (c *Controller) Counters(s *config.Setting) []Counters {
	links, err := c.nl.LinkList()
	if err != nil {
		log.Debug().Err(err).Msg("netctl: cannot list links for their counters")
	}
	states := c.stateOf(s, links)
	out := make([]Counters, 0, len(states))
	listed := map[string]bool{}
	for _, st := range states {
		out = append(out, c.counters(st.Name, st.Present, st.device, st.index, st.stats, st.Carrier, st.DeviceKind))
		if st.Present {
			listed[st.device] = true
		}
	}
	if len(c.p.Monitor.ExtraInterfaces) == 0 {
		return out
	}
	var extra []Counters
	n := c.p.Network
	for _, l := range links {
		// The device behind an alternative name is known by that name alone,
		// here too.
		if listed[l.Name] || n.Hidden(l.Name) || !c.p.Monitor.Extra(l.Name) {
			continue
		}
		u := c.counters(l.Name, true, l.Name, l.Index, l.Stats, l.Carrier(), l.DeviceKind())
		u.MonitorOnly = true
		extra = append(extra, u)
	}
	slices.SortFunc(extra, func(a, b Counters) int { return cmpString(a.Name, b.Name) })
	return append(out, extra...)
}

func (c *Controller) counters(name string, present bool, device string, index int, stats platform.LinkStats,
	carrier bool, kind string) Counters {
	u := Counters{Name: name, Present: present}
	if !present {
		return u
	}
	u.Index, u.Stats, u.Carrier, u.DeviceKind = index, stats, carrier, kind
	if carrier && kind == "physical" {
		if ls, err := c.nl.LinkSettings(device); err == nil {
			u.SpeedMbps = ls.Speed
		}
	}
	return u
}

func (c *Controller) stateOf(s *config.Setting, links []platform.Link) []InterfaceState {
	pl := newPlan(c.p, s)
	byName := make(map[string]platform.Link, len(links))
	for _, l := range links {
		byName[l.Name] = l
	}

	out := make([]InterfaceState, 0, len(pl.members))
	for _, name := range sortedKeys(pl.members) {
		m := pl.members[name]
		st := InterfaceState{
			Name:        name,
			Kind:        m.kind,
			Parent:      m.want.Parent,
			VlanID:      m.want.VlanID,
			Ports:       slices.Clone(m.want.Ports),
			Managed:     true,
			Enabled:     m.want.On(),
			IPs:         slices.Clone(m.want.IPs),
			Control:     true,
			IPForward:   m.want.IPForward,
			AcceptRA:    m.want.AcceptRA,
			DisableIPv6: m.want.DisableIPv6,
			MTUSetting:  m.want.MTU,
			Autoneg:     m.want.Autoneg,
			Speed:       m.want.Speed,
			Duplex:      m.want.Duplex,
			OperStatus:  "notpresent",
		}
		if m.alias {
			st.Control = c.p.Network.Physical[name].Controlled()
		} else {
			st.Device = m.device
		}
		if link, ok := byName[m.device]; ok {
			live(&st, link)
		}
		out = append(out, st)
	}
	var listed []InterfaceState
	for _, l := range links {
		if _, managed := pl.byDevice[l.Name]; managed || !c.listable(l) {
			continue
		}
		st := InterfaceState{Name: l.Name, Device: l.Name, Control: true, Enabled: true}
		live(&st, l)
		listed = append(listed, st)
	}
	slices.SortFunc(listed, func(a, b InterfaceState) int { return cmpString(a.Name, b.Name) })
	return append(out, listed...)
}

func live(st *InterfaceState, l platform.Link) {
	st.Present = true
	st.DeviceKind = l.DeviceKind()
	st.MTU = l.MTU
	st.AdminUp = l.AdminUp()
	st.Carrier = l.Carrier()
	st.OperStatus = l.OperStatus()
	st.MAC = l.MAC
	st.device = l.Name
	st.index = l.Index
	st.stats = l.Stats
}

// listable reports a device that may appear under its own name: it is not
// known by an alternative name, its name is not one, Hide does not match it,
// and its kind is listed.
func (c *Controller) listable(l platform.Link) bool {
	n := c.p.Network
	if _, taken := n.Physical[l.Name]; taken || n.Hidden(l.Name) || n.Discover.Hides(l.Name) {
		return false
	}
	return n.Discover.Lists(l.DeviceKind())
}

func cmpString(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// Settle is how long link events are gathered before anything acts on them:
// the NetworkStateStream push, and the converge of a link that came back. A
// flapping cable or a driver reset produces a burst; acting once on where it
// settled is enough. Fixed on purpose: no operator has a reason to tune it.
const Settle = 200 * time.Millisecond

// LinkEvent is what Watch reports about one interface.
type LinkEvent struct {
	Name string
	// Managed is false for a listed device nothing has configured yet; such
	// events only matter to someone showing the list.
	Managed bool
	// Kind is the setting's for a managed interface: "", vlan or bridge.
	Kind string
	// Enabled is the setting's for a managed interface.
	Enabled bool
	// Present is false once the device is gone: an RTM_DELLINK for it, or a
	// re-read that cannot find it.
	Present bool
	// Link is the device as the event or the re-read found it; zero when
	// Present is false.
	Link platform.Link
}

// Watch calls notify with every link change on a managed interface or a
// listed device until ctx ends. Whenever the stream starts or loses events,
// every managed interface is re-read and reported, present or not, so a
// receiver that keeps the last event per name never holds a stale one for
// long.
//
// Which devices are managed is read per event, from what the last converge
// planned, so an interface added or deleted by a change is picked up without
// restarting the watch.
func (c *Controller) Watch(ctx context.Context, notify func(LinkEvent)) error {
	events, err := c.nl.WatchLinks(ctx)
	if err != nil {
		return err
	}
	for ev := range events {
		if ev.Resync {
			c.reread(notify)
			continue
		}
		link := ev.Link
		if ev.Deleted {
			link = platform.Link{}
		}
		pl := c.managed.Load()
		if name, ok := pl.byDevice[ev.Link.Name]; ok {
			m := pl.members[name]
			notify(LinkEvent{Name: name, Managed: true, Kind: m.kind, Enabled: m.want.On(), Present: !ev.Deleted, Link: link})
			continue
		}
		if c.listable(ev.Link) {
			notify(LinkEvent{Name: ev.Link.Name, Present: !ev.Deleted, Link: link})
		}
	}
	return ctx.Err()
}

func (c *Controller) reread(notify func(LinkEvent)) {
	pl := c.managed.Load()
	for _, name := range sortedKeys(pl.members) {
		m := pl.members[name]
		link, err := c.nl.LinkByName(m.device)
		if err != nil && !errors.Is(err, platform.ErrLinkNotFound) {
			log.Warn().Err(err).Str("interface", name).Str("device", m.device).Msg("netctl: cannot re-read the link after a resync")
			continue
		}
		notify(LinkEvent{Name: name, Managed: true, Kind: m.kind, Enabled: m.want.On(), Present: err == nil, Link: link})
	}
	links, err := c.nl.LinkList()
	if err != nil {
		log.Warn().Err(err).Msg("netctl: cannot list links after a resync")
		return
	}
	for _, l := range links {
		if _, managed := pl.byDevice[l.Name]; !managed && c.listable(l) {
			notify(LinkEvent{Name: l.Name, Present: true, Link: l})
		}
	}
}
