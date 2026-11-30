package netctl

import (
	"cmp"
	"maps"
	"slices"

	"systemcore/internal/config"
)

// member is one managed interface, by the name it is known by.
type member struct {
	name   string
	device string
	// alias is true for a NIC known by an alternative name.
	alias bool
	// kind is the setting's: "" for a device that exists on its own, or
	// vlan / bridge for one this daemon creates.
	kind string
	// want is the setting entry. It is zero for an interface managed only
	// for having an alternative name or being a parent or port, which then
	// gets no addresses.
	want config.SettingInterface
	// bridge is the bridge this interface is a port of, if any.
	bridge string
}

// created reports a VLAN or bridge, which this daemon creates and deletes.
func (m *member) created() bool { return m.kind == config.KindVlan || m.kind == config.KindBridge }

// plan is the managed interfaces of one setting: every alternative name,
// every setting entry, and every parent and port those name.
type plan struct {
	members  map[string]*member
	byDevice map[string]string
}

func newPlan(p *config.Params, s *config.Setting) *plan {
	pl := &plan{members: map[string]*member{}, byDevice: map[string]string{}}
	add := func(name string) *member {
		if m, ok := pl.members[name]; ok {
			return m
		}
		// Validation keeps every other unusable name out of the setting.
		n, ok := p.Network.Resolve(name)
		if !ok {
			return nil
		}
		m := &member{name: name, device: n.Device, alias: n.Alias}
		pl.members[name] = m
		pl.byDevice[n.Device] = name
		return m
	}
	for name := range p.Network.Physical {
		add(name)
	}
	if s == nil {
		return pl
	}
	for name, ifc := range s.Network.Interface {
		if m := add(name); m != nil {
			m.kind, m.want = ifc.Kind, ifc
		}
	}
	for name, ifc := range s.Network.Interface {
		switch ifc.Kind {
		case config.KindVlan:
			add(ifc.Parent)
		case config.KindBridge:
			for _, port := range ifc.Ports {
				if m := add(port); m != nil {
					m.bridge = name
				}
			}
		}
	}
	return pl
}

// ordered returns the members in the order they are converged in, which is
// the order MTUs have to be set in: devices that exist on their own, VLANs on
// them, bridges, VLANs on bridges. A VLAN cannot be raised above its parent,
// and a bridge's MTU goes onto its ports before the bridge itself.
func (pl *plan) ordered() []*member {
	rank := func(m *member) int {
		switch m.kind {
		case "":
			return 0
		case config.KindBridge:
			return 2
		}
		if parent := pl.members[m.want.Parent]; parent != nil && parent.kind == config.KindBridge {
			return 3
		}
		return 1
	}
	out := slices.Collect(maps.Values(pl.members))
	slices.SortFunc(out, func(a, b *member) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.name, b.name))
	})
	return out
}

// affected returns the named members and every member that depends on one of
// them, so a relink of a parent also creates the VLANs it carries and a port
// coming back is put back into its bridge.
func (pl *plan) affected(names []string) map[string]bool {
	out := map[string]bool{}
	var visit func(name string)
	visit = func(name string) {
		m, ok := pl.members[name]
		if !ok || out[name] {
			return
		}
		out[name] = true
		if m.bridge != "" {
			visit(m.bridge)
		}
		for _, o := range pl.members {
			if o.kind == config.KindVlan && o.want.Parent == name {
				visit(o.name)
			}
		}
	}
	for _, name := range names {
		visit(name)
	}
	return out
}

// Planned is one interface a daemon started with a setting would manage,
// as systemcore -check lists it.
type Planned struct {
	Name   string
	Device string
	// Kind is "" for a device that exists on its own, or vlan / bridge.
	Kind    string
	Enabled bool
	// IPs are the addresses the interface would have: none when it is
	// disabled, and every other address on it is removed.
	IPs []string
}

// Plan returns the interfaces a daemon started with s would manage, in the
// order it converges them.
func Plan(p *config.Params, s *config.Setting) []Planned {
	var out []Planned
	for _, m := range newPlan(p, s).ordered() {
		pl := Planned{Name: m.name, Device: m.device, Kind: m.kind, Enabled: m.want.On()}
		if pl.Enabled {
			pl.IPs = m.want.IPs
		}
		out = append(out, pl)
	}
	return out
}
