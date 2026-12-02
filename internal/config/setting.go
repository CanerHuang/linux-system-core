package config

import (
	"fmt"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"systemcore/internal/platform"
)

// Setting is the whole read-write file. Its shape mirrors the [default_setting]
// block in params.
//
// Instances are treated as immutable once published by the Store: readers hold
// a snapshot and must not modify it. Update works on a Clone and swaps the
// pointer, which is why no handler needs rollback logic — a failed change just
// drops the clone.
type Setting struct {
	Network  SettingNetwork            `toml:"network"`
	Route    []SettingRoute            `toml:"route"`
	Firewall SettingFirewall           `toml:"firewall"`
	DNS      SettingDNS                `toml:"dns"`
	Hostname SettingHostname           `toml:"hostname"`
	Timezone SettingTimezone           `toml:"timezone"`
	Service  map[string]SettingService `toml:"service"`
}

type SettingNetwork struct {
	// Interface is keyed by the name the interface is known by: the
	// alternative name of a physical NIC that has one, the device name of one
	// that has none, or the device name of a VLAN or bridge this daemon
	// creates.
	Interface map[string]SettingInterface `toml:"interface"`
}

// Interface kinds a setting entry can declare. A physical NIC leaves Kind
// empty: it exists on its own and is only configured.
const (
	KindVlan   = "vlan"
	KindBridge = "bridge"
)

// SettingInterface is one interface. IPs is a mixed-family list: v4 and v6
// prefixes share one array and the family is read off each value, the same
// convention firewall sources use.
//
// Kind, Parent, VlanID and Ports describe an interface this daemon creates;
// see Setting.Validate for which belong to which kind.
type SettingInterface struct {
	// Enabled false keeps the interface down with none of its addresses on
	// it; ips, mtu and routes stay in the setting for when it is enabled
	// again. Left out it is true, and it is only written out when false.
	// Read it through On.
	Enabled *bool `toml:"enabled,omitempty"`

	Kind string `toml:"kind,omitempty"`
	// Parent and VlanID make a VLAN: the interface it is tagged on, by its
	// network name, and the 802.1Q id.
	Parent string `toml:"parent,omitempty"`
	VlanID int    `toml:"vlan_id,omitempty"`
	// Ports are a bridge's members, by network name.
	Ports []string `toml:"ports,omitempty"`

	IPs []string `toml:"ips"`
	// MTU 0, or the line left out, means the kernel MTU is not touched and
	// the NIC keeps its own default. There is no way back to 0 through the
	// API once a value is set; writing the NIC default (1500) has the same
	// effect.
	MTU int `toml:"mtu,omitempty"`
	// MAC is a bridge's address, six pairs of hex digits separated by
	// colons. Every bridge has one in the setting file: one that lacks it is
	// given a random one when the file is loaded or written, and a bridge
	// keeps it across restarts. No other kind has one here.
	MAC string `toml:"mac,omitempty"`
	// Autoneg, Speed (Mb/s) and Duplex set a NIC's link: autoneg = true
	// alone autonegotiates every mode the NIC has; with speed and duplex it
	// advertises those alone; autoneg = false forces them. All left out, the
	// link is not touched. No other kind has them.
	Autoneg *bool  `toml:"autoneg,omitempty"`
	Speed   int    `toml:"speed,omitempty"`
	Duplex  string `toml:"duplex,omitempty"`

	// IPForward, AcceptRA and DisableIPv6 are the kernel's per-device
	// net.ipv4.conf.<device>.forwarding, net.ipv6.conf.<device>.accept_ra and
	// disable_ipv6, by its numbers. Left out (nil) the kernel's value is not
	// touched, and only a set one is written to the file.
	IPForward   *int `toml:"ip_forward,omitempty"`
	AcceptRA    *int `toml:"accept_ra,omitempty"`
	DisableIPv6 *int `toml:"disable_ipv6,omitempty"`
}

// SettingRoute is identified by its fields rather than a name, which is why
// routes are the one array-shaped block. Destination and Gateway must be the
// same address family.
type SettingRoute struct {
	Destination string `toml:"destination"`
	Gateway     string `toml:"gateway"`
	Interface   string `toml:"interface"`
	// Metric orders routes to one destination, the smallest first. 0, or the
	// line left out, is the kernel's default: 0 for IPv4, 1024 for IPv6.
	Metric int64 `toml:"metric,omitempty"`
}

type SettingFirewall struct {
	// Enabled is the firewall feature's master switch. When on, the INPUT
	// and FORWARD policies are DROP: a port without a rule below is closed,
	// and nothing is forwarded that a forward rule, a dnat rule or a bridge
	// of the setting does not let through.
	Enabled bool                    `toml:"enabled"`
	Input   map[string]SettingInput `toml:"input"`
	// Forward, Dnat and Snat are rules by name: [firewall.forward.<name>]
	// and so on.
	Forward map[string]SettingForward `toml:"forward,omitempty"`
	Dnat    map[string]SettingDnat    `toml:"dnat,omitempty"`
	Snat    map[string]SettingSnat    `toml:"snat,omitempty"`
}

// SettingInput is the runtime half of one input rule.
//
// Enabled decides whether the rule is emitted at all. Sources, like every
// source list in the file, limits who gets in: empty or left out is every
// source, both families; listed, only those, and a family none of them is in
// has the port closed. Interfaces are the ones the port is open on, within
// what the params file allows; empty is all it allows.
//
// Port and PortEnd are for a rule whose params give a range: the port picked
// from it, or with PortEnd a short run of them.
type SettingInput struct {
	Enabled    bool     `toml:"enabled"`
	Sources    []string `toml:"sources"`
	Interfaces []string `toml:"interfaces,omitempty"`
	Port       uint16   `toml:"port,omitempty"`
	PortEnd    uint16   `toml:"port_end,omitempty"`
}

// SettingForward lets forwarded traffic through, in the direction that opens
// the connection; replies come back on their own. In and Out left out match
// any interface; Sources and Destinations left out match any address.
// Protocol (tcp, udp, sctp or icmp) left out is every protocol; Port and
// PortEnd, the destination port, are for tcp, udp and sctp.
type SettingForward struct {
	Enabled      bool     `toml:"enabled"`
	In           string   `toml:"in,omitempty"`
	Out          string   `toml:"out,omitempty"`
	Sources      []string `toml:"sources,omitempty"`
	Destinations []string `toml:"destinations,omitempty"`
	Protocol     string   `toml:"protocol,omitempty"`
	Port         uint16   `toml:"port,omitempty"`
	PortEnd      uint16   `toml:"port_end,omitempty"`
}

// SettingDnat forwards connections to Port (to PortEnd) on this box's own
// addresses to the host To, at ToPort or the same port. Protocol is tcp or
// udp: an SCTP association carries its addresses inside its packets, where
// translation does not reach them.
type SettingDnat struct {
	Enabled  bool     `toml:"enabled"`
	In       string   `toml:"in,omitempty"`
	Protocol string   `toml:"protocol"`
	Port     uint16   `toml:"port"`
	PortEnd  uint16   `toml:"port_end,omitempty"`
	To       string   `toml:"to"`
	ToPort   uint16   `toml:"to_port,omitempty"`
	Sources  []string `toml:"sources,omitempty"`
}

// SettingSnat rewrites the source address of what leaves through Out: to To,
// or with To left out to Out's own address at the time.
type SettingSnat struct {
	Enabled bool     `toml:"enabled"`
	Out     string   `toml:"out"`
	Sources []string `toml:"sources,omitempty"`
	To      string   `toml:"to,omitempty"`
}

type SettingDNS struct {
	Nameservers []string `toml:"nameservers"`
	Search      []string `toml:"search"`
}

type SettingHostname struct {
	Hostname string `toml:"hostname"`
}

type SettingTimezone struct {
	Timezone string `toml:"timezone"`
}

// SettingService is the same type for every service — there are no per-service
// fields. Enabled is structural (systemCore acts on it); Vars is payload that
// systemCore does not interpret, it just feeds it to the service's template.
// The types of those vars are declared in params, not here.
type SettingService struct {
	Enabled bool           `toml:"enabled"`
	Vars    map[string]any `toml:"vars,omitempty"`
}

// On is Enabled with its default resolved.
func (i SettingInterface) On() bool { return i.Enabled == nil || *i.Enabled }

// SetOn records enabled; true is the default and so is left out.
func (i *SettingInterface) SetOn(enabled bool) {
	if enabled {
		i.Enabled = nil
		return
	}
	off := false
	i.Enabled = &off
}

// Clone deep-copies everything mutable. Update relies on this: the caller
// mutates a clone, and a failure anywhere simply discards it, so there is no
// rollback path to get wrong.
func (s *Setting) Clone() *Setting {
	if s == nil {
		return nil
	}
	out := *s

	out.Network.Interface = make(map[string]SettingInterface, len(s.Network.Interface))
	for k, v := range s.Network.Interface {
		v.IPs = append([]string(nil), v.IPs...)
		v.Ports = slices.Clone(v.Ports)
		// A fresh pointer, and an explicit true dropped: it is the default,
		// and the file only carries enabled when it is false.
		v.SetOn(v.On())
		v.IPForward, v.AcceptRA, v.DisableIPv6 = cloneInt(v.IPForward), cloneInt(v.AcceptRA), cloneInt(v.DisableIPv6)
		if v.Autoneg != nil {
			on := *v.Autoneg
			v.Autoneg = &on
		}
		out.Network.Interface[k] = v
	}

	out.Route = append([]SettingRoute(nil), s.Route...)

	out.Firewall.Input = make(map[string]SettingInput, len(s.Firewall.Input))
	for k, v := range s.Firewall.Input {
		v.Sources = append([]string(nil), v.Sources...)
		v.Interfaces = slices.Clone(v.Interfaces)
		out.Firewall.Input[k] = v
	}
	out.Firewall.Forward = cloneRules(s.Firewall.Forward, func(v SettingForward) SettingForward {
		v.Sources, v.Destinations = slices.Clone(v.Sources), slices.Clone(v.Destinations)
		return v
	})
	out.Firewall.Dnat = cloneRules(s.Firewall.Dnat, func(v SettingDnat) SettingDnat {
		v.Sources = slices.Clone(v.Sources)
		return v
	})
	out.Firewall.Snat = cloneRules(s.Firewall.Snat, func(v SettingSnat) SettingSnat {
		v.Sources = slices.Clone(v.Sources)
		return v
	})

	out.DNS.Nameservers = append([]string(nil), s.DNS.Nameservers...)
	out.DNS.Search = append([]string(nil), s.DNS.Search...)

	out.Service = make(map[string]SettingService, len(s.Service))
	for k, v := range s.Service {
		v.Vars = cloneVars(v.Vars)
		out.Service[k] = v
	}
	return &out
}

// cloneRules copies a table of rules, nil staying nil so that a setting
// without the table writes none.
func cloneRules[T any](m map[string]T, clone func(T) T) map[string]T {
	if m == nil {
		return nil
	}
	out := make(map[string]T, len(m))
	for k, v := range m {
		out[k] = clone(v)
	}
	return out
}

func cloneInt(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// cloneVars copies a vars map. Values come from TOML decoding, so they are
// scalars, []any, or map[string]any — the recursive cases are copied too,
// otherwise a clone would share the backing array with the published snapshot.
func cloneVars(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = cloneValue(v)
	}
	return out
}

func cloneValue(v any) any {
	switch t := v.(type) {
	case []any:
		cp := make([]any, len(t))
		for i, e := range t {
			cp[i] = cloneValue(e)
		}
		return cp
	case map[string]any:
		return cloneVars(t)
	default:
		return v
	}
}

// ServiceVars returns a copy of one service's vars, or nil when the service has
// no entry. Callers render templates from this, so it must not alias the
// published snapshot.
func (s *Setting) ServiceVars(name string) map[string]any {
	svc, ok := s.Service[name]
	if !ok {
		return nil
	}
	return cloneVars(svc.Vars)
}

// Encode marshals back to TOML for persistence.
func (s *Setting) Encode() ([]byte, error) {
	var b strings.Builder
	enc := toml.NewEncoder(&b)
	enc.SetIndentTables(false)
	if err := enc.Encode(s); err != nil {
		return nil, fmt.Errorf("encode setting: %w", err)
	}
	return []byte(b.String()), nil
}

// LinkWant is the link the entry sets, and false when it sets none.
func (i SettingInterface) LinkWant() (platform.LinkWant, bool) {
	if i.Autoneg == nil {
		return platform.LinkWant{}, false
	}
	return platform.LinkWant{Autoneg: *i.Autoneg, Speed: i.Speed, Duplex: i.Duplex}, true
}
