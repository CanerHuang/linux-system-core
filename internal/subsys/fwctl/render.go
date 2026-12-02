package fwctl

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"systemcore/internal/config"
)

// The chains this package owns outright besides SYSTEMCORE: nothing else
// writes to them, so a restore replaces their contents wholesale.
const (
	forwardChain = "SYSTEMCORE-FORWARD"
	dnatChain    = "SYSTEMCORE-DNAT"
	snatChain    = "SYSTEMCORE-SNAT"
)

// The kinds of rule, as the setting names their tables.
const (
	kindInput   = "input"
	kindForward = "forward"
	kindDnat    = "dnat"
	kindSnat    = "snat"
)

// The sections of a family, in the order they go in.
const (
	sectionInput   = "input"
	sectionForward = "forward"
	sectionNat     = "nat"
)

// entry is one rule of the setting — one [firewall.input.<name>], one
// forward, dnat or snat rule — as the lines it puts in its chain for one
// family. It goes in as a whole or not at all.
type entry struct {
	kind, name string
	chain      string
	lines      []string
}

// section is the contents of one or two of this package's chains, replaced
// together by one restore. name tells the three of a family apart.
type section struct {
	name   string
	table  string
	chains []string
	// static are lines no rule of the setting is behind, ahead of the rest.
	static  []string
	entries []entry
}

// chainNames is the chains of sec, for an error.
func (sec section) chainNames() string {
	names := strings.Join(sec.chains, " and ") + " chain"
	if len(sec.chains) > 1 {
		names += "s"
	}
	return names
}

// payload renders the iptables-restore input that replaces the chains'
// contents, leaving out the entries in skip. With --noflush, declaring a
// chain flushes just that chain, so the swap is atomic and leaves every
// other chain alone.
func (sec section) payload(skip map[int]bool) string {
	var b strings.Builder
	b.WriteString("*" + sec.table + "\n")
	for _, ch := range sec.chains {
		b.WriteString(":" + ch + " - [0:0]\n")
	}
	for _, l := range sec.static {
		b.WriteString("-A " + sec.chains[0] + " " + l + "\n")
	}
	for i, e := range sec.entries {
		if skip[i] {
			continue
		}
		for _, l := range e.lines {
			b.WriteString("-A " + e.chain + " " + l + "\n")
		}
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

// device is the kernel's name for an interface name of the setting.
func (c *Controller) device(name string) string {
	if spec, ok := c.net.Physical[name]; ok {
		return spec.Device
	}
	return name
}

// ruleLine renders one rule's matches in the order iptables -S prints them,
// so the restore input reads the same as a listing of the result. Empty
// parts are left out.
type ruleLine struct {
	src, dst, in, out, proto, dport, extra, comment, target string
}

func (l ruleLine) String() string {
	var b strings.Builder
	add := func(flag, v string) {
		if v != "" {
			b.WriteString(" " + flag + " " + v)
		}
	}
	add("-s", l.src)
	add("-d", l.dst)
	add("-i", l.in)
	add("-o", l.out)
	add("-p", l.proto)
	if l.extra != "" {
		b.WriteString(" " + l.extra)
	}
	add("--dport", l.dport)
	if l.comment != "" {
		b.WriteString(" -m comment --comment " + l.comment)
	}
	b.WriteString(" -j " + l.target)
	return strings.TrimPrefix(b.String(), " ")
}

// dport renders a port or a run of them for --dport.
func dport(r config.PortRange) string {
	if r.Start == r.End {
		return strconv.Itoa(int(r.Start))
	}
	return fmt.Sprintf("%d:%d", r.Start, r.End)
}

// inFamily returns the prefixes of list in family f, written canonically, and
// whether the rule applies to f at all: an empty list matches any address of
// both families (one empty match), a list with none of f's leaves f out.
func inFamily(f family, list []string) ([]string, bool) {
	if len(list) == 0 {
		return []string{""}, true
	}
	var out []string
	for _, item := range list {
		// Setting.Validate has parsed every one; one that does not parse
		// here cannot be placed in either family, and leaving it out is the
		// closed-by-default outcome.
		if pfx, err := netip.ParsePrefix(item); err == nil && f.owns(pfx) {
			out = append(out, pfx.String())
		}
	}
	return out, len(out) > 0
}

// inputPorts is what an input rule opens: the params file's port, or the one
// the setting picked from its range. ok is false for icmp, and for a ranged
// rule with nothing picked.
func inputPorts(spec config.InputSpec, in config.SettingInput) (config.PortRange, bool) {
	switch {
	case spec.Protocol == "icmp":
		return config.PortRange{}, false
	case spec.Ranged():
		if in.Port == 0 {
			return config.PortRange{}, false
		}
		end := in.PortEnd
		if end == 0 {
			end = in.Port
		}
		return config.PortRange{Start: in.Port, End: end}, true
	}
	return config.PortRange{Start: spec.Port, End: spec.Port}, true
}

// inputDevices is the devices an input rule is open on, and whether it is
// limited to them at all. The setting's list wins; left empty, it is all the
// params file allows, its prefixes taken against the interfaces the box
// knows — the alternative names and the setting's entries. A limit that
// leaves no device is still a limit: the port is closed, not open on all.
func (c *Controller) inputDevices(spec config.InputSpec, in config.SettingInput, s *config.Setting) ([]string, bool) {
	names := in.Interfaces
	if len(names) == 0 {
		if len(spec.Interfaces) == 0 {
			return nil, false
		}
		known := map[string]bool{}
		for name := range c.net.Physical {
			known[name] = true
		}
		for name := range s.Network.Interface {
			known[name] = true
		}
		for _, item := range spec.Interfaces {
			if !strings.HasSuffix(item, "*") {
				names = append(names, item)
				continue
			}
			for _, name := range sortedNames(known) {
				if config.NameAllowed([]string{item}, name) && !slices.Contains(names, name) {
					names = append(names, name)
				}
			}
		}
	}
	devices := make([]string, 0, len(names))
	for _, name := range names {
		if d := c.device(name); !slices.Contains(devices, d) {
			devices = append(devices, d)
		}
	}
	return devices, true
}

// inputSection is SYSTEMCORE's contents for one family.
//
// Per rule, in declaration order:
//
//	disabled                    → nothing; the port falls through to the policy
//	enabled, no sources         → ACCEPT from anywhere, both families, then DROP
//	enabled, with sources       → ACCEPT each source of this family, then DROP;
//	                              a family none of them is in gets the DROP alone
//
// With interfaces, each ACCEPT is repeated per device with -i. The closing
// DROP is for every enabled rule, icmp included, and on every interface, so
// each rule has the final say over its own port. It is also why two rules
// may not take one port: the first rule's DROP would swallow the second's
// sources.
func (c *Controller) inputSection(f family, s *config.Setting) section {
	sec := section{name: sectionInput, table: "filter", chains: []string{chain}}
	for _, r := range c.rules {
		in := s.Firewall.Input[r.name]
		if !in.Enabled {
			continue
		}
		base := ruleLine{proto: r.spec.Protocol}
		if base.proto == "icmp" {
			base.proto = f.icmp
		}
		if ports, ok := inputPorts(r.spec, in); ok {
			base.dport = dport(ports)
		} else if r.spec.Protocol != "icmp" {
			// A ranged rule with no port picked opens nothing; validation
			// refuses it enabled.
			continue
		}
		srcs, _ := inFamily(f, in.Sources)
		devices, limited := c.inputDevices(r.spec, in, s)
		if !limited {
			devices = []string{""}
		}
		e := entry{kind: kindInput, name: r.name, chain: chain}
		for _, dev := range devices {
			for _, src := range srcs {
				l := base
				l.src, l.in, l.target = src, dev, "ACCEPT"
				e.lines = append(e.lines, l.String())
			}
		}
		l := base
		l.target = "DROP"
		e.lines = append(e.lines, l.String())
		sec.entries = append(sec.entries, e)
	}
	return sec
}

// forwardSection is SYSTEMCORE-FORWARD's contents for one family:
// connections already let through and their related ICMP errors, connections
// a dnat rule forwarded, traffic within each of the setting's bridges, then
// each enabled forward rule. Nothing ends it: what no line accepts meets the
// policy.
//
// A bridge's own traffic only reaches FORWARD with br_netfilter loaded (as
// docker does); without its line the firewall would cut the bridge in two.
func (c *Controller) forwardSection(f family, s *config.Setting) section {
	sec := section{name: sectionForward, table: "filter", chains: []string{forwardChain}, static: []string{
		"-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-m conntrack --ctstate DNAT -j ACCEPT",
	}}
	for _, name := range sortedNames(s.Network.Interface) {
		if s.Network.Interface[name].Kind == config.KindBridge {
			dev := c.device(name)
			sec.static = append(sec.static, ruleLine{in: dev, out: dev, target: "ACCEPT"}.String())
		}
	}
	for _, name := range sortedNames(s.Firewall.Forward) {
		r := s.Firewall.Forward[name]
		if !r.Enabled {
			continue
		}
		srcs, ok := inFamily(f, r.Sources)
		dsts, ok2 := inFamily(f, r.Destinations)
		if !ok || !ok2 {
			continue
		}
		base := ruleLine{proto: r.Protocol, comment: name, target: "ACCEPT"}
		if base.proto == "icmp" {
			base.proto = f.icmp
		}
		if r.In != "" {
			base.in = c.device(r.In)
		}
		if r.Out != "" {
			base.out = c.device(r.Out)
		}
		if r.Port != 0 {
			base.dport = dport(config.PortRange{Start: r.Port, End: max(r.Port, r.PortEnd)})
		}
		e := entry{kind: kindForward, name: name, chain: forwardChain}
		for _, src := range srcs {
			for _, dst := range dsts {
				l := base
				l.src, l.dst = src, dst
				e.lines = append(e.lines, l.String())
			}
		}
		sec.entries = append(sec.entries, e)
	}
	return sec
}

// natSection is SYSTEMCORE-DNAT's and SYSTEMCORE-SNAT's contents for one
// family. With no entry in it, the nat table is not touched at all.
//
// A dnat rule only takes connections to one of this box's own addresses
// (addrtype LOCAL): traffic passing through to the same port elsewhere is
// left alone. The family of its to decides where it goes; a snat rule's is
// its to's, or with none, its sources', or both.
func (c *Controller) natSection(f family, s *config.Setting) section {
	sec := section{name: sectionNat, table: "nat", chains: []string{dnatChain, snatChain}}
	for _, name := range sortedNames(s.Firewall.Dnat) {
		r := s.Firewall.Dnat[name]
		to, err := netip.ParseAddr(r.To)
		if !r.Enabled || err != nil || !f.owns(netip.PrefixFrom(to, 0)) {
			continue
		}
		srcs, _ := inFamily(f, r.Sources)
		dest := to.String()
		if r.ToPort != 0 {
			dest = netip.AddrPortFrom(to, r.ToPort).String()
		}
		base := ruleLine{proto: r.Protocol, extra: "-m addrtype --dst-type LOCAL", dport: dport(config.PortRange{Start: r.Port, End: max(r.Port, r.PortEnd)}),
			comment: name, target: "DNAT --to-destination " + dest}
		if r.In != "" {
			base.in = c.device(r.In)
		}
		e := entry{kind: kindDnat, name: name, chain: dnatChain}
		for _, src := range srcs {
			l := base
			l.src = src
			e.lines = append(e.lines, l.String())
		}
		if len(e.lines) > 0 {
			sec.entries = append(sec.entries, e)
		}
	}
	for _, name := range sortedNames(s.Firewall.Snat) {
		r := s.Firewall.Snat[name]
		if !r.Enabled {
			continue
		}
		target := "MASQUERADE"
		if r.To != "" {
			to, err := netip.ParseAddr(r.To)
			if err != nil || !f.owns(netip.PrefixFrom(to, 0)) {
				continue
			}
			target = "SNAT --to-source " + to.String()
		}
		srcs, ok := inFamily(f, r.Sources)
		if !ok {
			continue
		}
		e := entry{kind: kindSnat, name: name, chain: snatChain}
		for _, src := range srcs {
			e.lines = append(e.lines, ruleLine{src: src, out: c.device(r.Out), comment: name, target: target}.String())
		}
		sec.entries = append(sec.entries, e)
	}
	return sec
}

func sortedNames[T any](m map[string]T) []string { return slices.Sorted(maps.Keys(m)) }
