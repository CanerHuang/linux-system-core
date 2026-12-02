package config

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// PortRange is a run of ports, Start to End inclusive; one port has both the
// same.
type PortRange struct{ Start, End uint16 }

func (r PortRange) String() string {
	if r.Start == r.End {
		return strconv.Itoa(int(r.Start))
	}
	return fmt.Sprintf("%d-%d", r.Start, r.End)
}

// parsePorts reads a port list of the params file: each item a port (an
// integer) or a "start-end" range (a string). Items may not repeat or
// overlap. The result is sorted.
func parsePorts(where string, items []any) ([]PortRange, error) {
	var ps problems
	out := make([]PortRange, 0, len(items))
	for i, item := range items {
		at := fmt.Sprintf("%s[%d]", where, i)
		switch v := item.(type) {
		case int64:
			if v < 1 || v > 65535 {
				ps.addf("%s %d is outside 1..65535", at, v)
				continue
			}
			out = append(out, PortRange{uint16(v), uint16(v)})
		case string:
			lo, hi, ok := strings.Cut(v, "-")
			a, errA := strconv.Atoi(strings.TrimSpace(lo))
			b, errB := strconv.Atoi(strings.TrimSpace(hi))
			switch {
			case !ok || errA != nil || errB != nil:
				ps.addf("%s %q must be a port or \"start-end\"", at, v)
			case a < 1 || b > 65535 || b < a:
				ps.addf("%s %q must be ports within 1..65535, the end not below the start", at, v)
			default:
				out = append(out, PortRange{uint16(a), uint16(b)})
			}
		default:
			ps.addf("%s must be a port or a \"start-end\" string", at)
		}
	}
	slices.SortFunc(out, func(a, b PortRange) int { return cmp.Compare(a.Start, b.Start) })
	for i := 1; i < len(out); i++ {
		if out[i].Start <= out[i-1].End {
			ps.addf("%s: %s and %s overlap", where, out[i-1], out[i])
		}
	}
	return out, ps.err()
}

// covers reports whether the ranges, sorted and apart, hold every port of r;
// r may run across ranges that follow on from each other.
func covers(ranges []PortRange, r PortRange) bool {
	next := int(r.Start)
	for _, have := range ranges {
		if int(have.Start) <= next && next <= int(have.End) {
			if int(have.End) >= int(r.End) {
				return true
			}
			next = int(have.End) + 1
		}
	}
	return false
}

// portsOf is a rule's port, or run of ports: End is Start when end is 0.
func portsOf(port, end uint16) PortRange {
	if end == 0 {
		end = port
	}
	return PortRange{port, end}
}

func overlap(a, b PortRange) bool { return a.Start <= b.End && b.Start <= a.End }

// NameAllowed reports whether name is in an interface list of the params
// file: written out, or starting with an item that ends in *.
func NameAllowed(list []string, name string) bool {
	for _, item := range list {
		if prefix, ok := strings.CutSuffix(item, "*"); ok && strings.HasPrefix(name, prefix) || item == name {
			return true
		}
	}
	return false
}

// checkNameList validates an interface list of the params file: names an
// interface goes by outside, or prefixes ending in *; never the device
// behind an alternative name, and no item twice. Whether one exists is not
// checked: the list is for interfaces made later too.
func (n NetworkParams) checkNameList(where string, list []string) error {
	return checkEach(list, func(i int, item string) error {
		at := fmt.Sprintf("%s[%d]", where, i)
		stem, prefix := strings.CutSuffix(item, "*")
		if strings.Contains(stem, "*") || prefix && stem == "" {
			return fmt.Errorf("%s %q: \"*\" may only end a name, after at least one character", at, item)
		}
		check := checkDeviceName
		if prefix {
			check = checkDeviceChars
		}
		if err := check(at, stem); err != nil {
			return err
		}
		if !prefix && n.Hidden(item) {
			return fmt.Errorf("%s %q: there is no interface by that name", at, item)
		}
		return nil
	}, func(i, j int) error {
		return fmt.Errorf("%s[%d] %q is the same as [%d]", where, i, list[i], j)
	})
}

func checkLimit(where string, max int) error {
	if max < 0 {
		return fmt.Errorf("%s.max %d is negative; 0 turns the rules off", where, max)
	}
	return nil
}

// validateFirewallRules checks [firewall.forward], [firewall.dnat] and
// [firewall.snat].
func (p *Params) validateFirewallRules() error {
	fw := p.Firewall
	var ps problems
	ps.add(checkLimit("firewall.forward", fw.Forward.Max))
	ps.add(p.Network.checkNameList("firewall.forward.interfaces", fw.Forward.Interfaces))
	ps.add(checkLimit("firewall.dnat", fw.Dnat.Max))
	_, err := parsePorts("firewall.dnat.ports", fw.Dnat.Ports)
	ps.add(err)
	ps.add(checkLimit("firewall.snat", fw.Snat.Max))
	ps.add(p.Network.checkNameList("firewall.snat.interfaces", fw.Snat.Interfaces))
	return ps.err()
}

// ruleNameRE is the name of a forward, dnat or snat rule: it goes into the
// iptables rule as a comment.
var ruleNameRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// ruleCount checks the number of rules of a kind against its max.
func ruleCount(kind string, count, max int) error {
	switch {
	case count > 0 && max == 0:
		return fmt.Errorf("firewall.%s: %s rules are not available on this box ([firewall.%s] max is 0)", kind, kind, kind)
	case count > max:
		return fmt.Errorf("firewall.%s: %d rules, more than the %d [firewall.%s] allows", kind, count, max, kind)
	}
	return nil
}

// interfaceRef checks a rule's interface: an alternative name, or an
// interface the setting has an entry for.
func (s *Setting) interfaceRef(p *Params, where, name string) error {
	if err := checkDeviceName(where, name); err != nil {
		return err
	}
	if p.Network.Hidden(name) {
		return fmt.Errorf("%s %q: there is no interface by that name", where, name)
	}
	_, alias := p.Network.Physical[name]
	if _, entry := s.Network.Interface[name]; !alias && !entry {
		return fmt.Errorf("%s %q is neither an alternative name from the params file "+
			"nor an interface in the setting", where, name)
	}
	return nil
}

// prefixes parses a source or destination list: CIDR prefixes, none twice.
func prefixes(where string, list []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, len(list))
	for i, item := range list {
		pfx, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, fmt.Errorf("%s[%d] %q is not a CIDR prefix: %w", where, i, item, err)
		}
		out[i] = pfx
	}
	if i, j := firstDuplicate(out); j >= 0 {
		return nil, fmt.Errorf("%s[%d] %q is the same prefix as [%d] %q", where, j, list[j], i, list[i])
	}
	return out, nil
}

// families reports which address families a list of prefixes has.
func families(list []netip.Prefix) (v4, v6 bool) {
	for _, p := range list {
		if p.Addr().Is4() {
			v4 = true
		} else {
			v6 = true
		}
	}
	return v4, v6
}

// checkPorts checks a rule's port and port_end: 1..65535, the end not below
// the start, and an end only with a start.
func checkPorts(where string, port, end uint16) error {
	if end != 0 && port == 0 {
		return fmt.Errorf("%s.port_end needs port", where)
	}
	if end != 0 && end < port {
		return fmt.Errorf("%s.port_end %d is below port %d", where, end, port)
	}
	return nil
}

// validateInputs checks the setting's half of the input rules.
func (s *Setting) validateInputs(p *Params) error {
	type taken struct {
		name  string
		ports PortRange
	}
	var ps problems
	inUse := map[string][]taken{}
	for _, name := range sortedKeys(s.Firewall.Input) {
		where := "firewall.input." + name
		spec, ok := p.Firewall.Input[name]
		if !ok {
			ps.addf("%s is not declared in the params file", where)
			continue
		}
		in := s.Firewall.Input[name]
		ports, open, err := s.inputPorts(p, where, spec, in)
		if ps.add(err) || !open || !in.Enabled {
			continue
		}
		var clash *taken
		for _, other := range inUse[spec.Protocol] {
			if overlap(ports, other.ports) {
				clash = &other
				break
			}
		}
		if clash != nil {
			ps.addf("firewall.input.%s and firewall.input.%s open overlapping %s ports: %s and %s",
				clash.name, name, spec.Protocol, clash.ports, ports)
			continue
		}
		inUse[spec.Protocol] = append(inUse[spec.Protocol], taken{name, ports})
	}
	return ps.err()
}

// inputPorts checks one input rule of the setting and returns the ports it
// opens; open is false for icmp and for a ranged rule with none picked.
func (s *Setting) inputPorts(p *Params, where string, spec InputSpec, in SettingInput) (PortRange, bool, error) {
	if _, err := prefixes(where+".sources", in.Sources); err != nil {
		return PortRange{}, false, err
	}
	for i, ifc := range in.Interfaces {
		at := fmt.Sprintf("%s.interfaces[%d]", where, i)
		if err := s.interfaceRef(p, at, ifc); err != nil {
			return PortRange{}, false, err
		}
		if len(spec.Interfaces) > 0 && !NameAllowed(spec.Interfaces, ifc) {
			return PortRange{}, false, fmt.Errorf("%s %q is not one the params file allows this rule on (%s)",
				at, ifc, strings.Join(spec.Interfaces, ", "))
		}
		if j := slices.Index(in.Interfaces[:i], ifc); j >= 0 {
			return PortRange{}, false, fmt.Errorf("%s %q is the same as [%d]", at, ifc, j)
		}
	}
	if err := checkPorts(where, in.Port, in.PortEnd); err != nil {
		return PortRange{}, false, err
	}
	switch {
	case spec.Ranged():
		if in.Port == 0 {
			if in.Enabled {
				return PortRange{}, false, fmt.Errorf("%s.port is required: the params file gives this rule the range %s to pick from",
					where, rangeText(spec.PortRanges()))
			}
			return PortRange{}, false, nil
		}
		ports := portsOf(in.Port, in.PortEnd)
		if !covers(spec.PortRanges(), ports) {
			return PortRange{}, false, fmt.Errorf("%s: port %s is outside the range %s the params file allows",
				where, ports, rangeText(spec.PortRanges()))
		}
		return ports, true, nil
	case in.Port != 0 || in.PortEnd != 0:
		if spec.Protocol == "icmp" {
			return PortRange{}, false, fmt.Errorf("%s: icmp takes no port", where)
		}
		return PortRange{}, false, fmt.Errorf("%s: the params file fixes this rule's port at %d; it is not set here", where, spec.Port)
	case spec.Protocol == "icmp":
		return PortRange{}, false, nil
	}
	return PortRange{spec.Port, spec.Port}, true, nil
}

func rangeText(ranges []PortRange) string {
	parts := make([]string, len(ranges))
	for i, r := range ranges {
		parts[i] = r.String()
	}
	return strings.Join(parts, ", ")
}

// InputsUsing returns the input rules whose interfaces name name: an
// interface they name cannot go, since emptying the list would open the port
// on every interface.
func (s *Setting) InputsUsing(name string) []string {
	var out []string
	for _, rule := range sortedKeys(s.Firewall.Input) {
		if slices.Contains(s.Firewall.Input[rule].Interfaces, name) {
			out = append(out, rule)
		}
	}
	return out
}

// DropFirewallRules removes the forward, dnat and snat rules that name the
// interface name, and returns them as "forward.<rule>" and so on: rules on
// an interface that is going cannot stay.
func (s *Setting) DropFirewallRules(name string) []string {
	var out []string
	for _, rule := range sortedKeys(s.Firewall.Forward) {
		if r := s.Firewall.Forward[rule]; r.In == name || r.Out == name {
			delete(s.Firewall.Forward, rule)
			out = append(out, "forward."+rule)
		}
	}
	for _, rule := range sortedKeys(s.Firewall.Dnat) {
		if s.Firewall.Dnat[rule].In == name {
			delete(s.Firewall.Dnat, rule)
			out = append(out, "dnat."+rule)
		}
	}
	for _, rule := range sortedKeys(s.Firewall.Snat) {
		if s.Firewall.Snat[rule].Out == name {
			delete(s.Firewall.Snat, rule)
			out = append(out, "snat."+rule)
		}
	}
	return out
}

// validateForward checks the forward rules.
func (s *Setting) validateForward(p *Params) error {
	var ps problems
	ps.add(ruleCount("forward", len(s.Firewall.Forward), p.Firewall.Forward.Max))
	for _, name := range sortedKeys(s.Firewall.Forward) {
		ps.add(s.checkForward(p, "firewall.forward."+name, name, s.Firewall.Forward[name]))
	}
	return ps.err()
}

func (s *Setting) checkForward(p *Params, where, name string, r SettingForward) error {
	limit := p.Firewall.Forward
	if !ruleNameRE.MatchString(name) {
		return fmt.Errorf("%s: a rule name is 1-32 letters, digits, '-' or '_'", where)
	}
	for _, end := range []struct{ key, name string }{{"in", r.In}, {"out", r.Out}} {
		if end.name == "" {
			if len(limit.Interfaces) > 0 {
				return fmt.Errorf("%s.%s is required: [firewall.forward].interfaces limits the interfaces, "+
					"and leaving it out would match every one", where, end.key)
			}
			continue
		}
		if err := s.interfaceRef(p, where+"."+end.key, end.name); err != nil {
			return err
		}
		if len(limit.Interfaces) > 0 && !NameAllowed(limit.Interfaces, end.name) {
			return fmt.Errorf("%s.%s %q is not in [firewall.forward].interfaces (%s)",
				where, end.key, end.name, strings.Join(limit.Interfaces, ", "))
		}
	}
	srcs, err := prefixes(where+".sources", r.Sources)
	if err != nil {
		return err
	}
	dsts, err := prefixes(where+".destinations", r.Destinations)
	if err != nil {
		return err
	}
	if len(srcs) > 0 && len(dsts) > 0 {
		s4, s6 := families(srcs)
		d4, d6 := families(dsts)
		if !(s4 && d4) && !(s6 && d6) {
			return fmt.Errorf("%s: sources and destinations have no address family in common, "+
				"so the rule would match nothing", where)
		}
	}
	switch r.Protocol {
	case "", "icmp":
		if r.Port != 0 || r.PortEnd != 0 {
			return fmt.Errorf("%s: a port needs protocol tcp, udp or sctp", where)
		}
	case "tcp", "udp", "sctp":
		return checkPorts(where, r.Port, r.PortEnd)
	default:
		return fmt.Errorf("%s.protocol %q must be tcp, udp, sctp or icmp, or left out for every protocol", where, r.Protocol)
	}
	return nil
}

// grpcPort is the TCP port the daemon serves gRPC on, 0 for none.
func (p *Params) grpcPort() uint16 {
	_, port, err := net.SplitHostPort(p.Server.GRPC.Listen)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(port)
	return uint16(n)
}

// validateDnat checks the dnat rules. Two of them may not forward the same
// port of one protocol on one interface within an address family: their to
// says which, and a v4 and a v6 rule go into different tables.
func (s *Setting) validateDnat(p *Params) error {
	type taken struct {
		name, in, protocol string
		v4                 bool
		ports              PortRange
	}
	var ps problems
	ps.add(ruleCount("dnat", len(s.Firewall.Dnat), p.Firewall.Dnat.Max))
	var inUse []taken
	for _, name := range sortedKeys(s.Firewall.Dnat) {
		where := "firewall.dnat." + name
		r := s.Firewall.Dnat[name]
		if ps.add(s.checkDnat(p, where, name, r)) || !r.Enabled {
			continue
		}
		ports := portsOf(r.Port, r.PortEnd)
		v4 := netip.MustParseAddr(r.To).Is4()
		i := slices.IndexFunc(inUse, func(other taken) bool {
			return other.protocol == r.Protocol && other.v4 == v4 && (other.in == "" || r.In == "" || other.in == r.In) &&
				overlap(ports, other.ports)
		})
		if i >= 0 {
			ps.addf("firewall.dnat.%s and firewall.dnat.%s forward overlapping %s ports on the same interface: %s and %s",
				inUse[i].name, name, r.Protocol, inUse[i].ports, ports)
			continue
		}
		inUse = append(inUse, taken{name, r.In, r.Protocol, v4, ports})
	}
	return ps.err()
}

func (s *Setting) checkDnat(p *Params, where, name string, r SettingDnat) error {
	if !ruleNameRE.MatchString(name) {
		return fmt.Errorf("%s: a rule name is 1-32 letters, digits, '-' or '_'", where)
	}
	if r.In != "" {
		if err := s.interfaceRef(p, where+".in", r.In); err != nil {
			return err
		}
	}
	if r.Protocol != "tcp" && r.Protocol != "udp" {
		return fmt.Errorf("%s.protocol %q must be tcp or udp", where, r.Protocol)
	}
	if r.Port == 0 {
		return fmt.Errorf("%s.port is required", where)
	}
	if err := checkPorts(where, r.Port, r.PortEnd); err != nil {
		return err
	}
	if r.PortEnd != 0 && r.ToPort != 0 {
		return fmt.Errorf("%s: to_port goes with a single port; a range is forwarded to the same ports", where)
	}
	to, err := netip.ParseAddr(r.To)
	if err != nil {
		return fmt.Errorf("%s.to %q is not an IP address", where, r.To)
	}
	srcs, err := prefixes(where+".sources", r.Sources)
	if err != nil {
		return err
	}
	for i, src := range srcs {
		if src.Addr().Is4() != to.Is4() {
			return fmt.Errorf("%s.sources[%d] %q is not of to's address family", where, i, r.Sources[i])
		}
	}
	ports := portsOf(r.Port, r.PortEnd)
	if allowed := p.Firewall.Dnat.PortRanges(); len(allowed) > 0 && !covers(allowed, ports) {
		return fmt.Errorf("%s: port %s is not among the ports [firewall.dnat].ports allows (%s)",
			where, ports, rangeText(allowed))
	}
	// Forwarding the daemon's own port away would cut the connection
	// managing it.
	if g := p.grpcPort(); r.Protocol == "tcp" && g != 0 && overlap(ports, PortRange{g, g}) {
		return fmt.Errorf("%s: port %s covers %d, the port the daemon serves gRPC on", where, ports, g)
	}
	return nil
}

// validateSnat checks the snat rules.
func (s *Setting) validateSnat(p *Params) error {
	var ps problems
	ps.add(ruleCount("snat", len(s.Firewall.Snat), p.Firewall.Snat.Max))
	for _, name := range sortedKeys(s.Firewall.Snat) {
		ps.add(s.checkSnat(p, "firewall.snat."+name, name, s.Firewall.Snat[name]))
	}
	return ps.err()
}

func (s *Setting) checkSnat(p *Params, where, name string, r SettingSnat) error {
	limit := p.Firewall.Snat
	if !ruleNameRE.MatchString(name) {
		return fmt.Errorf("%s: a rule name is 1-32 letters, digits, '-' or '_'", where)
	}
	if r.Out == "" {
		return fmt.Errorf("%s.out is required", where)
	}
	if err := s.interfaceRef(p, where+".out", r.Out); err != nil {
		return err
	}
	if len(limit.Interfaces) > 0 && !NameAllowed(limit.Interfaces, r.Out) {
		return fmt.Errorf("%s.out %q is not in [firewall.snat].interfaces (%s)",
			where, r.Out, strings.Join(limit.Interfaces, ", "))
	}
	srcs, err := prefixes(where+".sources", r.Sources)
	if err != nil {
		return err
	}
	if r.To == "" {
		return nil
	}
	to, err := netip.ParseAddr(r.To)
	if err != nil {
		return fmt.Errorf("%s.to %q is not an IP address", where, r.To)
	}
	for i, src := range srcs {
		if src.Addr().Is4() != to.Is4() {
			return fmt.Errorf("%s.sources[%d] %q is not of to's address family", where, i, r.Sources[i])
		}
	}
	return nil
}
