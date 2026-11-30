package fwctl

import (
	"net/netip"

	"github.com/rs/zerolog/log"

	"systemcore/internal/config"
)

// warnStartup logs, once at startup, what in the setting is likely not what
// was meant: an input rule open to every source, and a forward or dnat rule
// whose packets the kernel will not forward because the interface they come
// in on has no ip_forward = 1 in the setting.
func (c *Controller) warnStartup(s *config.Setting) {
	for _, r := range c.rules {
		if in := s.Firewall.Input[r.name]; in.Enabled && len(in.Sources) == 0 {
			log.Warn().Str("rule", "firewall.input."+r.name).
				Msg("fwctl: the rule's sources are empty, so its port is open to every source, IPv4 and IPv6; " +
					"list sources to limit it, or disable the rule to close it")
		}
	}
	forwarding := func(name string) bool {
		v := s.Network.Interface[name].IPForward
		return v != nil && *v == 1
	}
	any := false
	for name := range s.Network.Interface {
		any = any || forwarding(name)
	}
	check := func(rule, in string) {
		switch {
		case in != "" && !forwarding(in):
			log.Warn().Str("rule", rule).Str("in", in).
				Msg("fwctl: the interface the rule's traffic comes in on has no ip_forward = 1 in the setting; " +
					"the kernel does not forward its packets")
		case in == "" && !any:
			log.Warn().Str("rule", rule).
				Msg("fwctl: no interface has ip_forward = 1 in the setting; the kernel does not forward the rule's packets")
		}
	}
	for _, name := range sortedNames(s.Firewall.Forward) {
		if r := s.Firewall.Forward[name]; r.Enabled {
			check("firewall.forward."+name, r.In)
		}
	}
	for _, name := range sortedNames(s.Firewall.Dnat) {
		if r := s.Firewall.Dnat[name]; r.Enabled {
			check("firewall.dnat."+name, r.In)
		}
	}
}

// warnDnatOverInput logs every enabled dnat rule whose outside ports cover an
// open input rule's: connections to this box's own addresses on those ports
// go to the inside host instead of the service.
func (c *Controller) warnDnatOverInput(s *config.Setting) {
	for _, name := range sortedNames(s.Firewall.Dnat) {
		d := s.Firewall.Dnat[name]
		if !d.Enabled {
			continue
		}
		ports := config.PortRange{Start: d.Port, End: max(d.Port, d.PortEnd)}
		for _, r := range c.rules {
			in := s.Firewall.Input[r.name]
			open, ok := inputPorts(r.spec, in)
			if in.Enabled && ok && r.spec.Protocol == d.Protocol && open.Start <= ports.End && ports.Start <= open.End {
				log.Warn().Str("rule", "firewall.dnat."+name).Str("input", "firewall.input."+r.name).
					Msgf("fwctl: the rule forwards %s port %s, which firewall.input.%s opens on this box; "+
						"connections to it go to %s instead", d.Protocol, dport(ports), r.name, d.To)
			}
		}
		if to, err := netip.ParseAddr(d.To); err == nil && to.Is6() && c.v6 == nil {
			log.Warn().Str("rule", "firewall.dnat."+name).Msg("fwctl: IPv6 is not firewalled on this box; the rule is not applied")
		}
	}
}
