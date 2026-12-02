package server

import (
	"context"
	"errors"
	"slices"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"google.golang.org/protobuf/types/known/emptypb"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	api "systemcore/pkg/api/v1"
)

func (a *API) FirewallGet(context.Context, *emptypb.Empty) (*api.FirewallState, error) {
	return firewallToPB(a.p, a.d.Store.Setting(), a.d.Firewall.Status()), nil
}

// applyFirewall converges the firewall, and then forwarding: forwarding that
// is on in the setting waits while the filter is not in place, and this may
// be the update that puts it in place. Putting the host back may leave rules
// out of the filter and still put it in place, so there forwarding follows
// whether or not the firewall failed.
func (a *API) applyFirewall(ctx context.Context, s *config.Setting) error {
	err := a.d.Firewall.Apply(ctx, s)
	if err != nil && !platform.IsRestoring(ctx) {
		return err
	}
	return errors.Join(err, a.d.Net.ConvergeForwarding(ctx, s))
}

// FirewallSet flips the master switch. With [firewall].control = false the
// switch still applies at boot; it just cannot be flipped from here.
func (a *API) FirewallSet(ctx context.Context, req *api.FirewallSetRequest) (*api.FirewallState, error) {
	if !a.p.Firewall.Control {
		return nil, denied("firewall")
	}
	if err := a.mutate(ctx, "FirewallSet", func(s *config.Setting) error {
		s.Firewall.Enabled = req.GetEnabled()
		return nil
	}, a.applyFirewall); err != nil {
		return nil, err
	}
	return a.FirewallGet(ctx, nil)
}

// FirewallRuleSet changes one input rule: enabled, sources, interfaces, and
// for a rule whose params give a range, the port picked from it. Protocol and
// a fixed port are deployment facts in the read-only file: a fixed rule takes
// no port, or the one it has.
func (a *API) FirewallRuleSet(ctx context.Context, req *api.FirewallRuleSetRequest) (*api.FirewallState, error) {
	name := req.GetName()
	spec, ok := a.p.Firewall.Input[name]
	if !ok {
		return nil, notFound("firewall.input", name)
	}
	if !spec.Control {
		return nil, denied("firewall.input." + name)
	}
	if req.GetPort() > 65535 || req.GetPortEnd() > 65535 {
		return nil, status.Errorf(codes.InvalidArgument, "firewall.input.%s: a port is 1..65535", name)
	}
	port, end := uint16(req.GetPort()), uint16(req.GetPortEnd())
	if !spec.Ranged() {
		for _, p := range []uint16{port, end} {
			if p != 0 && p != spec.Port {
				if spec.Protocol == "icmp" {
					return nil, status.Errorf(codes.InvalidArgument, "firewall.input.%s: icmp takes no port", name)
				}
				return nil, status.Errorf(codes.InvalidArgument,
					"firewall.input.%s: the params file fixes this rule's port at %d", name, spec.Port)
			}
		}
		port, end = 0, 0
	}
	if err := a.mutate(ctx, "FirewallRuleSet", func(s *config.Setting) error {
		if s.Firewall.Input == nil {
			s.Firewall.Input = map[string]config.SettingInput{}
		}
		s.Firewall.Input[name] = config.SettingInput{Enabled: req.GetEnabled(), Sources: slices.Clone(req.GetSources()),
			Interfaces: slices.Clone(req.GetInterfaces()), Port: port, PortEnd: end}
		return nil
	}, a.applyFirewall); err != nil {
		return nil, err
	}
	return a.FirewallGet(ctx, nil)
}

// ruleChange makes one change to the forward, dnat or snat rules: refused
// when the kind's control is false, validated with the whole setting, and
// put back when iptables fails.
func (a *API) ruleChange(ctx context.Context, rpc, kind string, controlled bool,
	edit func(*config.Setting) error) (*api.FirewallState, error) {
	if !controlled {
		return nil, denied("firewall." + kind)
	}
	if err := a.mutate(ctx, rpc, edit, a.applyFirewall); err != nil {
		return nil, err
	}
	return a.FirewallGet(ctx, nil)
}

// noRule is a Delete's NotFound.
func noRule(kind, name string) error {
	return status.Errorf(codes.NotFound, "firewall.%s.%s not found", kind, name)
}

// port carries a proto port into the setting; checkPorts has refused one
// past 65535.
func port(v uint32) uint16 { return uint16(v) }

// checkPorts refuses a value that is not a port at all before it is cut down
// to one.
func checkPorts(kind, name string, ports ...uint32) error {
	for _, p := range ports {
		if p > 65535 {
			return status.Errorf(codes.InvalidArgument, "firewall.%s.%s: %d is not a port (1..65535)", kind, name, p)
		}
	}
	return nil
}

// FirewallForwardSet adds a forward rule, or replaces the one by that name.
func (a *API) FirewallForwardSet(ctx context.Context, req *api.FirewallForward) (*api.FirewallState, error) {
	name := req.GetName()
	if err := checkPorts("forward", name, req.GetPort(), req.GetPortEnd()); err != nil {
		return nil, err
	}
	return a.ruleChange(ctx, "FirewallForwardSet", "forward", a.p.Firewall.Forward.Controlled(), func(s *config.Setting) error {
		if s.Firewall.Forward == nil {
			s.Firewall.Forward = map[string]config.SettingForward{}
		}
		s.Firewall.Forward[name] = config.SettingForward{Enabled: req.GetEnabled(), In: req.GetInInterface(),
			Out: req.GetOutInterface(), Sources: slices.Clone(req.GetSources()), Destinations: slices.Clone(req.GetDestinations()),
			Protocol: req.GetProtocol(), Port: port(req.GetPort()), PortEnd: port(req.GetPortEnd())}
		return nil
	})
}

func (a *API) FirewallForwardDelete(ctx context.Context, req *api.FirewallRuleRef) (*api.FirewallState, error) {
	name := req.GetName()
	return a.ruleChange(ctx, "FirewallForwardDelete", "forward", a.p.Firewall.Forward.Controlled(), func(s *config.Setting) error {
		if _, ok := s.Firewall.Forward[name]; !ok {
			return noRule("forward", name)
		}
		delete(s.Firewall.Forward, name)
		return nil
	})
}

// FirewallDnatSet adds a dnat rule, or replaces the one by that name.
func (a *API) FirewallDnatSet(ctx context.Context, req *api.FirewallDnat) (*api.FirewallState, error) {
	name := req.GetName()
	if err := checkPorts("dnat", name, req.GetPort(), req.GetPortEnd(), req.GetToPort()); err != nil {
		return nil, err
	}
	return a.ruleChange(ctx, "FirewallDnatSet", "dnat", a.p.Firewall.Dnat.Controlled(), func(s *config.Setting) error {
		if s.Firewall.Dnat == nil {
			s.Firewall.Dnat = map[string]config.SettingDnat{}
		}
		s.Firewall.Dnat[name] = config.SettingDnat{Enabled: req.GetEnabled(), In: req.GetInInterface(),
			Protocol: req.GetProtocol(), Port: port(req.GetPort()), PortEnd: port(req.GetPortEnd()), To: req.GetTo(),
			ToPort: port(req.GetToPort()), Sources: slices.Clone(req.GetSources())}
		return nil
	})
}

func (a *API) FirewallDnatDelete(ctx context.Context, req *api.FirewallRuleRef) (*api.FirewallState, error) {
	name := req.GetName()
	return a.ruleChange(ctx, "FirewallDnatDelete", "dnat", a.p.Firewall.Dnat.Controlled(), func(s *config.Setting) error {
		if _, ok := s.Firewall.Dnat[name]; !ok {
			return noRule("dnat", name)
		}
		delete(s.Firewall.Dnat, name)
		return nil
	})
}

// FirewallSnatSet adds a snat rule, or replaces the one by that name.
func (a *API) FirewallSnatSet(ctx context.Context, req *api.FirewallSnat) (*api.FirewallState, error) {
	name := req.GetName()
	return a.ruleChange(ctx, "FirewallSnatSet", "snat", a.p.Firewall.Snat.Controlled(), func(s *config.Setting) error {
		if s.Firewall.Snat == nil {
			s.Firewall.Snat = map[string]config.SettingSnat{}
		}
		s.Firewall.Snat[name] = config.SettingSnat{Enabled: req.GetEnabled(), Out: req.GetOutInterface(),
			Sources: slices.Clone(req.GetSources()), To: req.GetTo()}
		return nil
	})
}

func (a *API) FirewallSnatDelete(ctx context.Context, req *api.FirewallRuleRef) (*api.FirewallState, error) {
	name := req.GetName()
	return a.ruleChange(ctx, "FirewallSnatDelete", "snat", a.p.Firewall.Snat.Controlled(), func(s *config.Setting) error {
		if _, ok := s.Firewall.Snat[name]; !ok {
			return noRule("snat", name)
		}
		delete(s.Firewall.Snat, name)
		return nil
	})
}
