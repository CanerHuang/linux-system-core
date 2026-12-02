package server

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"systemcore/internal/config"
	"systemcore/internal/subsys/fwctl"
	"systemcore/internal/subsys/netctl"
	api "systemcore/pkg/api/v1"
)

func (a *API) NetworkGet(context.Context, *emptypb.Empty) (*api.NetworkState, error) {
	return networkToPB(a.p, a.d.Net.State(a.d.Store.Setting())), nil
}

// noInterface is every network RPC's NotFound: for a name nothing goes by, a
// device with nothing in the setting to act on, and the device behind an
// alternative name alike. One wording for all three, so the answer does not
// tell them apart — telling the last one apart would give the device away.
func noInterface(name string) error {
	return status.Errorf(codes.NotFound, "network.interface.%s not found", name)
}

// NetworkSet replaces one interface's addresses, and its MTU when one is
// given. The name is an alternative name, an interface in the setting, or a
// listed device nothing has configured yet, which this starts managing.
// Routes on that interface whose gateway the new addresses no longer reach
// are dropped from the setting in the same change (INV-10): left in, they
// could never be installed again and the next boot would fail on them.
func (a *API) NetworkSet(ctx context.Context, req *api.NetworkSetRequest) (*api.NetworkState, error) {
	name := req.GetName()
	n, ok := a.p.Network.Resolve(name)
	if !ok {
		return nil, noInterface(name)
	}
	if !n.Control {
		return nil, denied("network.interface." + name)
	}
	err := a.mutate(ctx, "NetworkSet", func(s *config.Setting) error {
		if !a.d.Net.Known(s, name) {
			return noInterface(name)
		}
		ifc := s.Network.Interface[name]
		ifc.IPs = slices.Clone(req.GetIps())
		if req.GetMtu() != 0 {
			ifc.MTU = int(req.GetMtu())
		}
		if s.Network.Interface == nil {
			s.Network.Interface = map[string]config.SettingInterface{}
		}
		s.Network.Interface[name] = ifc
		a.pruneRoutes("NetworkSet", s, name)
		return nil
	}, a.applyNetwork)
	a.publishNetwork()
	if err != nil {
		return nil, err
	}
	return a.NetworkGet(ctx, nil)
}

// NetworkInterfaceSet creates a VLAN or bridge, or replaces one whole: its
// topology, addresses and MTU. Changing a VLAN's parent or id deletes and
// recreates it, which the converge does by comparing with the setting before.
// A bridge's mac is the one given, or, left out, the one the bridge has; a new
// bridge left without one gets a random one from the store. A new mac goes
// onto the bridge as it is.
func (a *API) NetworkInterfaceSet(ctx context.Context, req *api.NetworkInterfaceSetRequest) (*api.NetworkState, error) {
	name, kind := req.GetName(), req.GetKind()
	limit, ok := a.kindLimit(kind)
	if !ok {
		return nil, status.Errorf(codes.InvalidArgument, "kind %q must be %q or %q", kind, config.KindVlan, config.KindBridge)
	}
	if _, alias := a.p.Network.Physical[name]; alias {
		return nil, status.Errorf(codes.InvalidArgument,
			"network.interface.%s is a physical NIC; only a %s or %s is set here", name, config.KindVlan, config.KindBridge)
	}
	if !limit.Controlled() {
		return nil, denied("network." + kind)
	}
	err := a.mutate(ctx, "NetworkInterfaceSet", func(s *config.Setting) error {
		if cur, exists := s.Network.Interface[name]; exists && cur.Kind != kind {
			if cur.Kind == "" {
				return status.Errorf(codes.InvalidArgument,
					"network.interface.%s is a device of its own; only a %s or %s is set here", name, config.KindVlan, config.KindBridge)
			}
			// Turning one kind into the other deletes one and creates the
			// other, so both have to be open to change.
			if other, _ := a.kindLimit(cur.Kind); !other.Controlled() {
				return denied("network." + cur.Kind)
			}
		}
		if s.Network.Interface == nil {
			s.Network.Interface = map[string]config.SettingInterface{}
		}
		cur := s.Network.Interface[name]
		mac := strings.ToLower(req.GetMac())
		if mac == "" && kind == config.KindBridge && cur.Kind == config.KindBridge {
			mac = cur.MAC
		}
		s.Network.Interface[name] = config.SettingInterface{
			// Replacing an interface keeps it enabled or disabled, and its
			// kernel parameters: those are NetworkInterfaceEnable's, Disable's
			// and KernelSet's to change.
			Enabled:     cur.Enabled,
			IPForward:   cur.IPForward,
			AcceptRA:    cur.AcceptRA,
			DisableIPv6: cur.DisableIPv6,
			Kind:        kind,
			Parent:      req.GetParent(),
			VlanID:      int(req.GetVlanId()),
			Ports:       slices.Clone(req.GetPorts()),
			IPs:         slices.Clone(req.GetIps()),
			MTU:         int(req.GetMtu()),
			MAC:         mac,
		}
		a.pruneRoutes("NetworkInterfaceSet", s, name)
		return nil
	}, a.applyNetwork)
	a.publishNetwork()
	if err != nil {
		return nil, err
	}
	return a.NetworkGet(ctx, nil)
}

// NetworkInterfaceDelete deletes a VLAN or bridge, or stops managing a device
// that has no alternative name, whose addresses this daemon then removes. The
// routes on it go from the setting with it. An interface a VLAN is on, or
// that is a bridge's port, has to be freed first.
func (a *API) NetworkInterfaceDelete(ctx context.Context, req *api.NetworkInterfaceRef) (*api.NetworkState, error) {
	name := req.GetName()
	n, ok := a.p.Network.Resolve(name)
	if !ok {
		return nil, noInterface(name)
	}
	if n.Alias {
		return nil, status.Errorf(codes.InvalidArgument,
			"network.interface.%s is an alternative name from the params file and cannot be deleted", name)
	}
	err := a.mutate(ctx, "NetworkInterfaceDelete", func(s *config.Setting) error {
		// A parent or port is managed whether or not it has an entry, so
		// that is what to tell the caller first.
		if users := netctl.Dependents(s, name); len(users) > 0 {
			return status.Errorf(codes.FailedPrecondition,
				"network.interface.%s is used by %s; change or delete that first", name, strings.Join(users, ", "))
		}
		cur, ok := s.Network.Interface[name]
		if !ok {
			return noInterface(name)
		}
		if limit, created := a.kindLimit(cur.Kind); created && !limit.Controlled() {
			return denied("network." + cur.Kind)
		}
		// An input rule limited to interfaces would be left open on all of
		// them with this one taken out of its list, so it has to change first.
		if rules := s.InputsUsing(name); len(rules) > 0 {
			return status.Errorf(codes.FailedPrecondition,
				"network.interface.%s is in the interfaces of firewall.input.%s; take it out of the rule first",
				name, strings.Join(rules, ", firewall.input."))
		}
		delete(s.Network.Interface, name)
		for _, r := range netctl.DropRoutes(s, name) {
			log.Warn().Str("rpc", "NetworkInterfaceDelete").Str("destination", r.Destination).Str("gateway", r.Gateway).
				Str("interface", r.Interface).Msg("server: dropping a route on an interface that is being deleted")
		}
		for _, rule := range s.DropFirewallRules(name) {
			log.Warn().Str("rpc", "NetworkInterfaceDelete").Str("rule", "firewall."+rule).Str("interface", name).
				Msg("server: dropping a firewall rule on an interface that is being deleted")
		}
		return nil
	}, a.applyNetwork)
	a.publishNetwork()
	if err != nil {
		return nil, err
	}
	return a.NetworkGet(ctx, nil)
}

// NetworkInterfaceDisable keeps an interface down with none of its addresses;
// see the proto for what that takes in. A listed device nothing manages yet
// is taken under management to be kept down.
func (a *API) NetworkInterfaceDisable(ctx context.Context, req *api.NetworkInterfaceRef) (*api.NetworkState, error) {
	return a.setInterfaceOn(ctx, "NetworkInterfaceDisable", req.GetName(), false)
}

// NetworkInterfaceEnable lets a disabled interface come back as the setting
// has it. An interface the setting has no entry for is enabled already.
func (a *API) NetworkInterfaceEnable(ctx context.Context, req *api.NetworkInterfaceRef) (*api.NetworkState, error) {
	return a.setInterfaceOn(ctx, "NetworkInterfaceEnable", req.GetName(), true)
}

// NetworkInterfaceKernelSet replaces one interface's own kernel parameters as
// a set: the ones given are set, the ones left out go back to not touched.
// Permissions and names are as for NetworkInterfaceDisable; see the proto.
func (a *API) NetworkInterfaceKernelSet(ctx context.Context, req *api.NetworkInterfaceKernelSetRequest) (*api.NetworkState, error) {
	name := req.GetName()
	n, ok := a.p.Network.Resolve(name)
	if !ok {
		return nil, noInterface(name)
	}
	if !n.Control {
		return nil, denied("network.interface." + name)
	}
	ipForward, acceptRA, disableIPv6 := intOf(req.IpForward), intOf(req.AcceptRa), intOf(req.DisableIpv6)
	err := a.mutate(ctx, "NetworkInterfaceKernelSet", func(s *config.Setting) error {
		if !a.d.Net.Known(s, name) {
			return noInterface(name)
		}
		ifc, exists := s.Network.Interface[name]
		// Nothing to set on a device nothing manages: taking it under
		// management for that would only clear its addresses.
		if !exists && ipForward == nil && acceptRA == nil && disableIPv6 == nil {
			return nil
		}
		ifc.IPForward, ifc.AcceptRA, ifc.DisableIPv6 = ipForward, acceptRA, disableIPv6
		if s.Network.Interface == nil {
			s.Network.Interface = map[string]config.SettingInterface{}
		}
		s.Network.Interface[name] = ifc
		return nil
	}, a.applyNetwork)
	a.publishNetwork()
	if err != nil {
		return nil, err
	}
	return a.NetworkGet(ctx, nil)
}

// NetworkInterfaceLinkSet replaces a NIC's autoneg, speed and duplex as a
// set; none of them goes back to leaving the link alone. Names and
// permissions are as for NetworkInterfaceKernelSet; see the proto.
func (a *API) NetworkInterfaceLinkSet(ctx context.Context, req *api.NetworkInterfaceLinkSetRequest) (*api.NetworkState, error) {
	name := req.GetName()
	n, ok := a.p.Network.Resolve(name)
	if !ok {
		return nil, noInterface(name)
	}
	if !n.Control {
		return nil, denied("network.interface." + name)
	}
	if req.Speed != nil && req.GetSpeed() == 0 {
		return nil, status.Errorf(codes.InvalidArgument, "network.interface.%s.speed 0 must be a number of Mb/s, above 0", name)
	}
	var autoneg *bool
	if req.Autoneg != nil {
		on := req.GetAutoneg()
		autoneg = &on
	}
	err := a.mutate(ctx, "NetworkInterfaceLinkSet", func(s *config.Setting) error {
		if !a.d.Net.Known(s, name) {
			return noInterface(name)
		}
		ifc, exists := s.Network.Interface[name]
		// Nothing to set on a device nothing manages: taking it under
		// management for that would only clear its addresses.
		if !exists && req.Autoneg == nil && req.Speed == nil && req.Duplex == nil {
			return nil
		}
		ifc.Autoneg, ifc.Speed, ifc.Duplex = autoneg, int(req.GetSpeed()), req.GetDuplex()
		if s.Network.Interface == nil {
			s.Network.Interface = map[string]config.SettingInterface{}
		}
		s.Network.Interface[name] = ifc
		return nil
	}, a.applyNetwork)
	a.publishNetwork()
	if err != nil {
		return nil, err
	}
	return a.NetworkGet(ctx, nil)
}

func (a *API) setInterfaceOn(ctx context.Context, rpc, name string, on bool) (*api.NetworkState, error) {
	n, ok := a.p.Network.Resolve(name)
	if !ok {
		return nil, noInterface(name)
	}
	if !n.Control {
		return nil, denied("network.interface." + name)
	}
	err := a.mutate(ctx, rpc, func(s *config.Setting) error {
		if !a.d.Net.Known(s, name) {
			return noInterface(name)
		}
		ifc, exists := s.Network.Interface[name]
		if !exists && on {
			return nil
		}
		ifc.SetOn(on)
		if s.Network.Interface == nil {
			s.Network.Interface = map[string]config.SettingInterface{}
		}
		s.Network.Interface[name] = ifc
		return nil
	}, a.applyNetwork)
	a.publishNetwork()
	if err != nil {
		return nil, err
	}
	return a.NetworkGet(ctx, nil)
}

// kindLimit returns the params limit of a VLAN or bridge kind, and false for
// anything else.
func (a *API) kindLimit(kind string) (config.KindLimit, bool) {
	switch kind {
	case config.KindVlan:
		return a.p.Network.Vlan, true
	case config.KindBridge:
		return a.p.Network.Bridge, true
	}
	return config.KindLimit{}, false
}

func (a *API) pruneRoutes(rpc string, s *config.Setting, name string) {
	for _, r := range netctl.PruneUnreachableRoutes(s, name) {
		log.Warn().Str("rpc", rpc).Str("destination", r.Destination).Str("gateway", r.Gateway).
			Str("interface", r.Interface).Msg("server: dropping a route whose gateway is no longer on-link")
	}
}

// applyNetwork is the apply step of every network change: devices and
// addresses, then routes.
func (a *API) applyNetwork(ctx context.Context, s *config.Setting) error {
	// [network.kernel] is the params file's: what fails there is logged and
	// never refuses the change.
	if err := a.d.Net.ConvergeKernel(ctx, s); err != nil {
		log.Error().Err(err).Msg("server: [network.kernel] could not all be written; the change goes ahead")
	}
	if err := a.d.Net.ConvergeInterfaces(ctx, s); err != nil {
		return err
	}
	if err := a.d.Net.ConvergeRoutes(ctx, s); err != nil {
		return err
	}
	// The rules name interfaces: a bridge that came or went, an interface a
	// prefix of the params now matches, rules dropped with an interface.
	// Nothing runs when the filter would come out the same. A firewall that
	// fails is logged and does not hold the network change back: it is the
	// firewall that needs fixing, and its failure keeps forwarding off.
	if err := a.d.Firewall.Refresh(ctx, s); err != nil {
		// Only rules left out: the rest followed.
		if _, only := err.(*fwctl.SkippedError); only {
			log.Error().Err(err).Msg("server: the firewall followed the network change; these rules are refused by the host and not installed")
		} else {
			log.Error().Err(err).Msg("server: the firewall could not follow the network change")
		}
	}
	// The firewall has been up since startup, so forwarding can go on now.
	return a.d.Net.ConvergeForwarding(ctx, s)
}

func (a *API) RouteList(context.Context, *emptypb.Empty) (*api.RouteListResponse, error) {
	return &api.RouteListResponse{Routes: routesToPB(a.d.Store.Setting().Route)}, nil
}

func (a *API) RouteSet(ctx context.Context, req *api.RouteSetRequest) (*api.RouteListResponse, error) {
	err := a.mutate(ctx, "RouteSet", func(s *config.Setting) error {
		s.Route = routesFromPB(req.GetRoutes())
		return nil
	}, a.d.Net.ConvergeRoutes)
	if err != nil {
		return nil, err
	}
	return a.RouteList(ctx, nil)
}

// NetworkStateStream sends the current state at once, then every change.
func (a *API) NetworkStateStream(_ *emptypb.Empty, stream grpc.ServerStreamingServer[api.NetworkState]) error {
	if _, ok := a.network.Latest(); !ok {
		a.publishNetwork()
	}
	updates, cancel := a.network.Subscribe()
	defer cancel()
	for {
		select {
		case <-stream.Context().Done():
			return nil
		case st := <-updates:
			if err := stream.Send(networkToPB(a.p, st)); err != nil {
				return err
			}
		}
	}
}

// WatchNetwork feeds NetworkStateStream from link events until ctx ends. The
// daemon runs it alongside the sampler.
//
// Events only say "look again": the push re-reads State once they have
// settled for netctl.Settle, so it carries where a flapping cable ended up,
// not every bounce. Nothing here converges; that is the daemon's own watch.
func (a *API) WatchNetwork(ctx context.Context) {
	kick := make(chan struct{}, 1)
	go func() {
		var timer <-chan time.Time
		for {
			select {
			case <-ctx.Done():
				return
			case <-kick:
				if timer == nil {
					timer = time.After(netctl.Settle)
				}
			case <-timer:
				timer = nil
				a.publishNetwork()
			}
		}
	}()
	if err := a.d.Net.Watch(ctx, func(netctl.LinkEvent) {
		select {
		case kick <- struct{}{}:
		default:
		}
	}); err != nil && ctx.Err() == nil {
		log.Error().Err(err).Msg("server: link event watch ended; NetworkStateStream only updates on NetworkSet")
	}
}

// publishNetwork pushes the current state when any field the stream promises
// to track has changed. Events for parts it does not report (a link's
// statistics, its queue length) would otherwise re-send identical state.
func (a *API) publishNetwork() {
	cur := a.d.Net.State(a.d.Store.Setting())
	if prev, ok := a.network.Latest(); ok && sameNetwork(prev, cur) {
		return
	}
	a.network.Publish(cur)
}

func sameNetwork(a, b []netctl.InterfaceState) bool {
	return slices.EqualFunc(a, b, func(x, y netctl.InterfaceState) bool {
		return x.Name == y.Name && x.AdminUp == y.AdminUp && x.Carrier == y.Carrier &&
			x.MTU == y.MTU && x.MTUSetting == y.MTUSetting && x.OperStatus == y.OperStatus && x.Present == y.Present &&
			x.Managed == y.Managed && x.Kind == y.Kind && x.DeviceKind == y.DeviceKind &&
			x.Parent == y.Parent && x.VlanID == y.VlanID && slices.Equal(x.Ports, y.Ports) && x.Enabled == y.Enabled &&
			slices.Equal(x.IPs, y.IPs) && sameInt(x.IPForward, y.IPForward) && sameInt(x.AcceptRA, y.AcceptRA) &&
			sameInt(x.DisableIPv6, y.DisableIPv6) && x.MAC == y.MAC &&
			sameBool(x.Autoneg, y.Autoneg) && x.Speed == y.Speed && x.Duplex == y.Duplex &&
			x.LinkSpeed == y.LinkSpeed && x.LinkDuplex == y.LinkDuplex && slices.Equal(x.LinkModes, y.LinkModes)
	})
}

func sameInt(a, b *int) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }

func sameBool(a, b *bool) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
