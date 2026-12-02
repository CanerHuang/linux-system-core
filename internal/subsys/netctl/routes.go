package netctl

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

// routeKey is a route's identity: destination, gateway, device and metric.
// The destination is masked and the metric is the one the kernel stores,
// because that is what a listing gives back.
type routeKey struct {
	dst    netip.Prefix
	gw     netip.Addr
	index  int
	metric uint32
}

// routeText is a route as an error message gives it: no device, which may be
// one known by an alternative name.
func routeText(r platform.Route) string {
	text := r.Dst.String()
	if r.Gateway.IsValid() {
		text += " via " + r.Gateway.String()
	}
	if r.Priority != 0 {
		text += fmt.Sprintf(" metric %d", r.Priority)
	}
	return text
}

func keyOf(r platform.Route) routeKey {
	return routeKey{r.Dst.Masked(), r.Gateway, r.LinkIndex, r.Metric()}
}

// routeID is a route on a known device: the device's index is left out, as
// it changes when the device is recreated.
type routeID struct {
	dst    netip.Prefix
	gw     netip.Addr
	metric uint32
}

func idOf(r platform.Route) routeID { return routeID{r.Dst.Masked(), r.Gateway, r.Metric()} }

// managedRoute reports a route this daemon could have configured. The ones
// the kernel derives on its own (INV-12) are its own: the connected route of
// every address (RTPROT_KERNEL) and routes learned from router
// advertisements (RTPROT_RA).
func managedRoute(r platform.Route) bool {
	return r.Protocol != unix.RTPROT_KERNEL && r.Protocol != unix.RTPROT_RA
}

// holding is what this daemon has done to one device it manages, so that
// letting go of the device undoes that and nothing else.
type holding struct {
	// foundAddrs and foundRoutes are what the device had, of the kinds this
	// daemon manages, when it was first converged.
	foundAddrs  []platform.Addr
	foundRoutes []platform.Route
	// addedAddrs and addedRoutes are what this daemon has put on it since.
	addedAddrs  map[netip.Prefix]bool
	addedRoutes map[routeID]bool
}

// ConvergeRoutes makes the main-table routes on managed interfaces exactly
// the configured ones. A route on an interface that is not on the host fails
// it, as ConvergeInterfaces fails on the interface.
//
// Routes the kernel derives on its own are left alone (INV-12): the connected
// route of every address (RTPROT_KERNEL) and routes learned from router
// advertisements (RTPROT_RA). Routes on devices that are not managed are not
// looked at.
func (c *Controller) ConvergeRoutes(ctx context.Context, s *config.Setting) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.convergeRoutes(s, newPlan(c.p, s), nil, platform.IsRestoring(ctx))
}

// ReconcileRoutes is ConvergeRoutes for the startup converge: a route on an
// interface that is not there is logged and skipped.
func (c *Controller) ReconcileRoutes(ctx context.Context, s *config.Setting) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.convergeRoutes(s, newPlan(c.p, s), nil, true)
}

// convergeRoutes converges the routes on the members in only, or on every
// member when only is nil. Routes on the other managed interfaces are neither
// added nor removed.
func (c *Controller) convergeRoutes(s *config.Setting, pl *plan, only map[string]bool, lenient bool) error {
	managed := map[int]bool{}
	indexOf := map[string]int{}
	nameOf := map[int]string{}
	held := map[int]*holding{}
	for name, m := range pl.members {
		if only != nil && !only[name] {
			continue
		}
		link, err := c.nl.LinkByName(m.device)
		if err != nil {
			continue // reported by the interface converge, which runs first
		}
		managed[link.Index] = true
		indexOf[name] = link.Index
		nameOf[link.Index] = name
		held[link.Index] = c.held[m.device]
	}

	var errs []error
	var wanted []platform.Route
	want := map[routeKey]bool{}
	for i, r := range s.Route {
		m, ok := pl.members[r.Interface]
		if !ok || only != nil && !only[r.Interface] {
			continue
		}
		// A disabled interface is down, and a route on it cannot go in;
		// that is what disabling it means, not a failure.
		if !m.want.On() {
			continue
		}
		index, ok := indexOf[r.Interface]
		if !ok {
			if lenient {
				log.Warn().Str("interface", m.name).Str("destination", r.Destination).
					Msg("netctl: skipping a route on an interface that is not on this host")
				continue
			}
			errs = append(errs, hostErr(ErrNotPresent, "route[%d]: interface %s is %v", i, r.Interface, ErrNotPresent))
			continue
		}
		dst, err := netip.ParsePrefix(r.Destination)
		if err != nil {
			return fmt.Errorf("route[%d]: %w", i, err)
		}
		gw, err := netip.ParseAddr(r.Gateway)
		if err != nil {
			return fmt.Errorf("route[%d]: %w", i, err)
		}
		rt := platform.Route{LinkIndex: index, Dst: dst.Masked(), Gateway: gw, Priority: uint32(r.Metric)}
		wanted = append(wanted, rt)
		want[keyOf(rt)] = true
	}

	existing, err := c.nl.RouteList()
	if err != nil {
		return err
	}
	present := map[routeKey]bool{}
	var extra []platform.Route
	for _, r := range existing {
		if !managed[r.LinkIndex] || !managedRoute(r) {
			continue
		}
		present[keyOf(r)] = true
		if !want[keyOf(r)] {
			extra = append(extra, r)
		}
	}
	del := func(r platform.Route) {
		if err := c.nl.RouteDel(r); err != nil && !gone(err) {
			errs = append(errs, refused(nameOf[r.LinkIndex], "remove route "+routeText(r), err))
			return
		}
		if h := held[r.LinkIndex]; h != nil {
			delete(h.addedRoutes, idOf(r))
		}
		log.Info().Stringer("dst", r.Dst).Stringer("via", r.Gateway).Int("link", r.LinkIndex).
			Uint32("metric", r.Metric()).Msg("netctl: removed route")
	}
	// The missing routes go in before the extra ones come out, so a route
	// that only changes its metric is never gone in between. The kernel
	// holds one route per destination and metric, though, so an extra one
	// in the way of a missing one has to come out first.
	//
	// One route failing to install (a gateway that is not on-link, say) does
	// not stop the others: a default route that does go in is what keeps the
	// box reachable.
	for _, r := range wanted {
		if present[keyOf(r)] {
			continue
		}
		extra = slices.DeleteFunc(extra, func(x platform.Route) bool {
			if x.Dst.Masked() == r.Dst && x.Metric() == r.Metric() {
				del(x)
				return true
			}
			return false
		})
		if err := c.nl.RouteAdd(r); err != nil {
			errs = append(errs, refused(nameOf[r.LinkIndex], "add route "+routeText(r), err))
			continue
		}
		if h := held[r.LinkIndex]; h != nil {
			h.addedRoutes[idOf(r)] = true
		}
		log.Info().Stringer("dst", r.Dst).Stringer("via", r.Gateway).Int("link", r.LinkIndex).
			Uint32("metric", r.Metric()).Msg("netctl: added route")
	}
	for _, r := range extra {
		del(r)
	}
	return errors.Join(errs...)
}

// PruneUnreachableRoutes drops from s the routes on name whose gateway is no
// longer inside any of the interface's prefixes, and returns them (INV-10).
//
// It runs on the setting, before anything is applied: a route left behind
// with an off-link gateway can never be installed again, so the next boot
// would fail on it.
func PruneUnreachableRoutes(s *config.Setting, name string) []config.SettingRoute {
	var prefixes []netip.Prefix
	for _, cidr := range s.Network.Interface[name].IPs {
		if p, err := netip.ParsePrefix(cidr); err == nil {
			prefixes = append(prefixes, p)
		}
	}
	var kept, dropped []config.SettingRoute
	for _, r := range s.Route {
		if r.Interface != name || gatewayOnLink(r.Gateway, prefixes) {
			kept = append(kept, r)
			continue
		}
		dropped = append(dropped, r)
	}
	s.Route = kept
	return dropped
}

// DropRoutes removes from s every route on name and returns them: an
// interface that is deleted takes its routes with it.
func DropRoutes(s *config.Setting, name string) []config.SettingRoute {
	var dropped []config.SettingRoute
	s.Route = slices.DeleteFunc(s.Route, func(r config.SettingRoute) bool {
		if r.Interface == name {
			dropped = append(dropped, r)
			return true
		}
		return false
	})
	return dropped
}

func gatewayOnLink(gateway string, prefixes []netip.Prefix) bool {
	gw, err := netip.ParseAddr(gateway)
	if err != nil {
		return false
	}
	for _, p := range prefixes {
		if p.Contains(gw) {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
