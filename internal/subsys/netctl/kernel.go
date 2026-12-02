package netctl

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"github.com/rs/zerolog/log"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

// The kernel's network parameters come in two kinds. [network.kernel]'s are
// the box's: one value, written to all, default and every device on the host
// whoever made it, because what they change is what the box does. Each
// interface's ip_forward, accept_ra and disable_ipv6 are its own, written to
// that device alone. Either way a value left out is never touched, and taking
// one out of a file leaves the kernel's value as it is.

// boxParam is one kernel parameter [network.kernel] sets.
type boxParam struct {
	key string // the [network.kernel] key
	p   platform.ConfParam
	v   int
	// all is set for the one parameter that is written to all alone: the
	// kernel has a single switch for it, and writing all passes it down.
	all bool
}

// waits reports whether b is written after the firewall step, not with the
// rest: IPv6 forwarding going on must not come before the filter is in
// place.
func (b boxParam) waits() bool { return b.p == platform.IPv6Forwarding && b.v == 1 }

// box returns what [network.kernel] sets, in a fixed order.
func (c *Controller) box() []boxParam {
	k := c.p.Network.Kernel
	var out []boxParam
	if k.IPv6Forwarding != nil {
		out = append(out, boxParam{"ipv6_forwarding", platform.IPv6Forwarding, *k.IPv6Forwarding, true})
	}
	if k.RPFilter != nil {
		out = append(out, boxParam{"rp_filter", platform.IPv4RPFilter, *k.RPFilter, false})
	}
	if v := k.IgnoreRoutesWithLinkdown; v != nil {
		out = append(out, boxParam{"ignore_routes_with_linkdown", platform.IPv4IgnoreRoutesLinkdown, *v, false},
			boxParam{"ignore_routes_with_linkdown", platform.IPv6IgnoreRoutesLinkdown, *v, false})
	}
	if k.KeepAddrOnDown != nil {
		out = append(out, boxParam{"keep_addr_on_down", platform.IPv6KeepAddrOnDown, *k.KeepAddrOnDown, false})
	}
	return out
}

// ConvergeKernel writes [network.kernel] to all, default and every device on
// the host. With nothing in it, it touches nothing. It is diff-aware: a value
// already in place is only read. An ipv6_forwarding of 1 is not written here:
// it waits for the firewall (ConvergeForwarding). A 0 is, before anything
// else.
//
// A failure is about the params file and the host, never about a setting
// change, so callers log it rather than refuse the change.
func (c *Controller) ConvergeKernel(context.Context, *config.Setting) error {
	if len(c.box()) == 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	links, err := c.nl.LinkList()
	if err != nil {
		return fmt.Errorf("network.kernel: list links: %w", err)
	}
	devices := make([]string, len(links))
	for i, l := range links {
		devices[i] = l.Name
	}
	return c.writeBox(true, devices)
}

// writeBox writes [network.kernel] to devices, and to all and default when
// top is set. A device that went away in between, or that runs no IPv6, is
// skipped.
func (c *Controller) writeBox(top bool, devices []string) error {
	var errs []error
	for _, b := range c.box() {
		targets := devices
		switch {
		case b.all:
			if !top || b.waits() {
				continue
			}
			targets = []string{platform.ConfAll}
		case top:
			targets = append([]string{platform.ConfAll, platform.ConfDefault}, devices...)
		}
		changed := 0
		for _, dev := range targets {
			wrote, _, err := c.setConf(b.p, dev, b.v)
			switch {
			case err == nil:
				if wrote {
					changed++
				}
			case errors.Is(err, fs.ErrNotExist) && dev != platform.ConfAll && dev != platform.ConfDefault:
			case errors.Is(err, fs.ErrNotExist):
				errs = append(errs, fmt.Errorf("network.kernel.%s: this kernel has no %s", b.key, b.p.File(dev)))
			default:
				errs = append(errs, fmt.Errorf("network.kernel.%s = %d: %s: %w", b.key, b.v, dev, err))
			}
		}
		if changed > 0 {
			log.Info().Str("param", b.key).Str("file", b.p.File("*")).Int("value", b.v).Int("written", changed).
				Msg("netctl: kernel parameter from [network.kernel] written")
		}
	}
	return errors.Join(errs...)
}

// setConf makes p on dev v. It reads first and writes only a value that
// differs, reporting whether it wrote and what was there before.
func (c *Controller) setConf(p platform.ConfParam, dev string, v int) (wrote bool, was int, err error) {
	was, err = c.nl.ConfGet(p, dev)
	if err != nil || was == v {
		return false, was, err
	}
	if err := c.nl.ConfSet(p, dev, v); err != nil {
		return false, was, err
	}
	log.Debug().Str("file", p.File(dev)).Int("from", was).Int("to", v).Msg("netctl: kernel parameter written")
	return true, was, nil
}

// confKey is one device's parameter.
type confKey struct {
	p   platform.ConfParam
	dev string
}

// memberParam is one of an interface's own parameters.
type memberParam struct {
	key string // the setting key
	p   platform.ConfParam
	v   *int
}

// ownParams lists m's three in the order they are written: IPv6 on or off
// first, so accept_ra lands on a device in its final state.
func ownParams(m *member) []memberParam {
	return []memberParam{
		{"disable_ipv6", platform.IPv6Disable, m.want.DisableIPv6},
		{"accept_ra", platform.IPv6AcceptRA, m.want.AcceptRA},
		{"ip_forward", platform.IPv4Forwarding, m.want.IPForward},
	}
}

// memberConf writes m's own parameters as the setting has them, before its
// link is set up and its addresses go on. An ip_forward of 1 waits for
// ConvergeForwarding, after the firewall, unless the run says the firewall
// is up already; a 0 goes in here.
//
// The kernel running no IPv6 on the device — its MTU below 1280, say — leaves
// accept_ra and disable_ipv6 nowhere to go; that is logged and skipped, and
// disable_ipv6 = 1 holds anyway.
func (r *run) memberConf(m *member) error {
	var errs []error
	for _, mp := range ownParams(m) {
		if mp.v == nil || mp.p == platform.IPv4Forwarding && *mp.v == 1 && !r.forward {
			continue
		}
		err := r.c.setMemberConf(m, mp, r.record)
		switch {
		case err == nil:
		case errors.Is(err, fs.ErrNotExist) && mp.p != platform.IPv4Forwarding:
			if mp.p != platform.IPv6Disable || *mp.v != 1 {
				log.Warn().Str("interface", m.name).Str("device", m.device).Str("param", mp.key).
					Msg("netctl: the kernel runs no IPv6 on the interface; the parameter is not written")
			}
		default:
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// setMemberConf writes one of m's parameters, keeping what was there before
// when record is set, so a change that fails can put it back.
func (c *Controller) setMemberConf(m *member, mp memberParam, record bool) error {
	wrote, was, err := c.setConf(mp.p, m.device, *mp.v)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			if _, lerr := c.nl.LinkByName(m.device); errors.Is(lerr, platform.ErrLinkNotFound) {
				return hostErr(ErrNotPresent, "network.interface.%s: %v", m.name, ErrNotPresent)
			}
			return err
		}
		log.Debug().Err(err).Str("interface", m.name).Str("device", m.device).Msgf("netctl: writing %s failed", mp.key)
		return confRefused(m.name, mp.key, *mp.v, err)
	}
	if !wrote {
		return nil
	}
	if record {
		if _, ok := c.confPrior[confKey{mp.p, m.device}]; !ok {
			c.confPrior[confKey{mp.p, m.device}] = was
		}
	}
	log.Info().Str("interface", m.name).Str("device", m.device).Str("param", mp.key).Int("from", was).Int("to", *mp.v).
		Msg("netctl: kernel parameter set")
	return nil
}

// restoreConf puts back what the last change wrote to the interfaces' own
// parameters, before the converge that puts the old setting back: a
// disable_ipv6 left on would refuse the IPv6 addresses it is about to add.
// Only values the old setting does not have need it, but every one goes back:
// the converge writes the old setting's own right after.
func (c *Controller) restoreConf() []error {
	var errs []error
	for k, v := range c.confPrior {
		err := c.nl.ConfSet(k.p, k.dev, v)
		switch {
		case err == nil:
			log.Info().Str("file", k.p.File(k.dev)).Int("value", v).Msg("netctl: kernel parameter put back after a failed change")
		case errors.Is(err, fs.ErrNotExist):
		default:
			errs = append(errs, fmt.Errorf("network: put back %s = %d: %w", k.p.File(k.dev), v, err))
		}
	}
	clear(c.confPrior)
	return errs
}

// ForwardAfter makes forwarding wait for the firewall: while the setting has
// the firewall on and v4 (v6) reports its filter is not in place, no
// ip_forward = 1 of an interface (ipv6_forwarding = 1 of the box) is written.
// FORWARD may still be ACCEPT then, and forwarding on would let every
// interface reach every other. It is set once, before the first converge.
func (c *Controller) ForwardAfter(v4, v6 func() bool) { c.mayForward4, c.mayForward6 = v4, v6 }

// held4 reports whether IPv4 forwarding has to wait for the firewall, logging
// the interfaces among names that want it on.
func (c *Controller) held4(s *config.Setting, pl *plan, names []string) bool {
	if !s.Firewall.Enabled || c.mayForward4 == nil || c.mayForward4() {
		return false
	}
	var waiting []string
	for _, name := range names {
		if v := pl.members[name].want.IPForward; v != nil && *v == 1 {
			waiting = append(waiting, name)
		}
	}
	if len(waiting) > 0 {
		log.Error().Strs("interfaces", waiting).
			Msg("netctl: the firewall is enabled and its IPv4 filter is not in place; IPv4 forwarding stays as it is until it is")
	}
	return true
}

// forward6 writes an ipv6_forwarding of 1, unless the firewall is on and its
// IPv6 filter is not in place. The box's forwarding then stays as it is, on
// or off.
func (c *Controller) forward6(s *config.Setting) error {
	for _, b := range c.box() {
		if !b.waits() {
			continue
		}
		if s.Firewall.Enabled && c.mayForward6 != nil && !c.mayForward6() {
			log.Error().
				Msg("netctl: the firewall is enabled and its IPv6 filter is not in place; [network.kernel] ipv6_forwarding stays as it is until it is")
			continue
		}
		wrote, _, err := c.setConf(b.p, platform.ConfAll, b.v)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("network.kernel.%s: this kernel has no %s", b.key, b.p.File(platform.ConfAll))
		case err != nil:
			return fmt.Errorf("network.kernel.%s = %d: %s: %w", b.key, b.v, platform.ConfAll, err)
		}
		if wrote {
			log.Info().Str("param", b.key).Str("file", b.p.File("*")).Int("value", b.v).Int("written", 1).
				Msg("netctl: kernel parameter from [network.kernel] written")
		}
	}
	return nil
}

// ConvergeForwarding turns forwarding on: IPv4 for the interfaces whose
// ip_forward is 1, IPv6 for the box when [network.kernel] ipv6_forwarding is
// 1. It runs after the firewall step, so forwarding is never on before the
// firewall's FORWARD policy is in place, and not at all while the filter of
// that family is not (ForwardAfter); turning it off is the interface
// converge's and the kernel parameters', which come first.
//
// An interface whose device is not there is skipped: the interface converge
// has failed it, or, at startup, logged it. [network.kernel] is the params
// file's, so what fails there is logged, and never refuses a change;
// ReconcileForwarding returns it.
func (c *Controller) ConvergeForwarding(ctx context.Context, s *config.Setting) error {
	err4, err6 := c.convergeForwarding(ctx, s)
	if err6 != nil {
		log.Error().Err(err6).Msg("netctl: IPv6 forwarding from [network.kernel] could not be written; the change goes ahead")
	}
	return err4
}

// ReconcileForwarding is ConvergeForwarding for the startup converge, where a
// failure of either keeps the setting from counting as converged.
func (c *Controller) ReconcileForwarding(ctx context.Context, s *config.Setting) error {
	return errors.Join(c.convergeForwarding(ctx, s))
}

func (c *Controller) convergeForwarding(ctx context.Context, s *config.Setting) (err4, err6 error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	err6 = c.forward6(s)
	pl := newPlan(c.p, s)
	if c.held4(s, pl, sortedKeys(pl.members)) {
		return nil, err6
	}
	var errs []error
	for _, m := range pl.ordered() {
		if v := m.want.IPForward; v == nil || *v != 1 {
			continue
		}
		mp := memberParam{"ip_forward", platform.IPv4Forwarding, m.want.IPForward}
		err := c.setMemberConf(m, mp, !platform.IsRestoring(ctx))
		if err != nil && !errors.Is(err, ErrNotPresent) && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...), err6
}

// warnAcceptRA logs the interfaces whose accept_ra = 1 does nothing because
// [network.kernel] turns IPv6 forwarding on: the kernel then takes router
// advertisements only where accept_ra is 2.
func (c *Controller) warnAcceptRA(pl *plan) {
	if f := c.p.Network.Kernel.IPv6Forwarding; f == nil || *f != 1 {
		return
	}
	for _, name := range sortedKeys(pl.members) {
		if ra := pl.members[name].want.AcceptRA; ra != nil && *ra == 1 {
			log.Warn().Str("interface", name).
				Msg("netctl: accept_ra = 1 takes no router advertisements while [network.kernel] ipv6_forwarding = 1; 2 takes them")
		}
	}
}
