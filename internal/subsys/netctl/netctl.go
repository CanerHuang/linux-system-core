// Package netctl owns the network interfaces: the NICs it has been told
// about, and the VLANs and bridges the setting defines, which it creates and
// deletes. For each it converges link state, MTU, addresses, the routes on it
// and its own kernel parameters, and it reports their live state.
//
// An interface is managed when it has an alternative name in the params file,
// has an entry in the setting, or is the parent or a port of one that has.
// Nothing else is touched: a listed device no one has configured is reported
// but left alone, and an address or route on any other device is not this
// daemon's, whatever it looks like. The one exception is [network.kernel],
// which is the box's and goes to every device.
package netctl

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

// Controller converges the managed interfaces and their routes.
type Controller struct {
	p  *config.Params
	nl platform.Linker
	sc platform.Systemctl

	// mu keeps an operator change, a startup converge and a relink from
	// interleaving their device, address and route edits.
	mu sync.Mutex
	// applied is the setting the last full converge worked from: the old
	// side when the next one decides which VLANs and bridges to delete. It
	// is recorded before the converge runs, so a change that fails half way
	// and is put back still deletes what it created. It is nil until the
	// first one, so a daemon that just started deletes nothing.
	applied *config.Setting
	// takenOver holds the devices the template entries of
	// [network.takeover] have been applied to.
	takenOver map[string]bool
	// made holds the VLANs and bridges this daemon created, or found already
	// as the setting has them and took on. Only those are ever deleted or
	// replaced: a device someone else made under the same name is left
	// alone even while the setting names it. It starts empty, so a daemon
	// that just started treats every existing device as someone else's.
	made map[string]bool
	// held is, by device, what this daemon has done to each device it
	// manages: letting go of one undoes that and nothing else.
	held map[string]*holding
	// flaps holds, by device, when its up / down was last corrected after a
	// link event, and stopped the devices the flap guard has given up on.
	flaps   map[string][]time.Time
	stopped map[string]bool
	now     func() time.Time
	// seenIndex is the ifindex each device had when it was last converged;
	// a different one means the device was created anew in between.
	seenIndex map[string]int
	// linkSet is, by device, the link this daemon last set or found it on,
	// with what its driver reported then (see run.linkSettings).
	linkSet map[string]linkSet
	// confPrior holds what the interfaces' own kernel parameters were before
	// the change being applied wrote them, for putting back should it fail.
	confPrior map[confKey]int
	// mayForward4 and mayForward6 report whether forwarding of each family
	// may go on while the setting has the firewall on; see ForwardAfter.
	mayForward4, mayForward6 func() bool
	// record is where the takeover notes what it changes; nil notes nothing.
	record *platform.TakeoverLog

	// managed is the plan Watch maps link events against. It is swapped
	// rather than guarded by mu: a converge holding mu can be waiting for a
	// watch to take an event, and a watch waiting for mu would never take it.
	managed atomic.Pointer[plan]
}

func New(p *config.Params, nl platform.Linker, sc platform.Systemctl) *Controller {
	c := &Controller{p: p, nl: nl, sc: sc, takenOver: map[string]bool{}, made: map[string]bool{}, held: map[string]*holding{},
		flaps: map[string][]time.Time{}, stopped: map[string]bool{}, now: time.Now, seenIndex: map[string]int{},
		linkSet:   map[string]linkSet{},
		confPrior: map[confKey]int{}}
	c.managed.Store(newPlan(p, nil))
	return c
}

// RecordTakeover makes the takeover note every unit it masks or disables in
// l before it does, for systemcore -release.
func (c *Controller) RecordTakeover(l *platform.TakeoverLog) { c.record = l }

// aliases returns the alternative names, sorted.
func (c *Controller) aliases() []string { return sortedKeys(c.p.Network.Physical) }

// TakeOver makes netctl the only thing configuring the managed interfaces, by
// going through [network.takeover] in the order it is written. A unit that is
// not installed is skipped. A template entry is applied to the instance of
// every NIC with an alternative name now, and to every other device as it
// becomes managed (takeOverDevice).
//
// Every NIC with an alternative name must exist first. A missing one is
// almost always a config written for another machine, and finding that out
// after the network managers are gone would leave a box nobody can reach.
// NICs without one are not checked: they are configured when they are there.
func (c *Controller) TakeOver(ctx context.Context) error {
	for _, alias := range c.aliases() {
		dev := c.p.Network.Physical[alias].Device
		if _, err := c.nl.LinkByName(dev); err != nil {
			return fmt.Errorf("network.physical.%s: device %q: %w", alias, dev, err)
		}
	}
	c.warnShadowed()
	if len(c.p.Network.Takeover) == 0 {
		log.Warn().Msg("netctl: [network.takeover] is empty; any other network manager on this host keeps configuring the NICs too")
	}
	for _, name := range c.p.TakeoverNames() {
		t := c.p.Network.Takeover[name]
		if t.Template() {
			for _, alias := range c.aliases() {
				if err := c.takeOverInstance(ctx, name, t, c.p.Network.Physical[alias].Device); err != nil {
					return err
				}
			}
			continue
		}
		state, err := c.sc.LoadState(ctx, t.Unit)
		if err != nil {
			log.Warn().Err(err).Str("unit", t.Unit).Msg("netctl: cannot tell whether the unit is installed; leaving it alone")
			continue
		}
		if state == "not-found" {
			logNotInstalled(name, t.Unit)
			continue
		}
		if err := c.takeOverUnit(ctx, t.Unit, t.Action, t.Stop, state == "masked"); err != nil {
			return err
		}
	}
	for _, alias := range c.aliases() {
		c.takenOver[c.p.Network.Physical[alias].Device] = true
	}
	return nil
}

// takeOverInstance applies template entry t to dev's instance. A mask is
// applied whether or not the template's package is installed, so a later
// install cannot bring the instance back either; there is nothing to disable
// in an instance that is not installed.
//
// ifup@<device> is the case in point: ifupdown starts it from a udev rule
// for every allow-hotplug interface, at boot and whenever the device
// reappears, and disabling networking.service does not reach it. It is not
// stopped: a running instance is a dhclient or nothing, and stopping it runs
// ifdown on that device, which would cut off an operator connected through it.
func (c *Controller) takeOverInstance(ctx context.Context, name string, t config.TakeoverSpec, dev string) error {
	unit := instanceUnit(t.Unit, dev)
	state, err := c.sc.LoadState(ctx, unit)
	if err != nil {
		log.Warn().Err(err).Str("unit", unit).Msg("netctl: cannot tell whether the unit is installed or masked; leaving it alone")
		return nil
	}
	if state == "not-found" && t.Action == config.TakeoverDisable {
		logNotInstalled(name, unit)
		return nil
	}
	return c.takeOverUnit(ctx, unit, t.Action, t.Stop, state == "masked")
}

// warnShadowed logs every device whose own name is also an alternative name
// for another NIC. The alternative name wins, so that device cannot be
// configured at all.
func (c *Controller) warnShadowed() {
	links, err := c.nl.LinkList()
	if err != nil {
		log.Warn().Err(err).Msg("netctl: cannot list links to look for names an alternative name shadows")
		return
	}
	for _, l := range links {
		if spec, ok := c.p.Network.Physical[l.Name]; ok && spec.Device != l.Name {
			log.Warn().Str("device", l.Name).Str("alternative_for", spec.Device).
				Msg("netctl: a device is named like an alternative name for another NIC; the alternative name wins and this device cannot be configured")
		}
	}
}

// logNotInstalled notes a [network.takeover] entry skipped for its unit not
// being installed: most hosts lack a few of them, and the line is how a
// misspelt unit name is found.
func logNotInstalled(name, unit string) {
	log.Debug().Str("takeover", name).Str("unit", unit).Msg("netctl: the unit is not installed; skipping it")
}

// takeOverUnit stops unit when stop is set and it is running, after keeping
// it off: masked first, so nothing can start it again between the two
// steps; disabled after. A mask or a disable is in the takeover record
// before anything is done to the unit: a record that cannot be written
// leaves the unit as it was.
func (c *Controller) takeOverUnit(ctx context.Context, unit, action string, stop, masked bool) error {
	needOff := !masked
	// A masked unit cannot start, so there is nothing to disable either.
	if action == config.TakeoverDisable && !masked {
		state, err := c.sc.IsEnabled(ctx, unit)
		if err != nil {
			return fmt.Errorf("take over from %s: %w", unit, err)
		}
		needOff = state == platform.UnitEnabled
	}
	active := false
	if stop {
		var err error
		if active, err = c.sc.IsActive(ctx, unit); err != nil {
			return fmt.Errorf("take over from %s: %w", unit, err)
		}
	}
	if !needOff && !active {
		return nil
	}
	log.Warn().Str("unit", unit).Bool("stop", active).Str("action", action).
		Msg("netctl: taking over network management from a conflicting unit")
	if needOff {
		if err := c.record.Unit(unit, recordedAction(action)); err != nil {
			return fmt.Errorf("take over from %s: %w", unit, err)
		}
	}
	if needOff && action == config.TakeoverMask {
		if err := c.sc.Mask(ctx, unit); err != nil {
			return fmt.Errorf("mask %s: %w", unit, err)
		}
	}
	if active {
		if err := c.sc.Stop(ctx, unit); err != nil {
			return fmt.Errorf("stop %s: %w", unit, err)
		}
	}
	if needOff && action == config.TakeoverDisable {
		if err := c.sc.Disable(ctx, unit); err != nil {
			return fmt.Errorf("disable %s: %w", unit, err)
		}
	}
	return nil
}

// takeOverDevice applies the template entries of [network.takeover] to dev
// the first time dev is converged, as TakeOver does for the NICs with
// alternative names. A failure only costs a hotplug configuring the device
// behind this daemon's back, so it is logged and tried again at the next
// converge.
func (c *Controller) takeOverDevice(dev string) {
	if c.takenOver[dev] {
		return
	}
	ctx := context.Background()
	for _, name := range c.p.TakeoverNames() {
		if t := c.p.Network.Takeover[name]; t.Template() {
			if err := c.takeOverInstance(ctx, name, t, dev); err != nil {
				log.Warn().Err(err).Str("device", dev).Msg("netctl: taking over from a unit for a newly managed device failed")
				return
			}
		}
	}
	c.takenOver[dev] = true
}

// instanceUnit is template's instance for dev, named the way
// `systemd-escape --template` does it: "-" and anything outside
// [A-Za-z0-9:_.] become \xNN, and so does a leading ".".
func instanceUnit(template, dev string) string {
	at := strings.LastIndexByte(template, '@')
	var b strings.Builder
	b.WriteString(template[:at+1])
	for i := 0; i < len(dev); i++ {
		ch := dev[i]
		plain := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' ||
			ch == ':' || ch == '_' || ch == '.' && i > 0
		if plain {
			b.WriteByte(ch)
		} else {
			fmt.Fprintf(&b, `\x%02x`, ch)
		}
	}
	b.WriteString(template[at+1:])
	return b.String()
}

// Known reports whether name is something to act on: an alternative name, an
// interface s has or refers to as a parent or port, or a device on the host.
// A name that is none of these is not found, rather than an interface that
// is not present.
func (c *Controller) Known(s *config.Setting, name string) bool {
	if _, ok := newPlan(c.p, s).members[name]; ok {
		return true
	}
	_, err := c.nl.LinkByName(name)
	return !errors.Is(err, platform.ErrLinkNotFound)
}

// Dependents returns the VLANs that have name as their parent and the bridge
// that has it as a port: what has to go before name can.
func Dependents(s *config.Setting, name string) []string {
	var out []string
	for _, other := range sortedKeys(s.Network.Interface) {
		ifc := s.Network.Interface[other]
		if ifc.Kind == config.KindVlan && ifc.Parent == name ||
			ifc.Kind == config.KindBridge && slices.Contains(ifc.Ports, name) {
			out = append(out, other)
		}
	}
	return out
}
