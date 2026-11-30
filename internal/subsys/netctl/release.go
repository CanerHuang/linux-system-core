package netctl

import (
	"context"
	"slices"
	"strings"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

// recordedAction is how the takeover record names a [network.takeover]
// action.
func recordedAction(action string) string {
	if action == config.TakeoverMask {
		return platform.UnitMasked
	}
	return platform.UnitDisabledByTakeover
}

// Release gives back to the units of [network.takeover] what the takeover
// took from them, for systemcore -release. It changes only what decides who
// configures the network at the next boot: nothing is started or stopped,
// and the addresses, routes and firewall stay as they are.
//
// A unit the record has is put back as the record says, if it is still the
// way the takeover left it. Of the others, a mask entry's unit that is masked
// now is unmasked all the same: whoever masked it — a systemCore that kept no
// record, or an administrator — unmasking only gives back the enable state
// the unit had, and a unit left masked can keep the box off the network
// after the reboot. A disable entry's unit that is disabled is only reported,
// with the command: what it was before is not known.
func Release(ctx context.Context, p *config.Params, sc platform.Systemctl, r *platform.Release) {
	for _, name := range p.TakeoverNames() {
		t := p.Network.Takeover[name]
		units := []string{t.Unit}
		if t.Template() {
			units = instances(ctx, sc, t, r)
		}
		for _, unit := range units {
			if ch, ok := r.Change(unit); ok {
				platform.ReleaseUnit(ctx, sc, unit, ch, r)
				continue
			}
			releaseUnrecorded(ctx, sc, name, t.Action, unit, r)
		}
	}
}

// instances returns the instances of template entry t to go through: those
// the record has, and for a mask, every one masked now.
func instances(ctx context.Context, sc platform.Systemctl, t config.TakeoverSpec, r *platform.Release) []string {
	at := strings.LastIndexByte(t.Unit, '@')
	prefix, suffix := t.Unit[:at+1], t.Unit[at+1:]
	var units []string
	for _, unit := range r.Recorded() {
		if strings.HasPrefix(unit, prefix) && strings.HasSuffix(unit, suffix) && len(unit) > len(prefix)+len(suffix) {
			units = append(units, unit)
		}
	}
	if t.Action == config.TakeoverMask {
		masked, err := sc.MaskedUnits(ctx, prefix+"*"+suffix)
		if err != nil {
			r.Fail("list the masked instances of %s: %v", t.Unit, err)
		}
		units = append(units, masked...)
	}
	slices.Sort(units)
	return slices.Compact(units)
}

// releaseUnrecorded deals with a unit of entry name that the record does not
// have.
func releaseUnrecorded(ctx context.Context, sc platform.Systemctl, name, action, unit string, r *platform.Release) {
	state, err := sc.LoadState(ctx, unit)
	if err != nil {
		r.Fail("%s: %v", unit, err)
		return
	}
	if state == "not-found" {
		return
	}
	if action == config.TakeoverMask {
		if state != "masked" {
			return
		}
		if err := sc.Unmask(ctx, unit); err != nil {
			r.Fail("unmask %s: %v", unit, err)
			return
		}
		r.Add("unmasked %s: [network.takeover] %s masks it, and there is no record of who masked it — "+
			"an older systemcore or an administrator; to mask it again: systemctl mask %s", unit, name, unit)
		return
	}
	if state == "masked" {
		r.Add("check %s: [network.takeover] %s disables it, and it is masked, with no record of who masked it", unit, name)
		return
	}
	enabled, err := sc.IsEnabled(ctx, unit)
	if err != nil {
		r.Fail("%s: %v", unit, err)
		return
	}
	if enabled == platform.UnitDisabled {
		r.Add("check %s: [network.takeover] %s disables it, it is disabled, and there is no record of systemcore disabling it; "+
			"if it configured the network before systemcore: systemctl enable %s", unit, name, unit)
	}
}
