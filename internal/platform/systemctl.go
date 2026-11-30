package platform

import (
	"context"
	"fmt"
	"strings"
)

// Systemctl wraps the systemctl binary. Unit names are passed through as
// given: the params loader already requires every unit to carry its suffix,
// so nothing here appends ".service".
//
// It lives in platform rather than in svcctl because it is not only the
// service controller's: dnsctl stops systemd-resolved, netctl stops the
// network managers, resetctl stops arbitrary units and reboots, and the
// health sampler polls every service.
type Systemctl struct {
	Path string
	Run  Runner
}

// ActiveState returns the unit's state as is-active prints it: active,
// inactive, failed, activating, deactivating, reloading.
//
// is-active exits non-zero for every state but active, so a non-zero exit
// that still printed a state is an answer, not a failure.
func (s Systemctl) ActiveState(ctx context.Context, unit string) (string, error) {
	out, err := s.Run.Run(ctx, nil, s.Path, "is-active", unit)
	state := strings.TrimSpace(string(out))
	if state != "" && (err == nil || ExitCode(err) >= 0) {
		return state, nil
	}
	if err == nil {
		err = fmt.Errorf("systemctl is-active %s printed nothing", unit)
	}
	return "", err
}

// IsActive reports whether the unit is active.
func (s Systemctl) IsActive(ctx context.Context, unit string) (bool, error) {
	state, err := s.ActiveState(ctx, unit)
	return state == "active", err
}

// UnitFileState is what is-enabled says about a unit, reduced to what an
// enable or disable can do about it.
type UnitFileState int

const (
	// UnitDisabled: not started at boot, and enable would change that. A
	// "linked" unit counts: it is enabled like any other.
	UnitDisabled UnitFileState = iota
	// UnitEnabled: enabled or enabled-runtime.
	UnitEnabled
	// UnitStatic: static, indirect, generated or transient. There is no
	// [Install] of the unit's own for enable or disable to act on; whatever
	// pulls it in decides when it runs.
	UnitStatic
	// UnitAlias: the name is an alias of another unit. systemctl refuses to
	// enable or disable a unit by an alias.
	UnitAlias
)

func (u UnitFileState) String() string {
	switch u {
	case UnitEnabled:
		return "enabled"
	case UnitStatic:
		return "static"
	case UnitAlias:
		return "alias"
	}
	return "disabled"
}

// IsEnabled reads the unit's boot state with is-enabled.
//
// is-enabled exits non-zero for disabled units, so as with is-active a
// non-zero exit that printed a state is an answer. A state that is none of
// the above — masked, bad — is an error: whether a unit is installed or
// masked is for LoadState to say, and is-enabled's answers for those differ
// between systemd versions (252 prints nothing at all for a unit that does
// not exist).
func (s Systemctl) IsEnabled(ctx context.Context, unit string) (UnitFileState, error) {
	out, err := s.Run.Run(ctx, nil, s.Path, "is-enabled", unit)
	state := strings.TrimSpace(string(out))
	if state == "" || (err != nil && ExitCode(err) < 0) {
		if err == nil {
			err = fmt.Errorf("systemctl is-enabled %s printed nothing", unit)
		}
		return UnitDisabled, err
	}
	switch state {
	case "enabled", "enabled-runtime":
		return UnitEnabled, nil
	case "disabled", "linked", "linked-runtime":
		return UnitDisabled, nil
	case "static", "indirect", "generated", "transient":
		return UnitStatic, nil
	case "alias":
		return UnitAlias, nil
	}
	return UnitDisabled, fmt.Errorf("systemctl is-enabled %s: unit file is %s", unit, state)
}

// LoadState returns the unit's LoadState: loaded, not-found, masked, ...
// Unlike is-enabled it answers for any name, including an instance of a
// template whose package is not installed.
func (s Systemctl) LoadState(ctx context.Context, unit string) (string, error) {
	out, err := s.Run.Run(ctx, nil, s.Path, "show", "--property=LoadState", "--value", unit)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// Exists reports whether systemd knows the unit at all. LoadState is
// "not-found" for a name with no unit file; "masked" still exists.
func (s Systemctl) Exists(ctx context.Context, unit string) (bool, error) {
	state, err := s.LoadState(ctx, unit)
	return err == nil && state != "not-found", err
}

// IsMasked reports whether the unit is linked to /dev/null.
func (s Systemctl) IsMasked(ctx context.Context, unit string) (bool, error) {
	state, err := s.LoadState(ctx, unit)
	return state == "masked", err
}

// Id returns the name systemd knows the unit by: for an alias, the unit it
// is an alias of. A name with no unit behind it comes back unchanged, with
// exit status 0, so this says nothing about whether the unit exists; ask
// LoadState first.
func (s Systemctl) Id(ctx context.Context, unit string) (string, error) {
	out, err := s.Run.Run(ctx, nil, s.Path, "show", "--property=Id", "--value", unit)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(out))
	if id == "" {
		return "", fmt.Errorf("systemctl show --property=Id %s printed nothing", unit)
	}
	return id, nil
}

// ConditionResult reports how the unit's Condition*= settings came out the
// last time it was started: "yes", or "no" when one did not hold and systemd
// skipped the start without calling it a failure — the unit just stays
// inactive. ConditionVirtualization=!container is the usual one.
//
// It is "" when the conditions have never been checked. systemd itself says
// "no" then, which would blame the conditions of a unit whose start failed
// before they were looked at, on a dependency for instance; the check's
// timestamp, zero until there has been one, tells the two apart.
func (s Systemctl) ConditionResult(ctx context.Context, unit string) (string, error) {
	out, err := s.Run.Run(ctx, nil, s.Path, "show",
		"--property=ConditionResult", "--property=ConditionTimestampMonotonic", unit)
	if err != nil {
		return "", err
	}
	props := map[string]string{}
	for line := range strings.Lines(string(out)) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		props[key] = value
	}
	result, checked := props["ConditionResult"], props["ConditionTimestampMonotonic"]
	if result == "" || checked == "" {
		return "", fmt.Errorf("systemctl show %s: no ConditionResult in %q", unit, out)
	}
	if checked == "0" {
		return "", nil
	}
	return result, nil
}

func (s Systemctl) Start(ctx context.Context, unit string) error   { return s.do(ctx, "start", unit) }
func (s Systemctl) Stop(ctx context.Context, unit string) error    { return s.do(ctx, "stop", unit) }
func (s Systemctl) Restart(ctx context.Context, unit string) error { return s.do(ctx, "restart", unit) }
func (s Systemctl) Enable(ctx context.Context, unit string) error  { return s.do(ctx, "enable", unit) }
func (s Systemctl) Disable(ctx context.Context, unit string) error { return s.do(ctx, "disable", unit) }
func (s Systemctl) Mask(ctx context.Context, unit string) error    { return s.do(ctx, "mask", unit) }
func (s Systemctl) Unmask(ctx context.Context, unit string) error  { return s.do(ctx, "unmask", unit) }

// Reboot and Poweroff hand the machine to systemd. They return once systemd
// has accepted the job, not when the machine goes down.
func (s Systemctl) Reboot(ctx context.Context) error   { return s.do(ctx, "reboot") }
func (s Systemctl) Poweroff(ctx context.Context) error { return s.do(ctx, "poweroff") }

func (s Systemctl) do(ctx context.Context, args ...string) error {
	_, err := s.Run.Run(ctx, nil, s.Path, args...)
	return err
}
