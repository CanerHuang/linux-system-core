// Package svcctl converges every [service.<name>] onto the host: it renders
// the service's config file from its template and drives its unit with
// systemctl.
//
// One controller serves every service. A service is described entirely by its
// params block — unit, template, config path, declared vars — so adding one
// takes a block in systemcore.toml, not Go code. ssh is simply the service
// with no template.
//
// # Failure policy (R-12)
//
// Every service gets the same one:
//
//	step                         on failure
//	preflight (unit not usable)  error; nothing written, unit untouched
//	read / render the template   error; nothing written, unit untouched
//	write the config             error; unit untouched
//	enable / disable             WARN, carry on
//	start / restart / stop       WARN on the exit code; the outcome is judged by is-active
//	unit not in the wanted state error — after rolling back, when a new config was written
//	is-active itself fails       error
//
// enable and disable only decide what happens at boot, and at boot this daemon
// starts the enabled services itself during reconcile, so a failure there costs
// nothing the next startup does not repair. Units whose boot state enable
// does not decide, static ones and the like, are not enabled or disabled at
// all.
//
// The exit codes of start, restart and stop are not trusted in either
// direction. A restart can fail while the unit ends up running, and a
// Type=simple unit can start "successfully" and die half a second later on a
// config it cannot parse.
// is-active, read after the unit has had a moment to settle, is the one answer
// that means what the caller wants to know.
//
// Whether an error is fatal is the caller's call: the reconcile engine logs it
// and moves on, a gRPC change discards the setting it was trying to apply.
package svcctl

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

// ErrRolledBack marks a change whose new config left the unit not running and
// was undone: the previous config is back on disk and the unit was restarted
// on it.
var ErrRolledBack = errors.New("the new config was rolled back")

// Units systemctl cannot drive the way the setting wants, matched with
// errors.Is. The first three come from preflight, before anything is written
// or run; ErrUnitConditionFailed from a start that systemd skipped. They are
// the host's or the params file's to fix, and retrying changes nothing until
// someone does.
var (
	// ErrUnitNotFound: no unit by that name is installed.
	ErrUnitNotFound = errors.New("unit is not installed")
	// ErrUnitMasked: the unit is masked, so nothing can start it.
	ErrUnitMasked = errors.New("unit is masked")
	// ErrUnitAlias: the params file names the unit by an alias.
	ErrUnitAlias = errors.New("unit is named by an alias")
	// ErrUnitConditionFailed: a Condition*= of the unit does not hold on
	// this host, so systemd skipped the start and left it inactive.
	// ConditionVirtualization=!container in a container is the usual one.
	ErrUnitConditionFailed = errors.New("unit's start conditions do not hold")
)

// unitError carries one of the sentinels above with a message that names
// the service and the unit, which is what ServiceList shows.
type unitError struct {
	kind error
	msg  string
}

func (e *unitError) Error() string { return e.msg }
func (e *unitError) Unwrap() error { return e.kind }

func (v *Service) unitError(kind error, format string, args ...any) error {
	return &unitError{kind: kind, msg: "service." + v.name + ": " + fmt.Sprintf(format, args...)}
}

// errLeftOff is how apply and reconcile say they left a service that should
// be off alone, because its unit cannot run anyway. result turns it into nil.
var errLeftOff = errors.New("unit cannot run; left as it is")

// Timing defaults for judging a start. settle is how long a freshly started
// unit gets before the first is-active: long enough for a foreground daemon to
// read its config and exit on a bad one. activateTimeout bounds how long an
// "activating" unit is waited on.
const (
	defaultSettle          = time.Second
	defaultActivateTimeout = 5 * time.Second
	defaultPollInterval    = 200 * time.Millisecond
)

// newConfigMode is the mode of a config file written for the first time. An
// existing file keeps its own mode: snmpd.conf carries the community string and
// Debian ships it 0600, which a rewrite must not loosen.
const newConfigMode = 0o644

// Manager holds one Service per [service.*] block.
type Manager struct {
	// OnResult, when set, is told the outcome of every Apply, Reconcile and
	// Restart — nil on success. The daemon points it at the monitor cache so
	// that ServiceList can say why a service is down (R-16).
	OnResult func(service string, err error)

	services []*Service
	byName   map[string]*Service

	// Injectable so tests do not sleep. now is only the clock rendered into
	// update_time; the activation deadline runs on the real one.
	now             func() time.Time
	settle          time.Duration
	activateTimeout time.Duration
	pollInterval    time.Duration
}

// Service is one [service.<name>].
type Service struct {
	name string
	spec config.ServiceSpec
	sc   platform.Systemctl
	m    *Manager

	// mu keeps a startup reconcile, a gRPC change and a ServiceRestart from
	// interleaving their writes and restarts on the same unit.
	mu sync.Mutex
}

// New builds a Service for every declared service, in declaration order.
func New(p *config.Params, sc platform.Systemctl) *Manager {
	m := &Manager{
		byName:          map[string]*Service{},
		now:             time.Now,
		settle:          defaultSettle,
		activateTimeout: defaultActivateTimeout,
		pollInterval:    defaultPollInterval,
	}
	for _, name := range p.ServiceNames() {
		svc := &Service{name: name, spec: p.Service[name], sc: sc, m: m}
		m.services = append(m.services, svc)
		m.byName[name] = svc
	}
	return m
}

// Services returns every service in declaration order, which is the order the
// reconcile engine converges them in.
func (m *Manager) Services() []*Service { return append([]*Service(nil), m.services...) }

// Service returns one service by name.
func (m *Manager) Service(name string) (*Service, bool) {
	svc, ok := m.byName[name]
	return svc, ok
}

// Verify runs preflight on the unit of every enabled service. It runs before
// the network is taken over, so a unit name that matches nothing on this host
// is reported while the machine is still reachable the way it was. Disabled
// services are skipped: a box without snmpd that never enables it is a valid
// deployment.
func (m *Manager) Verify(ctx context.Context, s *config.Setting) error {
	var errs []error
	for _, svc := range m.services {
		want, ok := s.Service[svc.name]
		if !ok || !want.Enabled {
			continue
		}
		if err := svc.preflight(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) report(name string, err error) {
	if m.OnResult != nil {
		m.OnResult(name, err)
	}
}

// Name is the [service.<name>] key.
func (v *Service) Name() string { return v.name }

// Unit is the systemd unit the service drives.
func (v *Service) Unit() string { return v.spec.Unit }

// Apply is the operator path: the config is regenerated and the unit restarted
// whether or not anything changed (INV-01, INV-04). Someone who asked for this
// state wants to see it converge, not to be told it already had.
//
// A disabled service still gets its config written when it can be rendered, so
// that enabling it later starts on a current file. A render failure there is
// only a warning: required vars are only enforced on an enabled service, so a
// disabled one may legitimately lack what its template needs.
//
// A service with no template is started rather than restarted — the restart
// exists to load a regenerated config, and there is none.
//
// A service with no [service.<name>] block in the setting is left alone: with
// no desired state recorded, it is monitored but not managed.
func (v *Service) Apply(ctx context.Context, s *config.Setting) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.result(v.apply(ctx, s))
}

func (v *Service) apply(ctx context.Context, s *config.Setting) error {
	want, ok := s.Service[v.name]
	if !ok {
		log.Debug().Str("service", v.name).Msg("svcctl: no setting for service, leaving it alone")
		return nil
	}
	if err := v.check(ctx, want.Enabled); err != nil {
		return err
	}
	if !want.Enabled {
		if v.spec.HasTemplate() {
			r, err := v.render(want.Vars)
			if err != nil {
				log.Warn().Err(err).Str("service", v.name).
					Msg("svcctl: service is disabled and its config cannot be rendered; leaving the file as it is")
			} else if err := v.writeConfig(r.content); err != nil {
				return err
			}
		}
		return v.stop(ctx)
	}
	if !v.spec.HasTemplate() {
		v.enable(ctx)
		return v.startAndCheck(ctx, "start")
	}
	r, err := v.render(want.Vars)
	if err != nil {
		return err
	}
	return v.replaceConfig(ctx, r)
}

// Reconcile is the startup path, and also what ServiceConfigSet uses: a config
// that already says what the setting says is not rewritten and the unit is not
// restarted (INV-02) — that would drop AgentX sub-agents and NTP sync state for
// nothing. Only drift is fixed: a regenerated config restarts the unit, a unit
// in the wrong state is started or stopped.
func (v *Service) Reconcile(ctx context.Context, s *config.Setting) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.result(v.reconcile(ctx, s))
}

func (v *Service) reconcile(ctx context.Context, s *config.Setting) error {
	want, ok := s.Service[v.name]
	if !ok {
		log.Debug().Str("service", v.name).Msg("svcctl: no setting for service, leaving it alone")
		return nil
	}
	if err := v.check(ctx, want.Enabled); err != nil {
		return err
	}
	if v.spec.HasTemplate() {
		if want.Enabled && allBlank(v.spec.Vars, want.Vars) {
			// Legal — ntp with no servers starts and simply never syncs — but
			// silent, which is why it is worth a line in the log.
			log.Warn().Str("service", v.name).
				Msg("svcctl: service is enabled but none of its vars is set; it will run with an empty config")
		}
		r, err := v.render(want.Vars)
		switch {
		case err != nil && want.Enabled:
			return err
		case err != nil:
			log.Warn().Err(err).Str("service", v.name).
				Msg("svcctl: service is disabled and its config cannot be rendered; leaving the file as it is")
		default:
			disk, _, err := readConfig(v.spec.Config)
			if err != nil {
				return fmt.Errorf("service.%s: read %s: %w", v.name, v.spec.Config, err)
			}
			if !r.matches(disk) {
				log.Info().Str("service", v.name).Str("config", v.spec.Config).
					Msg("svcctl: config differs from the setting, regenerating")
				if want.Enabled {
					return v.replaceConfig(ctx, r)
				}
				if err := v.writeConfig(r.content); err != nil {
					return err
				}
			}
		}
	}
	return v.fixState(ctx, want.Enabled)
}

// Restart restarts the unit without touching its config or the setting.
func (v *Service) Restart(ctx context.Context) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	err := v.preflight(ctx)
	if err == nil {
		err = v.startAndCheck(ctx, "restart")
	}
	return v.result(err)
}

// result reports err as the service's outcome and returns it.
//
// A service left off (errLeftOff) is not reported, so the outcome reported
// before it stands. A ServiceStart refused because the unit is not installed
// is followed by converging the setting it was refused from, which leaves
// the service off; that must not wipe the reason from ServiceList.
func (v *Service) result(err error) error {
	if errors.Is(err, errLeftOff) {
		return nil
	}
	v.m.report(v.name, err)
	return err
}

// preflight checks that the unit is one systemctl can drive by the name the
// params file gives: installed, not masked, and not an alias. Without it, all
// three surface only as "inactive, want active" after a start that could
// never have worked.
//
// An alias is refused rather than followed. Its symlink exists only while
// the unit is enabled, so a params file naming one stops matching anything
// the moment the unit is disabled; and systemctl will not enable or disable
// a unit by an alias anyway. The Id is asked for only once the unit is known
// to exist: for a name with no unit, show echoes the name back.
func (v *Service) preflight(ctx context.Context) error {
	unit := v.spec.Unit
	state, err := v.sc.LoadState(ctx, unit)
	if err != nil {
		return fmt.Errorf("service.%s: check unit %s: %w", v.name, unit, err)
	}
	switch state {
	case "not-found":
		return v.unitError(ErrUnitNotFound, "%s is not installed", unit)
	case "masked":
		return v.unitError(ErrUnitMasked, "%s is masked", unit)
	}
	id, err := v.sc.Id(ctx, unit)
	if err != nil {
		return fmt.Errorf("service.%s: check unit %s: %w", v.name, unit, err)
	}
	if id != unit {
		return v.unitError(ErrUnitAlias, "%s is an alias of %s; write the real name in conf/systemcore.toml", unit, id)
	}
	return nil
}

// check runs preflight for a service the setting wants on (enabled) or off.
//
// A service that should be on has to pass. One that should be off is held
// to less, since a unit that is not installed or is masked cannot be started:
// check returns errLeftOff and the caller does nothing more, writing no
// config and leaving the boot state to the mask. The one thing check does
// itself is stop a masked unit that is still running — a mask keeps a unit
// from starting, not from running on after it was masked. An alias is
// refused either way: systemctl will not disable a unit by one.
func (v *Service) check(ctx context.Context, enabled bool) error {
	err := v.preflight(ctx)
	if enabled || !errors.Is(err, ErrUnitNotFound) && !errors.Is(err, ErrUnitMasked) {
		return err
	}
	if errors.Is(err, ErrUnitMasked) {
		active, aerr := v.sc.IsActive(ctx, v.spec.Unit)
		if aerr != nil {
			return fmt.Errorf("service.%s: read %s state: %w", v.name, v.spec.Unit, aerr)
		}
		if active {
			if err := v.stopAndCheck(ctx); err != nil {
				return err
			}
		}
	}
	log.Debug().Err(err).Str("service", v.name).Msg("svcctl: service is off and its unit cannot be started; leaving its config and boot state alone")
	return errLeftOff
}

// replaceConfig writes a new config and restarts the unit on it, undoing the
// write if the unit does not come back (the third line of defence in §3.1:
// the declared types catch malformed values, the template guards catch missing
// optional ones, and this catches a value that is well-formed but that the
// service still will not run with).
func (v *Service) replaceConfig(ctx context.Context, r rendered) error {
	old, hadOld, err := readConfig(v.spec.Config)
	if err != nil {
		return fmt.Errorf("service.%s: read %s: %w", v.name, v.spec.Config, err)
	}
	if err := v.writeConfig(r.content); err != nil {
		return err
	}
	v.enable(ctx)
	cause := v.startAndCheck(ctx, "restart")
	if cause == nil {
		return nil
	}
	// Only the timestamp differs, or systemd skipped the start on a
	// condition: the config is not what keeps the unit down, so there is
	// nothing to roll back.
	if hadOld && r.matches(old) || errors.Is(cause, ErrUnitConditionFailed) {
		return cause
	}
	return v.rollback(ctx, old, hadOld, cause)
}

func (v *Service) rollback(ctx context.Context, old []byte, hadOld bool, cause error) error {
	log.Warn().Err(cause).Str("service", v.name).Str("config", v.spec.Config).
		Msg("svcctl: unit did not come up on the new config, restoring the previous one")
	var err error
	if hadOld {
		err = v.writeConfig(old)
	} else if rmErr := os.Remove(v.spec.Config); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
		err = fmt.Errorf("service.%s: remove %s: %w", v.name, v.spec.Config, rmErr)
	}
	if err != nil {
		return fmt.Errorf("%w; restoring the previous config failed too: %v", cause, err)
	}
	if err := v.startAndCheck(ctx, "restart"); err != nil {
		return fmt.Errorf("%w; %w, but the unit is still not active on the previous one: %v",
			cause, ErrRolledBack, err)
	}
	return fmt.Errorf("%w; %w", cause, ErrRolledBack)
}

// fixState brings the unit's boot and runtime state in line with enabled,
// touching only what differs.
func (v *Service) fixState(ctx context.Context, enabled bool) error {
	active, err := v.sc.IsActive(ctx, v.spec.Unit)
	if err != nil {
		return fmt.Errorf("service.%s: read %s state: %w", v.name, v.spec.Unit, err)
	}
	v.fixBoot(ctx, enabled)
	if enabled {
		if !active {
			return v.startAndCheck(ctx, "start")
		}
		return nil
	}
	if active {
		return v.stopAndCheck(ctx)
	}
	return nil
}

// fixBoot enables or disables the unit when that would change something. A
// unit whose boot state enable does not decide is left as it is: static and
// its kin have no [Install] for enable to act on, and an alias (which
// preflight should have refused already) cannot be enabled by that name.
func (v *Service) fixBoot(ctx context.Context, enabled bool) {
	state, err := v.sc.IsEnabled(ctx, v.spec.Unit)
	if err != nil {
		// Boot state is the soft half of the policy; with no answer, leave it.
		log.Warn().Err(err).Str("service", v.name).Str("unit", v.spec.Unit).
			Msg("svcctl: cannot read whether the unit is enabled, leaving boot state alone")
		return
	}
	switch {
	case state == platform.UnitStatic || state == platform.UnitAlias:
		log.Debug().Str("service", v.name).Str("unit", v.spec.Unit).Stringer("state", state).
			Msg("svcctl: the unit's boot state is not enable's to change, leaving it alone")
	case enabled && state == platform.UnitDisabled:
		v.enable(ctx)
	case !enabled && state == platform.UnitEnabled:
		v.disable(ctx)
	}
}

func (v *Service) stop(ctx context.Context) error {
	v.disable(ctx)
	return v.stopAndCheck(ctx)
}

func (v *Service) enable(ctx context.Context) {
	if err := v.sc.Enable(ctx, v.spec.Unit); err != nil {
		log.Warn().Err(err).Str("service", v.name).Str("unit", v.spec.Unit).
			Msg("svcctl: enable failed; the unit is still started at boot by reconcile")
	}
}

func (v *Service) disable(ctx context.Context) {
	if err := v.sc.Disable(ctx, v.spec.Unit); err != nil {
		log.Warn().Err(err).Str("service", v.name).Str("unit", v.spec.Unit).
			Msg("svcctl: disable failed; the unit is still stopped at boot by reconcile")
	}
}

// startAndCheck runs start or restart and then waits for the unit to be active.
func (v *Service) startAndCheck(ctx context.Context, verb string) error {
	run := v.sc.Start
	if verb == "restart" {
		run = v.sc.Restart
	}
	if err := run(ctx, v.spec.Unit); err != nil {
		log.Warn().Err(err).Str("service", v.name).Str("unit", v.spec.Unit).
			Msgf("svcctl: %s returned an error; judging by the unit's state instead", verb)
	}
	if err := sleep(ctx, v.m.settle); err != nil {
		return err
	}
	err := v.waitState(ctx, true)
	if err != nil && ctx.Err() == nil && v.conditionFailed(ctx) {
		return v.unitError(ErrUnitConditionFailed,
			"%s did not start: a Condition*= of the unit does not hold on this host", v.spec.Unit)
	}
	return err
}

// conditionFailed reports whether systemd skipped the unit's last start
// because a Condition*= did not hold. Such a start succeeds as far as
// systemctl is concerned and leaves the unit inactive, which is all
// waitState can see.
func (v *Service) conditionFailed(ctx context.Context) bool {
	result, err := v.sc.ConditionResult(ctx, v.spec.Unit)
	if err != nil {
		log.Debug().Err(err).Str("service", v.name).Str("unit", v.spec.Unit).
			Msg("svcctl: cannot read the unit's condition result")
		return false
	}
	return result == "no"
}

func (v *Service) stopAndCheck(ctx context.Context) error {
	if err := v.sc.Stop(ctx, v.spec.Unit); err != nil {
		log.Warn().Err(err).Str("service", v.name).Str("unit", v.spec.Unit).
			Msg("svcctl: stop returned an error; judging by the unit's state instead")
	}
	return v.waitState(ctx, false)
}

// waitState polls is-active until the unit is running (wantActive) or stopped,
// waiting out the transitional states up to activateTimeout.
func (v *Service) waitState(ctx context.Context, wantActive bool) error {
	deadline := time.Now().Add(v.m.activateTimeout)
	for {
		state, err := v.sc.ActiveState(ctx, v.spec.Unit)
		if err != nil {
			return fmt.Errorf("service.%s: read %s state: %w", v.name, v.spec.Unit, err)
		}
		if wantActive && state == "active" {
			return nil
		}
		if !wantActive && (state == "inactive" || state == "failed") {
			return nil
		}
		transient := state == "activating" || state == "deactivating" || state == "reloading"
		if !transient || !time.Now().Before(deadline) {
			want := "active"
			if !wantActive {
				want = "stopped"
			}
			return fmt.Errorf("service.%s: %s is %s, want %s", v.name, v.spec.Unit, state, want)
		}
		if err := sleep(ctx, v.m.pollInterval); err != nil {
			return err
		}
	}
}

// writeConfig replaces the config file, keeping the mode of the one it
// replaces.
func (v *Service) writeConfig(content []byte) error {
	mode := os.FileMode(newConfigMode)
	if info, err := os.Stat(v.spec.Config); err == nil {
		mode = info.Mode().Perm()
	}
	if err := platform.AtomicWrite(v.spec.Config, content, mode); err != nil {
		return fmt.Errorf("service.%s: write %s: %w", v.name, v.spec.Config, err)
	}
	return nil
}

// readConfig returns the current config, and whether there was one. A missing
// file is not an error: it is a config that is out of sync.
func readConfig(path string) ([]byte, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// allBlank reports whether a service declares vars but has none of them set.
func allBlank(declared map[string]config.VarSpec, vars map[string]any) bool {
	if len(declared) == 0 {
		return false
	}
	for key := range declared {
		if s, isString := vars[key].(string); vars[key] != nil && (!isString || s != "") {
			return false
		}
	}
	return true
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
