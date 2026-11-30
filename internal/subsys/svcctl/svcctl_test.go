package svcctl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
)

// fakeSystemd answers systemctl the way systemd would for a handful of units.
type fakeSystemd struct {
	mu    sync.Mutex
	units map[string]*unitState // absent = not installed
	// onStart decides the state a start or restart leaves the unit in.
	// Default: active.
	onStart func(unit string) string
	// activating makes the next n is-active answers "activating".
	activating int
}

type unitState struct {
	active  string
	enabled bool
	// load is what LoadState answers for an installed unit; "" is loaded.
	load string
	// id is what show --property=Id answers; "" is the unit's own name.
	id string
	// file, when set, is what is-enabled answers instead: static, alias.
	file string
	// conditionFails makes a start a no-op that systemd blames on a
	// Condition*=: exit 0, unit left inactive.
	conditionFails bool
	started        bool
}

func newFakeSystemd(units ...string) *fakeSystemd {
	f := &fakeSystemd{units: map[string]*unitState{}}
	for _, u := range units {
		f.units[u] = &unitState{active: "inactive"}
	}
	return f
}

func (f *fakeSystemd) state(unit string) unitState {
	f.mu.Lock()
	defer f.mu.Unlock()
	if u, ok := f.units[unit]; ok {
		return *u
	}
	return unitState{active: "inactive"}
}

func (f *fakeSystemd) set(unit, active string, enabled bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.units[unit] = &unitState{active: active, enabled: enabled}
}

func (f *fakeSystemd) handle(c fake.Call) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	verb, unit := c.Args[0], c.Args[len(c.Args)-1]
	u, installed := f.units[unit]
	if !installed {
		u = &unitState{active: "inactive"}
	}
	switch verb {
	case "is-active":
		state := u.active
		if f.activating > 0 {
			f.activating--
			state = "activating"
		}
		if state != "active" {
			return []byte(state + "\n"), fake.ExitError(c.Name, c.Args, 3, "")
		}
		return []byte("active\n"), nil
	case "is-enabled":
		if u.file != "" {
			return []byte(u.file + "\n"), nil
		}
		if !u.enabled {
			return []byte("disabled\n"), fake.ExitError(c.Name, c.Args, 1, "")
		}
		return []byte("enabled\n"), nil
	case "show":
		switch c.Args[1] {
		case "--property=LoadState":
			switch {
			case !installed:
				return []byte("not-found\n"), nil
			case u.load != "":
				return []byte(u.load + "\n"), nil
			}
			return []byte("loaded\n"), nil
		case "--property=Id":
			if u.id != "" {
				return []byte(u.id + "\n"), nil
			}
			return []byte(unit + "\n"), nil
		case "--property=ConditionResult":
			result, at := "yes", 1234
			if u.conditionFails || !u.started {
				result = "no"
			}
			if !u.started {
				at = 0
			}
			return fmt.Appendf(nil, "ConditionResult=%s\nConditionTimestampMonotonic=%d\n", result, at), nil
		}
		return nil, fake.ExitError(c.Name, c.Args, 1, "unexpected property")
	case "start", "restart":
		u.started = true
		if u.conditionFails {
			u.active = "inactive"
			return nil, nil
		}
		state := "active"
		if f.onStart != nil {
			state = f.onStart(unit)
		}
		u.active = state
		if state != "active" {
			return nil, fake.ExitError(c.Name, c.Args, 1, "Job for "+unit+" failed.")
		}
	case "stop":
		u.active = "inactive"
	case "enable":
		u.enabled = true
	case "disable":
		u.enabled = false
	}
	return nil, nil
}

// fixture is a Manager over the shipped params, with every config path moved
// into a temp dir so nothing under /etc is touched.
type fixture struct {
	m       *Manager
	sd      *fakeSystemd
	run     *fake.Runner
	confDir string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	t.Chdir("../../..") // templates are relative to the repo root
	if _, err := os.Stat("/usr/share/zoneinfo"); err != nil {
		t.Skip("no zoneinfo database on this host")
	}
	store, err := config.New("conf/systemcore.toml", filepath.Join(t.TempDir(), "setting.toml"))
	if err != nil {
		t.Fatal(err)
	}
	p := store.Params()
	confDir := t.TempDir()
	for name, spec := range p.Service {
		if spec.HasTemplate() {
			spec.Config = filepath.Join(confDir, filepath.Base(spec.Config))
			p.Service[name] = spec
		}
	}

	sd := newFakeSystemd("ssh.service", "snmpd.service", "systemd-timesyncd.service")
	run := &fake.Runner{Handle: sd.handle}
	m := New(p, platform.Systemctl{Path: "/bin/systemctl", Run: run})
	m.settle = 0
	m.pollInterval = time.Millisecond
	m.activateTimeout = 50 * time.Millisecond
	m.now = func() time.Time { return time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC) }
	return &fixture{m: m, sd: sd, run: run, confDir: confDir}
}

func (f *fixture) svc(t *testing.T, name string) *Service {
	t.Helper()
	svc, ok := f.m.Service(name)
	if !ok {
		t.Fatalf("no service %q", name)
	}
	return svc
}

// verbs returns the recorded systemctl calls without the binary path, and
// resets the record.
func (f *fixture) verbs() []string {
	var out []string
	for _, c := range f.run.Calls() {
		out = append(out, strings.Join(c.Args, " "))
	}
	f.run.Reset()
	return out
}

func setting(services map[string]config.SettingService) *config.Setting {
	return &config.Setting{Service: services}
}

func snmpSetting(enabled bool, community string) *config.Setting {
	vars := map[string]any{}
	if community != "" {
		vars["community"] = community
	}
	return setting(map[string]config.SettingService{"snmp": {Enabled: enabled, Vars: vars}})
}

func wantVerbs(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("systemctl calls:\n got %q\nwant %q", got, want)
	}
}

// checked is the preflight every entry point runs first, followed by then.
func checked(unit string, then ...string) []string {
	return append([]string{"show --property=LoadState --value " + unit, "show --property=Id --value " + unit}, then...)
}

const conditionResult = "show --property=ConditionResult --property=ConditionTimestampMonotonic "

func TestServicesFollowDeclarationOrder(t *testing.T) {
	f := newFixture(t)
	var names []string
	for _, svc := range f.m.Services() {
		names = append(names, svc.Name())
	}
	if want := []string{"ssh", "snmp", "ntp"}; !slices.Equal(names, want) {
		t.Errorf("services = %v, want %v", names, want)
	}
	if u := f.svc(t, "snmp").Unit(); u != "snmpd.service" {
		t.Errorf("snmp unit = %q", u)
	}
}

func TestApplyEnabledRewritesAndRestarts(t *testing.T) {
	f := newFixture(t)
	f.sd.set("snmpd.service", "active", true) // already running: still restarted (INV-04)
	snmp := f.svc(t, "snmp")
	if err := snmp.Apply(context.Background(), snmpSetting(true, "c1")); err != nil {
		t.Fatal(err)
	}
	wantVerbs(t, f.verbs(), checked("snmpd.service", "enable snmpd.service", "restart snmpd.service", "is-active snmpd.service")...)
	data, err := os.ReadFile(snmp.spec.Config)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "rocommunity c1\n") ||
		!strings.Contains(string(data), "Update to: 2026-10-31T12:00:00.000Z") {
		t.Errorf("rendered config:\n%s", data)
	}
}

func TestApplyKeepsTheConfigFileMode(t *testing.T) {
	f := newFixture(t)
	snmp := f.svc(t, "snmp")
	if err := os.WriteFile(snmp.spec.Config, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := snmp.Apply(context.Background(), snmpSetting(true, "c1")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(snmp.spec.Config)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %#o, want the 0600 the file had", info.Mode().Perm())
	}
}

func TestApplyDisabledWritesAndStops(t *testing.T) {
	f := newFixture(t)
	f.sd.set("snmpd.service", "active", true)
	snmp := f.svc(t, "snmp")
	if err := snmp.Apply(context.Background(), snmpSetting(false, "c1")); err != nil {
		t.Fatal(err)
	}
	wantVerbs(t, f.verbs(), checked("snmpd.service", "disable snmpd.service", "stop snmpd.service", "is-active snmpd.service")...)
	if _, err := os.Stat(snmp.spec.Config); err != nil {
		t.Errorf("a disabled service's config should still be written: %v", err)
	}

	// required is only enforced on an enabled service, so a disabled one may
	// lack its community: the render fails, the stop still happens.
	if err := os.Remove(snmp.spec.Config); err != nil {
		t.Fatal(err)
	}
	f.sd.set("snmpd.service", "active", true)
	if err := snmp.Apply(context.Background(), snmpSetting(false, "")); err != nil {
		t.Fatalf("disabled service missing a required var: %v", err)
	}
	wantVerbs(t, f.verbs(), checked("snmpd.service", "disable snmpd.service", "stop snmpd.service", "is-active snmpd.service")...)
	if _, err := os.Stat(snmp.spec.Config); err == nil {
		t.Error("a config that cannot be rendered was written anyway")
	}
}

func TestApplyEnabledFailsOnUnrenderableConfig(t *testing.T) {
	f := newFixture(t)
	err := f.svc(t, "snmp").Apply(context.Background(), snmpSetting(true, ""))
	if err == nil || !strings.Contains(err.Error(), "community") {
		t.Fatalf("Apply with no community = %v, want a render error naming it", err)
	}
	// Looked at, never touched.
	wantVerbs(t, f.verbs(), checked("snmpd.service")...)
}

func TestServiceWithoutTemplate(t *testing.T) {
	f := newFixture(t)
	ssh := f.svc(t, "ssh")
	on := setting(map[string]config.SettingService{"ssh": {Enabled: true}})
	if err := ssh.Apply(context.Background(), on); err != nil {
		t.Fatal(err)
	}
	// Started, not restarted: there is no regenerated config to load.
	wantVerbs(t, f.verbs(), checked("ssh.service", "enable ssh.service", "start ssh.service", "is-active ssh.service")...)

	if err := ssh.Reconcile(context.Background(), on); err != nil {
		t.Fatal(err)
	}
	wantVerbs(t, f.verbs(), checked("ssh.service", "is-active ssh.service", "is-enabled ssh.service")...)

	off := setting(map[string]config.SettingService{"ssh": {Enabled: false}})
	if err := ssh.Apply(context.Background(), off); err != nil {
		t.Fatal(err)
	}
	wantVerbs(t, f.verbs(), checked("ssh.service", "disable ssh.service", "stop ssh.service", "is-active ssh.service")...)
	if entries, _ := os.ReadDir(f.confDir); len(entries) != 0 {
		t.Errorf("a service without a template wrote files: %v", entries)
	}
}

func TestServiceWithoutSettingIsLeftAlone(t *testing.T) {
	f := newFixture(t)
	empty := setting(nil)
	for _, svc := range f.m.Services() {
		if err := svc.Apply(context.Background(), empty); err != nil {
			t.Error(err)
		}
		if err := svc.Reconcile(context.Background(), empty); err != nil {
			t.Error(err)
		}
	}
	if calls := f.verbs(); len(calls) != 0 {
		t.Errorf("monitor-only services were driven: %q", calls)
	}
}

func TestReconcileInSyncDoesNotRestart(t *testing.T) {
	f := newFixture(t)
	snmp := f.svc(t, "snmp")
	want := snmpSetting(true, "c1")
	if err := snmp.Apply(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	written, _ := os.ReadFile(snmp.spec.Config)
	f.verbs()

	// A later boot: the clock has moved, so the rendered time differs.
	f.m.now = func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) }
	if err := snmp.Reconcile(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	wantVerbs(t, f.verbs(), checked("snmpd.service", "is-active snmpd.service", "is-enabled snmpd.service")...)
	if now, _ := os.ReadFile(snmp.spec.Config); string(now) != string(written) {
		t.Error("an in-sync config was rewritten")
	}
}

func TestReconcileFixesDrift(t *testing.T) {
	ctx := context.Background()

	t.Run("config drift restarts", func(t *testing.T) {
		f := newFixture(t)
		snmp := f.svc(t, "snmp")
		if err := snmp.Apply(ctx, snmpSetting(true, "c1")); err != nil {
			t.Fatal(err)
		}
		f.verbs()
		if err := snmp.Reconcile(ctx, snmpSetting(true, "c2")); err != nil {
			t.Fatal(err)
		}
		wantVerbs(t, f.verbs(), checked("snmpd.service", "enable snmpd.service", "restart snmpd.service", "is-active snmpd.service")...)
		if data, _ := os.ReadFile(snmp.spec.Config); !strings.Contains(string(data), "rocommunity c2\n") {
			t.Errorf("config not regenerated:\n%s", data)
		}
	})

	t.Run("hand edit is drift", func(t *testing.T) {
		f := newFixture(t)
		snmp := f.svc(t, "snmp")
		if err := snmp.Apply(ctx, snmpSetting(true, "c1")); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(snmp.spec.Config)
		edited := strings.Replace(string(data), "sysLocation    caner", "sysLocation    elsewhere", 1)
		if err := os.WriteFile(snmp.spec.Config, []byte(edited), 0o644); err != nil {
			t.Fatal(err)
		}
		f.verbs()
		if err := snmp.Reconcile(ctx, snmpSetting(true, "c1")); err != nil {
			t.Fatal(err)
		}
		if got := f.verbs(); !slices.Contains(got, "restart snmpd.service") {
			t.Errorf("a hand-edited sysLocation was not treated as drift: %q", got)
		}
	})

	t.Run("stopped unit is started", func(t *testing.T) {
		f := newFixture(t)
		snmp := f.svc(t, "snmp")
		if err := snmp.Apply(ctx, snmpSetting(true, "c1")); err != nil {
			t.Fatal(err)
		}
		f.sd.set("snmpd.service", "inactive", false)
		f.verbs()
		if err := snmp.Reconcile(ctx, snmpSetting(true, "c1")); err != nil {
			t.Fatal(err)
		}
		wantVerbs(t, f.verbs(), checked("snmpd.service", "is-active snmpd.service", "is-enabled snmpd.service",
			"enable snmpd.service", "start snmpd.service", "is-active snmpd.service")...)
	})

	t.Run("running unit that should be off is stopped", func(t *testing.T) {
		f := newFixture(t)
		snmp := f.svc(t, "snmp")
		if err := snmp.Apply(ctx, snmpSetting(false, "c1")); err != nil {
			t.Fatal(err)
		}
		f.sd.set("snmpd.service", "active", true)
		f.verbs()
		if err := snmp.Reconcile(ctx, snmpSetting(false, "c1")); err != nil {
			t.Fatal(err)
		}
		wantVerbs(t, f.verbs(), checked("snmpd.service", "is-active snmpd.service", "is-enabled snmpd.service",
			"disable snmpd.service", "stop snmpd.service", "is-active snmpd.service")...)
	})
}

func TestRollbackWhenUnitDoesNotComeUp(t *testing.T) {
	ctx := context.Background()
	// snmpd that refuses any config whose community is "BAD".
	refuseBad := func(f *fixture, cfg string) func(string) string {
		return func(string) string {
			data, _ := os.ReadFile(cfg)
			if strings.Contains(string(data), "rocommunity BAD") {
				return "failed"
			}
			return "active"
		}
	}

	t.Run("previous config restored", func(t *testing.T) {
		f := newFixture(t)
		snmp := f.svc(t, "snmp")
		f.sd.onStart = refuseBad(f, snmp.spec.Config)
		if err := snmp.Apply(ctx, snmpSetting(true, "good")); err != nil {
			t.Fatal(err)
		}
		good, _ := os.ReadFile(snmp.spec.Config)
		f.verbs()

		var reported error
		f.m.OnResult = func(_ string, err error) { reported = err }
		err := snmp.Apply(ctx, snmpSetting(true, "BAD"))
		if !errors.Is(err, ErrRolledBack) {
			t.Fatalf("Apply = %v, want ErrRolledBack", err)
		}
		if reported != err {
			t.Errorf("OnResult got %v, want the returned error", reported)
		}
		if now, _ := os.ReadFile(snmp.spec.Config); string(now) != string(good) {
			t.Errorf("config after rollback:\n%s\nwant the previous one:\n%s", now, good)
		}
		if st := f.sd.state("snmpd.service"); st.active != "active" {
			t.Errorf("unit after rollback is %s, want active on the old config", st.active)
		}
		wantVerbs(t, f.verbs(), checked("snmpd.service", "enable snmpd.service", "restart snmpd.service", "is-active snmpd.service",
			conditionResult+"snmpd.service", "restart snmpd.service", "is-active snmpd.service")...)
	})

	t.Run("no previous config", func(t *testing.T) {
		f := newFixture(t)
		snmp := f.svc(t, "snmp")
		f.sd.onStart = refuseBad(f, snmp.spec.Config)
		err := snmp.Apply(ctx, snmpSetting(true, "BAD"))
		if !errors.Is(err, ErrRolledBack) {
			t.Fatalf("Apply = %v, want ErrRolledBack", err)
		}
		if _, err := os.Stat(snmp.spec.Config); err == nil {
			t.Error("the rejected config was left in place with nothing to restore")
		}
	})

	t.Run("only the timestamp changed", func(t *testing.T) {
		f := newFixture(t)
		snmp := f.svc(t, "snmp")
		if err := snmp.Apply(ctx, snmpSetting(true, "c1")); err != nil {
			t.Fatal(err)
		}
		// The unit is broken for reasons that have nothing to do with the
		// config: there is nothing to roll back to.
		f.sd.onStart = func(string) string { return "failed" }
		f.m.now = func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) }
		err := snmp.Apply(ctx, snmpSetting(true, "c1"))
		if err == nil || errors.Is(err, ErrRolledBack) {
			t.Fatalf("Apply = %v, want a plain not-active error", err)
		}
		if data, _ := os.ReadFile(snmp.spec.Config); !strings.Contains(string(data), "2027-01-01") {
			t.Error("the new config was rolled back although only its time differed")
		}
	})
}

func TestWaitStateWaitsOutActivating(t *testing.T) {
	f := newFixture(t)
	ssh := f.svc(t, "ssh")

	f.sd.activating = 3
	if err := ssh.Restart(context.Background()); err != nil {
		t.Errorf("unit that settles to active: %v", err)
	}

	f.sd.activating = 1 << 20 // never settles
	err := ssh.Restart(context.Background())
	if err == nil || !strings.Contains(err.Error(), "activating") {
		t.Errorf("unit stuck activating: %v, want an error naming the state", err)
	}
}

func TestVerifyReportsMissingUnits(t *testing.T) {
	f := newFixture(t)
	delete(f.sd.units, "snmpd.service")
	delete(f.sd.units, "systemd-timesyncd.service")
	s := setting(map[string]config.SettingService{
		"ssh":  {Enabled: true},
		"snmp": {Enabled: true},
		"ntp":  {Enabled: false}, // disabled: not installed is fine
	})
	err := f.m.Verify(context.Background(), s)
	if !errors.Is(err, ErrUnitNotFound) || err.Error() != "service.snmp: snmpd.service is not installed" {
		t.Fatalf("Verify = %v, want only snmpd.service reported as not installed", err)
	}
	if strings.Contains(err.Error(), "systemd-timesyncd.service") || strings.Contains(err.Error(), "ssh.service") {
		t.Errorf("Verify named a unit it should not have: %v", err)
	}

	s.Service["snmp"] = config.SettingService{Enabled: false}
	if err := f.m.Verify(context.Background(), s); err != nil {
		t.Errorf("all enabled units installed: %v", err)
	}
}

func TestFirewallEntryIsIgnored(t *testing.T) {
	f := newFixture(t)
	s := setting(map[string]config.SettingService{config.SyntheticFirewallService: {Enabled: true}})
	if _, ok := f.m.Service(config.SyntheticFirewallService); ok {
		t.Error("the synthetic firewall service got a controller")
	}
	if err := f.m.Verify(context.Background(), s); err != nil {
		t.Error(err)
	}
}

// TestPreflightRefusesUnitsSystemctlCannotDrive: a service that should run
// fails on a unit that is not installed, masked, or named by an alias, with
// an error that says which and touches nothing. Before preflight all three
// read "inactive, want active".
func TestPreflightRefusesUnitsSystemctlCannotDrive(t *testing.T) {
	ctx := context.Background()
	on := setting(map[string]config.SettingService{"ssh": {Enabled: true}})
	for _, tc := range []struct {
		name  string
		setup func(sd *fakeSystemd)
		want  error
		msg   string
		calls []string
	}{
		{"not installed", func(sd *fakeSystemd) { delete(sd.units, "ssh.service") },
			ErrUnitNotFound, "service.ssh: ssh.service is not installed",
			[]string{"show --property=LoadState --value ssh.service"}},
		{"masked", func(sd *fakeSystemd) { sd.units["ssh.service"].load = "masked" },
			ErrUnitMasked, "service.ssh: ssh.service is masked",
			[]string{"show --property=LoadState --value ssh.service"}},
		{"alias", func(sd *fakeSystemd) { sd.units["ssh.service"].id = "openssh-server.service" },
			ErrUnitAlias, "service.ssh: ssh.service is an alias of openssh-server.service; write the real name in conf/systemcore.toml",
			checked("ssh.service")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.setup(f.sd)
			ssh := f.svc(t, "ssh")
			var reported error
			f.m.OnResult = func(_ string, err error) { reported = err }
			for entry, err := range map[string]error{
				"Apply":     ssh.Apply(ctx, on),
				"Reconcile": ssh.Reconcile(ctx, on),
				"Restart":   ssh.Restart(ctx),
				"Verify":    f.m.Verify(ctx, on),
			} {
				if !errors.Is(err, tc.want) || err.Error() != tc.msg {
					t.Errorf("%s = %v, want %q", entry, err, tc.msg)
				}
			}
			if !errors.Is(reported, tc.want) {
				t.Errorf("OnResult got %v, want the refusal", reported)
			}
			var want []string
			for range 4 {
				want = append(want, tc.calls...)
			}
			wantVerbs(t, f.verbs(), want...)
		})
	}
}

// TestOffServiceWithUnusableUnitIsLeftAlone: a disabled service whose unit is
// not installed or is masked cannot be started, so neither its config nor its
// unit is touched and nothing is reported; Verify skips disabled services
// for the same reason. An alias still fails: systemctl will not disable a
// unit by one.
func TestOffServiceWithUnusableUnitIsLeftAlone(t *testing.T) {
	ctx := context.Background()
	off := snmpSetting(false, "c1")
	look := "show --property=LoadState --value snmpd.service"
	for _, tc := range []struct {
		name  string
		setup func(sd *fakeSystemd)
		calls []string // per entry point
	}{
		{"not installed", func(sd *fakeSystemd) { delete(sd.units, "snmpd.service") }, []string{look}},
		{"masked", func(sd *fakeSystemd) { sd.units["snmpd.service"].load = "masked" },
			[]string{look, "is-active snmpd.service"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.setup(f.sd)
			snmp := f.svc(t, "snmp")
			earlier := errors.New("an earlier outcome")
			reported := earlier
			f.m.OnResult = func(_ string, err error) { reported = err }
			if err := snmp.Apply(ctx, off); err != nil {
				t.Errorf("Apply = %v", err)
			}
			if err := snmp.Reconcile(ctx, off); err != nil {
				t.Errorf("Reconcile = %v", err)
			}
			wantVerbs(t, f.verbs(), append(tc.calls, tc.calls...)...)
			if _, err := os.Stat(snmp.spec.Config); err == nil {
				t.Error("config written for a unit that cannot run")
			}
			if reported != earlier {
				t.Errorf("OnResult got %v; leaving a service alone must not replace what was reported", reported)
			}
		})
	}

	// Masked while it was running: the mask keeps it from starting again,
	// and the stop is still up to whoever wants it off.
	t.Run("masked but running", func(t *testing.T) {
		f := newFixture(t)
		f.sd.units["snmpd.service"].load = "masked"
		f.sd.units["snmpd.service"].active = "active"
		if err := f.svc(t, "snmp").Reconcile(ctx, off); err != nil {
			t.Fatal(err)
		}
		wantVerbs(t, f.verbs(), look, "is-active snmpd.service", "stop snmpd.service", "is-active snmpd.service")
	})

	t.Run("alias", func(t *testing.T) {
		f := newFixture(t)
		f.sd.units["snmpd.service"].id = "snmp.service"
		if err := f.svc(t, "snmp").Reconcile(ctx, off); !errors.Is(err, ErrUnitAlias) {
			t.Errorf("Reconcile = %v, want ErrUnitAlias", err)
		}
	})
}

// TestStaticUnitBootStateIsLeftAlone: is-enabled saying static (or indirect,
// generated, transient) means enable has nothing to act on, so reconcile
// neither enables nor disables; it still starts and stops.
func TestStaticUnitBootStateIsLeftAlone(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.sd.units["ssh.service"].file = "static"
	ssh := f.svc(t, "ssh")
	if err := ssh.Reconcile(ctx, setting(map[string]config.SettingService{"ssh": {Enabled: true}})); err != nil {
		t.Fatal(err)
	}
	wantVerbs(t, f.verbs(), checked("ssh.service", "is-active ssh.service", "is-enabled ssh.service",
		"start ssh.service", "is-active ssh.service")...)
	if err := ssh.Reconcile(ctx, setting(map[string]config.SettingService{"ssh": {Enabled: false}})); err != nil {
		t.Fatal(err)
	}
	wantVerbs(t, f.verbs(), checked("ssh.service", "is-active ssh.service", "is-enabled ssh.service",
		"stop ssh.service", "is-active ssh.service")...)
}

// TestConditionFailedStartIsNamed: in a container, systemd-timesyncd's start
// exits 0 and the unit stays inactive on ConditionVirtualization=!container.
// The error says so, and the new config is not rolled back: it is not what
// keeps the unit down.
func TestConditionFailedStartIsNamed(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.sd.units["systemd-timesyncd.service"].conditionFails = true
	ntp := f.svc(t, "ntp")
	on := setting(map[string]config.SettingService{"ntp": {Enabled: true, Vars: map[string]any{"server1": "a.example"}}})

	err := ntp.Apply(ctx, on)
	const msg = "service.ntp: systemd-timesyncd.service did not start: a Condition*= of the unit does not hold on this host"
	if !errors.Is(err, ErrUnitConditionFailed) || errors.Is(err, ErrRolledBack) || err.Error() != msg {
		t.Fatalf("Apply = %v, want %q", err, msg)
	}
	wantVerbs(t, f.verbs(), checked("systemd-timesyncd.service", "enable systemd-timesyncd.service",
		"restart systemd-timesyncd.service", "is-active systemd-timesyncd.service",
		conditionResult+"systemd-timesyncd.service")...)
	if data, _ := os.ReadFile(ntp.spec.Config); !strings.Contains(string(data), "NTP=a.example\n") {
		t.Errorf("config after a condition failure:\n%s\nwant the new one kept", data)
	}

	// A unit that fails for any other reason is not blamed on its conditions.
	f.sd.units["systemd-timesyncd.service"].conditionFails = false
	f.sd.onStart = func(string) string { return "failed" }
	if err := ntp.Restart(ctx); err == nil || errors.Is(err, ErrUnitConditionFailed) {
		t.Errorf("Restart of a unit that crashed = %v, want a plain not-active error", err)
	}
}
