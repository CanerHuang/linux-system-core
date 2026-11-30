package netctl

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
)

// unitState is what the fake systemctl answers about one unit.
type unitState struct{ load, enabled string }

// units is a fake systemctl over a set of units: show, is-enabled,
// list-unit-files --state=masked, and mask / unmask / enable / disable
// changing them. A unit it has no entry for is not installed.
type units map[string]*unitState

func (u units) runner() *fake.Runner {
	return &fake.Runner{Handle: func(c fake.Call) ([]byte, error) {
		unit := c.Args[len(c.Args)-1]
		st := u[unit]
		switch c.Args[0] {
		case "show":
			if st == nil {
				return []byte("not-found\n"), nil
			}
			return []byte(st.load + "\n"), nil
		case "is-enabled":
			if st == nil || st.load == "masked" {
				return nil, fake.ExitError(c.Name, c.Args, 1, "")
			}
			return []byte(st.enabled + "\n"), nil
		case "is-active":
			return []byte("inactive\n"), fake.ExitError(c.Name, c.Args, 3, "")
		case "list-unit-files":
			prefix, suffix, _ := strings.Cut(unit, "*")
			var out []string
			for name, st := range u {
				if st.load == "masked" && strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix) {
					out = append(out, name+" masked enabled")
				}
			}
			if len(out) == 0 {
				return nil, fake.ExitError(c.Name, c.Args, 1, "")
			}
			slices.Sort(out)
			return []byte(strings.Join(out, "\n") + "\n"), nil
		case "mask":
			if st == nil {
				st = &unitState{enabled: "disabled"}
				u[unit] = st
			}
			st.load = "masked"
		case "unmask":
			st.load = "loaded"
		case "enable":
			st.enabled = "enabled"
		case "disable":
			st.enabled = "disabled"
		}
		return nil, nil
	}}
}

// changes returns the calls that change a unit.
func changes(run *fake.Runner) []string {
	var out []string
	for _, l := range run.Lines() {
		for _, verb := range []string{" mask ", " unmask ", " enable ", " disable ", " stop ", " start "} {
			if strings.Contains(l, verb) {
				out = append(out, strings.TrimPrefix(l, "systemctl "))
			}
		}
	}
	return out
}

func lineWith(lines []string, prefix string, parts ...string) bool {
	for _, l := range lines {
		if !strings.HasPrefix(l, prefix) {
			continue
		}
		all := true
		for _, p := range parts {
			all = all && strings.Contains(l, p)
		}
		if all {
			return true
		}
	}
	return false
}

// TestTakeOverRecordsWhatItChanges: a unit masked or disabled by the
// takeover is in the record, with what was done; one it found masked or
// disabled is not. A second takeover keeps the first record of a unit.
func TestTakeOverRecordsWhatItChanges(t *testing.T) {
	u := units{
		"NetworkManager.service":   {load: "loaded", enabled: "enabled"},
		"networking.service":       {load: "loaded", enabled: "disabled"},
		"systemd-networkd.service": {load: "loaded", enabled: "enabled"},
		"ifup@eth0.service":        {load: "masked"},
	}
	run := u.runner()
	c, _, _ := newController(t)
	c.sc = platform.Systemctl{Path: "systemctl", Run: run}
	record := platform.NewTakeoverLog(filepath.Join(t.TempDir(), "state"))
	c.RecordTakeover(record)
	if err := c.TakeOver(context.Background()); err != nil {
		t.Fatal(err)
	}
	rec, err := record.Load()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for unit, ch := range rec.Unit {
		got[unit] = ch.Action
		if ch.At.IsZero() {
			t.Errorf("%s: no time", unit)
		}
	}
	want := map[string]string{
		"NetworkManager.service":   "disable",
		"systemd-networkd.service": "mask",
		"ifup@eth1.service":        "mask",
	}
	if len(got) != len(want) {
		t.Errorf("record = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("record[%s] = %q, want %q", k, got[k], v)
		}
	}
	first := rec.Unit["NetworkManager.service"].At

	// Re-enabled by someone, disabled again: the record keeps the first.
	u["NetworkManager.service"].enabled = "enabled"
	c2, _, _ := newController(t)
	c2.sc = platform.Systemctl{Path: "systemctl", Run: run}
	c2.RecordTakeover(record)
	if err := c2.TakeOver(context.Background()); err != nil {
		t.Fatal(err)
	}
	if rec, _ := record.Load(); !rec.Unit["NetworkManager.service"].At.Equal(first) || len(rec.Unit) != 3 {
		t.Errorf("second takeover rewrote the record: %+v", rec.Unit)
	}
}

// TestTakeOverStopsWithoutItsRecord: a record that cannot be written leaves
// the unit as it was, and the takeover fails.
func TestTakeOverStopsWithoutItsRecord(t *testing.T) {
	u := units{"NetworkManager.service": {load: "loaded", enabled: "enabled"}}
	run := u.runner()
	c, _, _ := newController(t)
	c.sc = platform.Systemctl{Path: "systemctl", Run: run}
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(stateDir, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	c.RecordTakeover(platform.NewTakeoverLog(stateDir))
	if err := c.TakeOver(context.Background()); err == nil || !strings.Contains(err.Error(), "NetworkManager.service") {
		t.Errorf("err = %v", err)
	}
	if got := changes(run); len(got) != 0 {
		t.Errorf("changed %q", got)
	}
}

var masked = time.Date(2026, 11, 29, 1, 2, 3, 0, time.UTC)

func recordOf(changes map[string]string) *platform.TakeoverRecord {
	r := &platform.TakeoverRecord{Unit: map[string]platform.UnitChange{}}
	for unit, action := range changes {
		r.Unit[unit] = platform.UnitChange{Action: action, At: masked}
	}
	return r
}

func release(t *testing.T, u units, rec *platform.TakeoverRecord) (*platform.Release, *fake.Runner) {
	t.Helper()
	run := u.runner()
	r := platform.NewRelease(rec)
	Release(context.Background(), params(), platform.Systemctl{Path: "systemctl", Run: run}, r)
	return r, run
}

// TestReleaseFromTheRecord: what the record has is given back, and said to
// be systemCore's, with when.
func TestReleaseFromTheRecord(t *testing.T) {
	u := units{
		"NetworkManager.service":   {load: "loaded", enabled: "disabled"},
		"networking.service":       {load: "loaded", enabled: "disabled"},
		"systemd-networkd.service": {load: "masked"},
		"ifup@eth0.service":        {load: "masked"},
		"ifup@eth1.service":        {load: "masked"},
	}
	r, run := release(t, u, recordOf(map[string]string{
		"NetworkManager.service":   "disable",
		"networking.service":       "disable",
		"systemd-networkd.service": "mask",
		"ifup@eth0.service":        "mask",
		"ifup@eth1.service":        "mask",
	}))
	want := []string{
		"enable NetworkManager.service",
		"enable networking.service",
		"unmask systemd-networkd.service",
		"unmask ifup@eth0.service",
		"unmask ifup@eth1.service",
	}
	if got := changes(run); !slices.Equal(got, want) {
		t.Errorf("changes = %q, want %q", got, want)
	}
	lines := r.Lines()
	if r.Failed() || len(lines) != 5 ||
		!lineWith(lines, "enabled networking.service", "systemcore disabled it at 2026-11-29T01:02:03Z", "next boot") ||
		!lineWith(lines, "unmasked ifup@eth1.service", "systemcore masked it at 2026-11-29T01:02:03Z") {
		t.Errorf("lines = %q", lines)
	}
	if len(r.Unseen()) != 0 {
		t.Errorf("unseen = %q", r.Unseen())
	}
}

// TestReleaseWithoutARecord: what a mask entry masks is unmasked whatever
// masked it, said to have no record, with the command to mask it again; a
// disabled unit of a disable entry is only reported.
func TestReleaseWithoutARecord(t *testing.T) {
	u := units{
		"NetworkManager.service":   {load: "loaded", enabled: "enabled"},
		"networking.service":       {load: "loaded", enabled: "disabled"},
		"systemd-networkd.service": {load: "masked"},
		"ifup@eth0.service":        {load: "masked"},
		// A device that is no longer in the params file.
		`ifup@eth\x2d9.service`: {load: "masked"},
	}
	for _, rec := range []*platform.TakeoverRecord{nil, recordOf(nil)} {
		r, run := release(t, u, rec)
		want := []string{"unmask systemd-networkd.service", "unmask ifup@eth0.service", `unmask ifup@eth\x2d9.service`}
		if got := changes(run); !slices.Equal(got, want) {
			t.Errorf("changes = %q, want %q", got, want)
		}
		lines := r.Lines()
		if r.Failed() || len(lines) != 4 ||
			!lineWith(lines, "check networking.service", "no record", "systemctl enable networking.service") ||
			!lineWith(lines, "unmasked systemd-networkd.service", "no record of who masked it", "an older systemcore or an administrator",
				"systemctl mask systemd-networkd.service") ||
			!lineWith(lines, `unmasked ifup@eth\x2d9.service`, `systemctl mask ifup@eth\x2d9.service`) {
			t.Errorf("lines = %q", lines)
		}
		// Put the masks back for the next round.
		for _, unit := range []string{"systemd-networkd.service", "ifup@eth0.service", `ifup@eth\x2d9.service`} {
			u[unit].load = "masked"
		}
	}
}

// TestReleaseLeavesWhatWasChangedSince: a unit that is not the way the
// takeover left it any more is left as it is now, and said so.
func TestReleaseLeavesWhatWasChangedSince(t *testing.T) {
	u := units{
		"NetworkManager.service":   {load: "loaded", enabled: "enabled"},
		"networking.service":       {load: "masked"},
		"systemd-networkd.service": {load: "loaded", enabled: "enabled"},
	}
	r, run := release(t, u, recordOf(map[string]string{
		"NetworkManager.service":   "disable",
		"network-manager.service":  "disable",
		"networking.service":       "disable",
		"systemd-networkd.service": "mask",
		"ifup@eth0.service":        "mask",
	}))
	if got := changes(run); len(got) != 0 {
		t.Errorf("changed %q", got)
	}
	lines := r.Lines()
	if r.Failed() ||
		!lineWith(lines, "left NetworkManager.service", "it is enabled now") ||
		!lineWith(lines, "left network-manager.service", "not installed now") ||
		!lineWith(lines, "left networking.service", "masked now") ||
		!lineWith(lines, "left systemd-networkd.service", "not masked now") ||
		!lineWith(lines, "left ifup@eth0.service", "not masked now") {
		t.Errorf("lines = %q", lines)
	}
}

// TestReleaseOfWhatTheParamsNoLongerName: the record's units no entry names
// are left for the caller, as Unseen.
func TestReleaseOfWhatTheParamsNoLongerName(t *testing.T) {
	r, _ := release(t, units{}, recordOf(map[string]string{"wicked.service": "disable", "systemd-resolved.service": "disable"}))
	if got := r.Unseen(); !slices.Equal(got, []string{"systemd-resolved.service", "wicked.service"}) {
		t.Errorf("unseen = %q", got)
	}
}

// TestReleaseKeepsGoingAfterAFailure: a unit that cannot be given back is a
// failure, and the rest are still gone through.
func TestReleaseKeepsGoingAfterAFailure(t *testing.T) {
	u := units{
		"NetworkManager.service":   {load: "loaded", enabled: "disabled"},
		"systemd-networkd.service": {load: "masked"},
	}
	run := u.runner()
	inner := run.Handle
	run.Handle = func(c fake.Call) ([]byte, error) {
		if c.Args[0] == "enable" {
			return nil, fake.ExitError(c.Name, c.Args, 1, "Failed to enable unit")
		}
		return inner(c)
	}
	r := platform.NewRelease(recordOf(map[string]string{"NetworkManager.service": "disable"}))
	Release(context.Background(), params(), platform.Systemctl{Path: "systemctl", Run: run}, r)
	if !r.Failed() || !lineWith(r.Lines(), "failed enable NetworkManager.service") ||
		!lineWith(r.Lines(), "unmasked systemd-networkd.service") {
		t.Errorf("lines = %q", r.Lines())
	}
}

func TestRecordedActionNamesTheTakeover(t *testing.T) {
	if recordedAction(config.TakeoverMask) != platform.UnitMasked || recordedAction(config.TakeoverDisable) != platform.UnitDisabledByTakeover {
		t.Error("actions differ")
	}
}
