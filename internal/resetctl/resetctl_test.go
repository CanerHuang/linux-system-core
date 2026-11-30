package resetctl

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
)

// systemd is a fake unit table behind fake.Runner. Units default to
// inactive; stopFails, stuckAs and missing script the ways a stop goes wrong.
type systemd struct {
	state     map[string]string
	stopFails map[string]bool
	stuckAs   map[string]string // state a unit is left in after stop
	missing   map[string]bool
}

func newSystemd() *systemd {
	return &systemd{
		state:     map[string]string{},
		stopFails: map[string]bool{},
		stuckAs:   map[string]string{},
		missing:   map[string]bool{},
	}
}

func (s *systemd) handle(c fake.Call) ([]byte, error) {
	unit := c.Args[len(c.Args)-1]
	switch c.Args[0] {
	case "is-active":
		state := s.state[unit]
		if state == "" {
			state = "inactive"
		}
		if state != "active" {
			return []byte(state + "\n"), fake.ExitError(c.Name, c.Args, 3, "")
		}
		return []byte("active\n"), nil
	case "stop":
		if s.missing[unit] {
			return nil, fake.ExitError(c.Name, c.Args, 5, "Unit "+unit+" not loaded.")
		}
		if s.stopFails[unit] {
			return nil, fake.ExitError(c.Name, c.Args, 1, "Job for "+unit+" failed.")
		}
		if stuck, ok := s.stuckAs[unit]; ok {
			s.state[unit] = stuck
		} else {
			s.state[unit] = "inactive"
		}
	case "start":
		s.state[unit] = "active"
	case "show":
		if s.missing[unit] {
			return []byte("not-found\n"), nil
		}
		return []byte("loaded\n"), nil
	}
	return nil, nil
}

type harness struct {
	ctl      *Controller
	sd       *systemd
	run      *fake.Runner
	rebooted int
}

func newHarness(t *testing.T, actions map[string]config.ResetSpec) *harness {
	t.Helper()
	h := &harness{sd: newSystemd()}
	h.run = &fake.Runner{Handle: h.sd.handle}
	sc := platform.Systemctl{Path: "/bin/systemctl", Run: h.run}
	h.ctl = New(&config.Params{Reset: actions}, sc, func() { h.rebooted++ })
	return h
}

// starts lists the units the action started, in order.
func (h *harness) starts() []string {
	var out []string
	for _, c := range h.run.Calls() {
		if c.Args[0] == "start" {
			out = append(out, c.Args[1])
		}
	}
	return out
}

func mustWrite(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestNamesAreSorted(t *testing.T) {
	h := newHarness(t, map[string]config.ResetSpec{"user_db": {}, "factory": {}, "ca": {}})
	if got, want := h.ctl.Names(), []string{"ca", "factory", "user_db"}; !slices.Equal(got, want) {
		t.Errorf("Names() = %v, want %v", got, want)
	}
}

func TestUnknownNameIsNotFound(t *testing.T) {
	h := newHarness(t, map[string]config.ResetSpec{"factory": {Targets: []string{t.TempDir()}}})
	err := h.ctl.Run(context.Background(), "nope")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Run(nope) = %v, want ErrNotFound", err)
	}
	if calls := h.run.Lines(); len(calls) != 0 {
		t.Errorf("an unknown action ran commands: %v", calls)
	}
}

// TestStopFailureDeletesNothing covers INV-18: if any unit is still up, not a
// single file is touched and the action neither reboots nor restarts.
func TestStopFailureDeletesNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(sd *systemd)
	}{
		{"stop fails", func(sd *systemd) { sd.stopFails["b.service"] = true }},
		{"still active", func(sd *systemd) { sd.stuckAs["b.service"] = "active" }},
		{"restarted itself", func(sd *systemd) { sd.stuckAs["b.service"] = "activating" }},
		{"still deactivating", func(sd *systemd) { sd.stuckAs["b.service"] = "deactivating" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "keep")
			mustWrite(t, file)
			h := newHarness(t, map[string]config.ResetSpec{"factory": {
				StopServices: []string{"a.service", "b.service"},
				Targets:      []string{dir},
				Reboot:       true,
			}})
			h.sd.state["a.service"] = "active"
			tc.setup(h.sd)

			err := h.ctl.Run(context.Background(), "factory")
			if !errors.Is(err, ErrStopFailed) {
				t.Fatalf("Run = %v, want ErrStopFailed", err)
			}
			// It must be b that stopped the action, after a went down — not an
			// earlier failure that would make this pass for the wrong reason.
			if !strings.Contains(err.Error(), "b.service") {
				t.Errorf("error %q does not name the unit that would not stop", err)
			}
			if h.sd.state["a.service"] != "inactive" {
				t.Errorf("a.service is %s, want it stopped before b failed", h.sd.state["a.service"])
			}
			if !exists(file) {
				t.Error("a file was deleted although a unit did not stop")
			}
			if h.rebooted != 0 {
				t.Error("rebooted although a unit did not stop")
			}
			if starts := h.starts(); len(starts) != 0 {
				t.Errorf("restarted %v after an aborted stop", starts)
			}
		})
	}
}

// TestMissingUnitCountsAsStopped: a unit that is not installed is not running
// and cannot hold the files, so it does not block the reset.
func TestMissingUnitCountsAsStopped(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "x"))
	h := newHarness(t, map[string]config.ResetSpec{"factory": {
		StopServices: []string{"test.service"},
		Targets:      []string{dir},
	}})
	h.sd.missing["test.service"] = true

	if err := h.ctl.Run(context.Background(), "factory"); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if exists(filepath.Join(dir, "x")) {
		t.Error("target was not wiped")
	}
}

func TestDirectoryIsEmptiedAndKept(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Chmod rather than Mkdir's mode, which the umask would trim.
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "file"))
	if err := os.MkdirAll(filepath.Join(dir, "sub", "deeper"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "sub", "deeper", "file"))

	// A symlink inside the target is removed as a link; what it points at is
	// outside the target and must survive.
	outside := filepath.Join(root, "outside")
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(outside, "precious"))
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}

	h := newHarness(t, map[string]config.ResetSpec{"factory": {Targets: []string{dir}}})
	if err := h.ctl.Run(context.Background(), "factory"); err != nil {
		t.Fatalf("Run: %v", err)
	}

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("the target directory itself was removed: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o750 {
		t.Errorf("target mode = %#o, want 0750 kept", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("target still holds %v", entries)
	}
	if !exists(filepath.Join(outside, "precious")) {
		t.Error("removing a symlink inside the target followed it")
	}
}

func TestFileGoesWithItsSiblings(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "users.db")
	for _, p := range []string{db, db + "-wal", db + "-shm", db + "-journal", db + "-other", filepath.Join(dir, "neighbour")} {
		mustWrite(t, p)
	}
	// A main file already gone does not stop its leftover WAL from going.
	orphan := filepath.Join(dir, "gone.db")
	mustWrite(t, orphan+"-wal")

	h := newHarness(t, map[string]config.ResetSpec{"user_db": {Targets: []string{db, orphan}}})
	if err := h.ctl.Run(context.Background(), "user_db"); err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, p := range []string{db, db + "-wal", db + "-shm", db + "-journal", orphan + "-wal"} {
		if exists(p) {
			t.Errorf("%s survived", filepath.Base(p))
		}
	}
	for _, p := range []string{db + "-other", filepath.Join(dir, "neighbour")} {
		if !exists(p) {
			t.Errorf("%s was removed but is not part of the target", filepath.Base(p))
		}
	}
}

func TestMissingTargetIsFine(t *testing.T) {
	h := newHarness(t, map[string]config.ResetSpec{"factory": {
		Targets: []string{filepath.Join(t.TempDir(), "never-created")},
	}})
	if err := h.ctl.Run(context.Background(), "factory"); err != nil {
		t.Errorf("Run with a missing target: %v", err)
	}
}

// TestSymlinkTargetIsRefusedButRebootStillHappens covers §3.2 check 4 and the
// INV-18 rule that a delete failure does not cancel the reboot.
func TestSymlinkTargetIsRefusedButRebootStillHappens(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(real, "precious"))
	link := filepath.Join(root, "data")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "other")
	if err := os.Mkdir(other, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(other, "x"))

	h := newHarness(t, map[string]config.ResetSpec{"factory": {
		Targets: []string{link, other},
		Reboot:  true,
	}})
	err := h.ctl.Run(context.Background(), "factory")
	if !errors.Is(err, ErrDeleteFailed) {
		t.Fatalf("Run = %v, want ErrDeleteFailed", err)
	}
	if !exists(filepath.Join(real, "precious")) || !exists(link) {
		t.Error("wiped through a symlinked target")
	}
	if exists(filepath.Join(other, "x")) {
		t.Error("one refused target stopped the remaining ones from being wiped")
	}
	if h.rebooted != 1 {
		t.Errorf("rebooted %d times after a delete failure, want 1", h.rebooted)
	}
}

// TestNoRebootRestartsOnlyWhatWasRunning: a unit the operator had stopped on
// purpose stays stopped after the reset.
func TestNoRebootRestartsOnlyWhatWasRunning(t *testing.T) {
	h := newHarness(t, map[string]config.ResetSpec{"ca": {
		StopServices: []string{"a.service", "b.service", "c.service"},
		Targets:      []string{t.TempDir()},
		Reboot:       false,
	}})
	h.sd.state["a.service"] = "active"
	h.sd.state["c.service"] = "active"

	if err := h.ctl.Run(context.Background(), "ca"); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got, want := h.starts(), []string{"a.service", "c.service"}; !slices.Equal(got, want) {
		t.Errorf("restarted %v, want %v", got, want)
	}
	if h.rebooted != 0 {
		t.Error("rebooted with reboot = false")
	}
	if h.sd.state["b.service"] != "inactive" {
		t.Errorf("b.service is %s, want it left stopped", h.sd.state["b.service"])
	}
}

func TestSecondRunWhileOneIsInProgressIsBusy(t *testing.T) {
	h := newHarness(t, map[string]config.ResetSpec{"factory": {Targets: []string{t.TempDir()}}})
	h.ctl.running.Lock()
	defer h.ctl.running.Unlock()
	if err := h.ctl.Run(context.Background(), "factory"); !errors.Is(err, config.ErrBusy) {
		t.Errorf("Run during another run = %v, want config.ErrBusy", err)
	}
}
