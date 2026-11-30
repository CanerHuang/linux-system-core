package dnsctl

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

// resolved answers systemctl about systemd-resolved as load / enabled /
// active say, and counts nothing else.
func resolved(load, enabled, active string) *fake.Runner {
	return &fake.Runner{Handle: func(c fake.Call) ([]byte, error) {
		switch c.Args[0] {
		case "show":
			return []byte(load + "\n"), nil
		case "is-enabled":
			return []byte(enabled + "\n"), nil
		case "is-active":
			if active != "active" {
				return []byte(active + "\n"), fake.ExitError(c.Name, c.Args, 3, "")
			}
			return []byte("active\n"), nil
		}
		return nil, nil
	}}
}

// host is a root with etc/ and run/ in it, resolv.conf a regular file in
// etc/ saying what the setting had, and a controller whose run directory is
// run/.
type host struct {
	root, etc, run, resolvConf string
	c                          *Controller
}

func newHost(t *testing.T, run *fake.Runner) host {
	t.Helper()
	root := t.TempDir()
	h := host{root: root, etc: filepath.Join(root, "etc"), run: filepath.Join(root, "run")}
	for _, d := range []string{h.etc, h.run} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.resolvConf = filepath.Join(h.etc, "resolv.conf")
	if err := os.WriteFile(h.resolvConf, []byte("nameserver 9.9.9.9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.c = New(&config.Params{Paths: config.PathsParams{ResolvConf: h.resolvConf}},
		platform.Systemctl{Path: "/bin/systemctl", Run: run})
	h.c.runDir = h.run
	return h
}

var recordedAt = time.Date(2026, 11, 29, 2, 0, 0, 0, time.UTC)

// record is a takeover record of resolv_conf linking to target, with
// resolved disabled by the takeover when disabled is set.
func (h host) record(target string, disabled bool) *platform.TakeoverRecord {
	r := &platform.TakeoverRecord{Unit: map[string]platform.UnitChange{},
		ResolvConf: &platform.ResolvConfChange{Path: h.resolvConf, Target: target, At: recordedAt}}
	if disabled {
		r.Unit[resolvedUnit] = platform.UnitChange{Action: platform.UnitDisabledByTakeover, At: recordedAt}
	}
	return r
}

func (h host) release(t *testing.T, rec *platform.TakeoverRecord) *platform.Release {
	t.Helper()
	r := platform.NewRelease(rec)
	h.c.Release(context.Background(), r)
	return r
}

func linkOf(t *testing.T, path string) string {
	t.Helper()
	target, err := os.Readlink(path)
	if err != nil {
		t.Fatalf("%s is not a symlink: %v", path, err)
	}
	return target
}

func hasLine(lines []string, prefix string, parts ...string) bool {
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

// TestReleaseCarriesWhatResolvConfSaysIntoRun: a relative link into the run
// directory with resolved not running — after a reboot, the directory is not
// there. It is made, the file gets what resolv.conf says now, and the link
// goes back as it was written; resolved is enabled, not started.
func TestReleaseCarriesWhatResolvConfSaysIntoRun(t *testing.T) {
	run := resolved("loaded", "disabled", "inactive")
	h := newHost(t, run)
	r := h.release(t, h.record("../run/systemd/resolve/stub-resolv.conf", true))
	if r.Failed() {
		t.Fatalf("failed: %q", r.Lines())
	}
	if got := linkOf(t, h.resolvConf); got != "../run/systemd/resolve/stub-resolv.conf" {
		t.Errorf("link = %q, want the recorded text", got)
	}
	if got := readFile(t, h.resolvConf); got != "nameserver 9.9.9.9\n" {
		t.Errorf("resolv.conf now reads %q, want what it said before", got)
	}
	if info, err := os.Stat(filepath.Join(h.run, "systemd", "resolve")); err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("run directory: %v %v", info, err)
	}
	calls := run.Lines()
	if !slices.Contains(calls, "/bin/systemctl enable systemd-resolved.service") {
		t.Errorf("resolved not enabled: %q", calls)
	}
	for _, c := range calls {
		if strings.Contains(c, " start ") || strings.Contains(c, " restart ") {
			t.Errorf("started something: %q", c)
		}
	}
	lines := r.Lines()
	if !hasLine(lines, "linked "+h.resolvConf, "names resolve as they did until the reboot") ||
		!hasLine(lines, "enabled systemd-resolved.service", "2026-11-29T02:00:00Z", "next boot") {
		t.Errorf("lines = %q", lines)
	}
	// No temporary link is left beside it.
	if entries, _ := os.ReadDir(h.etc); len(entries) != 1 {
		t.Errorf("etc/ has %d entries", len(entries))
	}
}

// TestReleaseOverwritesAStaleFileInRun: resolved stopped by the takeover
// keeps its files in /run until the reboot, saying 127.0.0.53, which
// nothing answers on any more; with resolved not running, it is replaced.
func TestReleaseOverwritesAStaleFileInRun(t *testing.T) {
	h := newHost(t, resolved("loaded", "disabled", "inactive"))
	stub := filepath.Join(h.run, "stub-resolv.conf")
	if err := os.WriteFile(stub, []byte("nameserver 127.0.0.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := h.release(t, h.record(stub, true)); r.Failed() {
		t.Fatalf("failed: %q", r.Lines())
	}
	if got := readFile(t, h.resolvConf); got != "nameserver 9.9.9.9\n" {
		t.Errorf("resolv.conf reads %q", got)
	}
}

// TestReleaseLeavesARunningResolvedItsFile: someone started resolved; the
// file in /run is its own, and only the link goes back.
func TestReleaseLeavesARunningResolvedItsFile(t *testing.T) {
	h := newHost(t, resolved("loaded", "disabled", "active"))
	stub := filepath.Join(h.run, "stub-resolv.conf")
	if err := os.WriteFile(stub, []byte("nameserver 127.0.0.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := h.release(t, h.record(stub, true))
	if r.Failed() {
		t.Fatalf("failed: %q", r.Lines())
	}
	if got := linkOf(t, h.resolvConf); got != stub {
		t.Errorf("link = %q", got)
	}
	if got := readFile(t, stub); got != "nameserver 127.0.0.53\n" {
		t.Errorf("resolved's file was written: %q", got)
	}
	if !hasLine(r.Lines(), "linked ", "systemd-resolved.service is running") {
		t.Errorf("lines = %q", r.Lines())
	}
}

// TestReleaseOutsideRun: a target anywhere else is never written. The link
// goes back when the target is there, and not when it is not: the host
// would resolve nothing.
func TestReleaseOutsideRun(t *testing.T) {
	t.Run("target there", func(t *testing.T) {
		h := newHost(t, resolved("loaded", "disabled", "inactive"))
		target := filepath.Join(h.root, "resolvconf", "resolv.conf")
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte("nameserver 10.0.0.53\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if r := h.release(t, h.record("../resolvconf/resolv.conf", false)); r.Failed() {
			t.Fatalf("failed: %q", r.Lines())
		}
		if got := linkOf(t, h.resolvConf); got != "../resolvconf/resolv.conf" {
			t.Errorf("link = %q", got)
		}
		if got := readFile(t, target); got != "nameserver 10.0.0.53\n" {
			t.Errorf("target written: %q", got)
		}
	})
	t.Run("target not there", func(t *testing.T) {
		run := resolved("loaded", "disabled", "inactive")
		h := newHost(t, run)
		r := h.release(t, h.record("/nowhere/resolv.conf", true))
		if r.Failed() {
			t.Fatalf("failed: %q", r.Lines())
		}
		if info, err := os.Lstat(h.resolvConf); err != nil || !info.Mode().IsRegular() {
			t.Errorf("resolv.conf changed: %v %v", info, err)
		}
		if !hasLine(r.Lines(), "check "+h.resolvConf, "/nowhere/resolv.conf", "unable to resolve names", "ln -sfn /nowhere/resolv.conf "+h.resolvConf) {
			t.Errorf("lines = %q", r.Lines())
		}
		// resolved is still given back.
		if !slices.Contains(run.Lines(), "/bin/systemctl enable systemd-resolved.service") {
			t.Errorf("calls = %q", run.Lines())
		}
	})
}

// TestReleaseFollowsSymlinksToRun: /var/run is a link to /run, so a target
// under it is under /run, even when its directory is not there.
func TestReleaseFollowsSymlinksToRun(t *testing.T) {
	h := newHost(t, resolved("loaded", "disabled", "inactive"))
	varRun := filepath.Join(h.root, "var-run")
	if err := os.Symlink(h.run, varRun); err != nil {
		t.Fatal(err)
	}
	if r := h.release(t, h.record(filepath.Join(varRun, "systemd", "resolve", "stub-resolv.conf"), false)); r.Failed() {
		t.Fatalf("failed: %q", r.Lines())
	}
	if got := readFile(t, filepath.Join(h.run, "systemd", "resolve", "stub-resolv.conf")); got != "nameserver 9.9.9.9\n" {
		t.Errorf("not carried: %q", got)
	}
}

// TestReleaseLeavesWhatChangedSince: a resolv.conf that is a link again, and
// a resolved that is enabled again or masked, are not the takeover's to give
// back any more.
func TestReleaseLeavesWhatChangedSince(t *testing.T) {
	t.Run("linked to the same", func(t *testing.T) {
		h := newHost(t, resolved("loaded", "enabled", "active"))
		if err := os.Remove(h.resolvConf); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../run/x", h.resolvConf); err != nil {
			t.Fatal(err)
		}
		r := h.release(t, h.record("../run/x", true))
		if r.Failed() || !hasLine(r.Lines(), "left "+h.resolvConf, "links to ../run/x already") ||
			!hasLine(r.Lines(), "left systemd-resolved.service", "it is enabled now") {
			t.Errorf("lines = %q", r.Lines())
		}
	})
	t.Run("linked elsewhere", func(t *testing.T) {
		run := resolved("masked", "", "inactive")
		h := newHost(t, run)
		if err := os.Remove(h.resolvConf); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/etc/other", h.resolvConf); err != nil {
			t.Fatal(err)
		}
		r := h.release(t, h.record("../run/x", true))
		if r.Failed() || linkOf(t, h.resolvConf) != "/etc/other" ||
			!hasLine(r.Lines(), "left "+h.resolvConf, "link to /etc/other since") ||
			!hasLine(r.Lines(), "left systemd-resolved.service", "masked now") {
			t.Errorf("lines = %q", r.Lines())
		}
		for _, c := range run.Lines() {
			if strings.Contains(c, " enable ") || strings.Contains(c, " unmask ") {
				t.Errorf("changed resolved: %q", c)
			}
		}
	})
}

// TestReleaseWithoutARecord: a regular file with resolved installed and
// disabled is reported with the commands, and what they cost; anything else
// is not resolved's to have.
func TestReleaseWithoutARecord(t *testing.T) {
	h := newHost(t, resolved("loaded", "disabled", "inactive"))
	r := h.release(t, nil)
	if r.Failed() || len(r.Lines()) != 1 ||
		!hasLine(r.Lines(), "check "+h.resolvConf, "systemctl enable systemd-resolved.service",
			"ln -sfn ../run/systemd/resolve/stub-resolv.conf "+h.resolvConf, "until the reboot the host cannot resolve names") {
		t.Errorf("lines = %q", r.Lines())
	}
	if info, err := os.Lstat(h.resolvConf); err != nil || !info.Mode().IsRegular() {
		t.Errorf("resolv.conf changed: %v", err)
	}
	for _, tc := range []struct{ name, load, enabled string }{
		{"not installed", "not-found", ""},
		{"enabled", "loaded", "enabled"},
		{"masked", "masked", ""},
	} {
		h := newHost(t, resolved(tc.load, tc.enabled, "inactive"))
		if r := h.release(t, nil); len(r.Lines()) != 0 {
			t.Errorf("%s: lines = %q", tc.name, r.Lines())
		}
	}
	// An empty record is no record of resolv.conf.
	h = newHost(t, resolved("loaded", "disabled", "inactive"))
	if r := h.release(t, &platform.TakeoverRecord{Unit: map[string]platform.UnitChange{}}); !hasLine(r.Lines(), "check ") {
		t.Errorf("empty record: lines = %q", r.Lines())
	}
}

// TestTakeOverRecordsFirst: a record that cannot be written stops the
// takeover before resolved or the link is touched.
func TestTakeOverRecordsFirst(t *testing.T) {
	run := resolved("loaded", "enabled", "active")
	c, path := newController(t, run)
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(stateDir, nil, 0o644); err != nil { // a file where the directory goes
		t.Fatal(err)
	}
	c.RecordTakeover(platform.NewTakeoverLog(stateDir))
	if err := os.Symlink("/nowhere", path); err != nil {
		t.Fatal(err)
	}
	if err := c.TakeOver(context.Background()); err == nil {
		t.Fatal("TakeOver went on without its record")
	}
	for _, call := range run.Lines() {
		if strings.Contains(call, " stop ") || strings.Contains(call, " disable ") {
			t.Errorf("changed resolved: %q", call)
		}
	}
	if linkOf(t, path) != "/nowhere" {
		t.Error("link replaced")
	}
}

// TestTakeOverOfADisabledResolved: resolved found disabled is stopped but is
// not in the record; the link is.
func TestTakeOverOfADisabledResolved(t *testing.T) {
	run := resolved("loaded", "disabled", "active")
	c, path := newController(t, run)
	record := platform.NewTakeoverLog(t.TempDir())
	c.RecordTakeover(record)
	if err := os.Symlink("/nowhere", path); err != nil {
		t.Fatal(err)
	}
	if err := c.TakeOver(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := run.Lines(); slices.Contains(got, "/bin/systemctl disable systemd-resolved.service") ||
		!slices.Contains(got, "/bin/systemctl stop systemd-resolved.service") {
		t.Errorf("calls = %q", got)
	}
	rec, err := record.Load()
	if err != nil || rec.ResolvConf == nil || len(rec.Unit) != 0 {
		t.Errorf("record = %+v (%v)", rec, err)
	}
}
