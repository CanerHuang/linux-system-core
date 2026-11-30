package platform_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
)

// TestTakeoverRecordRoundTrip: units with escapes in their names, and the
// symlink, come back as written; the directory is made, 0755, and the file
// says what it is.
func TestTakeoverRecordRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "var", "lib", "systemcore")
	l := platform.NewTakeoverLog(dir)
	if rec, err := l.Load(); rec != nil || err != nil {
		t.Fatalf("no record: %v %v", rec, err)
	}
	for _, step := range []func() error{
		func() error { return l.Unit(`ifup@eth\x2d0.service`, platform.UnitMasked) },
		func() error { return l.Unit("networking.service", platform.UnitDisabledByTakeover) },
		func() error { return l.ResolvConf("/etc/resolv.conf", "../run/systemd/resolve/stub-resolv.conf") },
		// The first record of each stays.
		func() error { return l.Unit("networking.service", platform.UnitMasked) },
		func() error { return l.ResolvConf("/etc/resolv.conf", "/elsewhere") },
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	rec, err := l.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Unit) != 2 || rec.Unit[`ifup@eth\x2d0.service`].Action != "mask" || rec.Unit["networking.service"].Action != "disable" ||
		rec.ResolvConf == nil || rec.ResolvConf.Target != "../run/systemd/resolve/stub-resolv.conf" || rec.ResolvConf.At.IsZero() {
		t.Errorf("record = %+v %+v", rec.Unit, rec.ResolvConf)
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o755 {
		t.Errorf("state dir: %v %v", info, err)
	}
	raw, _ := os.ReadFile(l.Path())
	if !strings.HasPrefix(string(raw), "# systemcore keeps here") {
		t.Errorf("file:\n%s", raw)
	}
	if err := l.Remove(); err != nil {
		t.Fatal(err)
	}
	if err := l.Remove(); err != nil {
		t.Errorf("second remove: %v", err)
	}
	if rec, err := l.Load(); rec != nil || err != nil {
		t.Errorf("after remove: %v %v", rec, err)
	}
}

// TestNilTakeoverLogRecordsNothing: a controller without a record.
func TestNilTakeoverLogRecordsNothing(t *testing.T) {
	var l *platform.TakeoverLog
	if l.Unit("x.service", platform.UnitMasked) != nil || l.ResolvConf("/etc/resolv.conf", "/x") != nil {
		t.Error("a nil log failed")
	}
}

// TestBrokenTakeoverRecord: a record that does not parse is an error, for
// the takeover not to write over it and -release not to go on.
func TestBrokenTakeoverRecord(t *testing.T) {
	dir := t.TempDir()
	l := platform.NewTakeoverLog(dir)
	if err := os.WriteFile(l.Path(), []byte("[unit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Load(); err == nil {
		t.Error("Load accepted it")
	}
	if err := l.Unit("x.service", platform.UnitMasked); err == nil {
		t.Error("Unit wrote over it")
	}
}

func TestMaskedUnits(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  string
		err  error
		want []string
		bad  bool
	}{
		{name: "some", out: "ifup@eth0.service     masked enabled\nifup@eth\\x2d1.service masked enabled\n",
			want: []string{"ifup@eth0.service", `ifup@eth\x2d1.service`}},
		// list-unit-files exits 1 when nothing matches.
		{name: "none", err: fake.ExitError("systemctl", nil, 1, "")},
		{name: "failed", err: fake.ExitError("systemctl", nil, 1, "Failed to connect to bus"), out: "x", bad: true},
		{name: "not run", err: errors.New("exec: not found"), bad: true},
	} {
		run := &fake.Runner{Handle: func(fake.Call) ([]byte, error) { return []byte(tc.out), tc.err }}
		got, err := platform.Systemctl{Path: "systemctl", Run: run}.MaskedUnits(context.Background(), "ifup@*.service")
		if (err != nil) != tc.bad || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, %v", tc.name, got, err)
		}
		if calls := run.Lines(); len(calls) != 1 || calls[0] != "systemctl list-unit-files --no-legend --state=masked ifup@*.service" {
			t.Errorf("%s: calls %q", tc.name, calls)
		}
	}
}
