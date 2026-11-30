package dnsctl

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
)

var stamp = time.Date(2026, 10, 31, 12, 0, 0, 0, time.FixedZone("CST", 8*3600))

func newController(t *testing.T, run *fake.Runner) (*Controller, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "resolv.conf")
	c := New(&config.Params{Paths: config.PathsParams{ResolvConf: path}},
		platform.Systemctl{Path: "/bin/systemctl", Run: run})
	c.now = func() time.Time { return stamp }
	return c, path
}

func dnsSetting(ns, search []string) *config.Setting {
	return &config.Setting{DNS: config.SettingDNS{Nameservers: ns, Search: search}}
}

func TestApplyGolden(t *testing.T) {
	for _, tc := range []struct {
		name       string
		ns, search []string
		want       string
	}{
		{
			name:   "nameservers and search",
			ns:     []string{"8.8.8.8", "2001:4860:4860::8888"},
			search: []string{"corp.example", "lab.example"},
			want: "# systemcore wrote at 2026-10-31T04:00:00.000Z\n" +
				"nameserver 8.8.8.8\n" +
				"nameserver 2001:4860:4860::8888\n" +
				"search corp.example lab.example\n",
		},
		{
			name: "no search line when the list is empty",
			ns:   []string{"1.1.1.1"},
			want: "# systemcore wrote at 2026-10-31T04:00:00.000Z\nnameserver 1.1.1.1\n",
		},
		{
			name: "nothing configured",
			want: "# systemcore wrote at 2026-10-31T04:00:00.000Z\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, path := newController(t, &fake.Runner{})
			if err := c.Apply(context.Background(), dnsSetting(tc.ns, tc.search)); err != nil {
				t.Fatal(err)
			}
			if got := readFile(t, path); got != tc.want {
				t.Errorf("got\n%s\nwant\n%s", got, tc.want)
			}
		})
	}
}

func TestReconcile(t *testing.T) {
	want := dnsSetting([]string{"8.8.8.8", "1.1.1.1"}, []string{"corp.example"})
	for _, tc := range []struct {
		name    string
		file    string // "" = no file
		rewrite bool
	}{
		{
			name: "only the header differs",
			file: "# systemcore wrote at 2001-01-01T00:00:00.000Z\n" +
				"nameserver 8.8.8.8\nnameserver 1.1.1.1\nsearch corp.example\n",
		},
		{
			name: "spacing and comments are not drift",
			file: "; hand note\nnameserver\t8.8.8.8\n# x\nnameserver   1.1.1.1\n\nsearch  corp.example  \n",
		},
		{
			name:    "nameserver order is drift",
			file:    "nameserver 1.1.1.1\nnameserver 8.8.8.8\nsearch corp.example\n",
			rewrite: true,
		},
		{
			name:    "an extra directive is drift",
			file:    "nameserver 8.8.8.8\nnameserver 1.1.1.1\nsearch corp.example\noptions rotate\n",
			rewrite: true,
		},
		{
			name:    "a second search line is drift",
			file:    "nameserver 8.8.8.8\nnameserver 1.1.1.1\nsearch old.example\nsearch corp.example\n",
			rewrite: true,
		},
		{
			name:    "missing nameserver",
			file:    "nameserver 8.8.8.8\nsearch corp.example\n",
			rewrite: true,
		},
		{
			name:    "no file",
			rewrite: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, path := newController(t, &fake.Runner{})
			var before os.FileInfo
			if tc.file != "" {
				if err := os.WriteFile(path, []byte(tc.file), 0o644); err != nil {
					t.Fatal(err)
				}
				before = statFile(t, path)
			}
			if err := c.Reconcile(context.Background(), want); err != nil {
				t.Fatal(err)
			}
			after := statFile(t, path)
			if rewritten := before == nil || !os.SameFile(before, after); rewritten != tc.rewrite {
				t.Errorf("rewritten = %v, want %v", rewritten, tc.rewrite)
			}
			if tc.rewrite {
				if got := readFile(t, path); got != string(render(want.DNS, stamp)) {
					t.Errorf("rewritten to\n%s", got)
				}
			}
		})
	}
}

// TestSnapshotTakesTheLastSearchLine: glibc keeps only the last search or
// domain line, so reading every one of them reports domains the resolver
// never uses (P-19).
func TestSnapshotTakesTheLastSearchLine(t *testing.T) {
	for _, tc := range []struct {
		name, file string
		ns, search []string
	}{
		{"two search lines", "nameserver 8.8.8.8\nsearch a.example b.example\nnameserver 1.1.1.1\nsearch c.example\n",
			[]string{"8.8.8.8", "1.1.1.1"}, []string{"c.example"}},
		{"domain after search", "search a.example\ndomain d.example\n", nil, []string{"d.example"}},
		{"search after domain", "domain d.example\nsearch a.example b.example\n", nil, []string{"a.example", "b.example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, path := newController(t, &fake.Runner{})
			if err := os.WriteFile(path, []byte(tc.file), 0o644); err != nil {
				t.Fatal(err)
			}
			ns, search, err := c.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(ns, tc.ns) || !slices.Equal(search, tc.search) {
				t.Errorf("got %v / %v, want %v / %v", ns, search, tc.ns, tc.search)
			}
		})
	}
}

func TestTakeOverReplacesSymlink(t *testing.T) {
	run := &fake.Runner{Handle: func(c fake.Call) ([]byte, error) {
		switch c.Args[0] {
		case "show":
			return []byte("loaded\n"), nil
		case "is-enabled":
			return []byte("enabled\n"), nil
		}
		return nil, nil
	}}
	c, path := newController(t, run)
	record := platform.NewTakeoverLog(t.TempDir())
	c.RecordTakeover(record)
	stub := filepath.Join(t.TempDir(), "stub-resolv.conf")
	if err := os.WriteFile(stub, []byte("nameserver 127.0.0.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(stub, path); err != nil {
		t.Fatal(err)
	}

	if err := c.TakeOver(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantCalls := []string{
		"/bin/systemctl show --property=LoadState --value systemd-resolved.service",
		"/bin/systemctl is-enabled systemd-resolved.service",
		"/bin/systemctl stop systemd-resolved.service",
		"/bin/systemctl disable systemd-resolved.service",
	}
	if got := run.Lines(); !slices.Equal(got, wantCalls) {
		t.Errorf("calls = %q, want %q", got, wantCalls)
	}
	// The link as readlink gave it, and resolved, which was enabled.
	rec, err := record.Load()
	if err != nil || rec == nil || rec.ResolvConf == nil || rec.ResolvConf.Path != path || rec.ResolvConf.Target != stub ||
		rec.Unit["systemd-resolved.service"].Action != platform.UnitDisabledByTakeover {
		t.Errorf("record = %+v (%v)", rec, err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() {
		t.Errorf("%s is %s after TakeOver, want a regular file", path, info.Mode())
	}
	if got := readFile(t, path); got != "nameserver 127.0.0.53\n" {
		t.Errorf("content = %q, want the link target's copy", got)
	}
	// The file the link pointed at belongs to resolved and is left alone.
	if got := readFile(t, stub); got != "nameserver 127.0.0.53\n" {
		t.Errorf("link target changed: %q", got)
	}
}

func TestTakeOverDanglingSymlinkWithoutResolved(t *testing.T) {
	run := &fake.Runner{Handle: func(c fake.Call) ([]byte, error) {
		return []byte("not-found\n"), nil
	}}
	c, path := newController(t, run)
	if err := os.Symlink("/nowhere/stub-resolv.conf", path); err != nil {
		t.Fatal(err)
	}
	if err := c.TakeOver(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := run.Lines(); len(got) != 1 {
		t.Errorf("calls = %q, want only the lookup", got)
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		t.Errorf("%s is not a regular file after TakeOver (%v)", path, err)
	}
}

func TestTakeOverStopFailureKeepsSymlink(t *testing.T) {
	run := &fake.Runner{Handle: func(c fake.Call) ([]byte, error) {
		switch c.Args[0] {
		case "show":
			return []byte("loaded\n"), nil
		case "is-enabled":
			return []byte("enabled\n"), nil
		case "stop":
			return nil, fake.ExitError(c.Name, c.Args, 1, "Job failed")
		}
		return nil, nil
	}}
	c, path := newController(t, run)
	if err := os.Symlink("/nowhere", path); err != nil {
		t.Fatal(err)
	}
	err := c.TakeOver(context.Background())
	if err == nil {
		t.Fatal("TakeOver succeeded although resolved could not be stopped")
	}
	var cerr *platform.CmdError
	if !errors.As(err, &cerr) {
		t.Errorf("error %v does not carry the command failure", err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("symlink was replaced although TakeOver failed (%v)", err)
	}
}

func TestTakeOverLeavesRegularFileAlone(t *testing.T) {
	run := &fake.Runner{}
	c, path := newController(t, run)
	if err := c.TakeOver(context.Background()); err != nil { // no file at all
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("nameserver 9.9.9.9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := c.TakeOver(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := run.Lines(); len(got) != 0 {
		t.Errorf("calls = %q, want none", got)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func statFile(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}
