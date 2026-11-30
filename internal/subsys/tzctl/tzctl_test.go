package tzctl

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"systemcore/internal/config"
)

type env struct {
	c                                 *Controller
	zoneinfo, timezoneFile, localtime string
}

// newEnv lays out a zoneinfo tree with two zones, an empty /etc, and a
// controller over them.
func newEnv(t *testing.T) env {
	t.Helper()
	root := t.TempDir()
	e := env{
		zoneinfo:     filepath.Join(root, "zoneinfo"),
		timezoneFile: filepath.Join(root, "etc", "timezone"),
		localtime:    filepath.Join(root, "etc", "localtime"),
	}
	for _, zone := range []string{"Asia/Taipei", "Etc/UTC"} {
		path := filepath.Join(e.zoneinfo, zone)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("TZif"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(e.timezoneFile), 0o755); err != nil {
		t.Fatal(err)
	}
	e.c = New(&config.Params{Paths: config.PathsParams{
		ZoneinfoDir:   e.zoneinfo,
		TimezoneFile:  e.timezoneFile,
		LocaltimeFile: e.localtime,
	}})
	return e
}

func tzSetting(tz string) *config.Setting {
	return &config.Setting{Timezone: config.SettingTimezone{Timezone: tz}}
}

func (e env) check(t *testing.T, tz string) {
	t.Helper()
	data, err := os.ReadFile(e.timezoneFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != tz+"\n" {
		t.Errorf("timezone file = %q, want %q", data, tz+"\n")
	}
	target, err := os.Readlink(e.localtime)
	if err != nil {
		t.Fatalf("localtime is not a symlink: %v", err)
	}
	if want := filepath.Join(e.zoneinfo, tz); target != want {
		t.Errorf("localtime -> %s, want %s", target, want)
	}
}

func TestApplyReplacesWhateverIsThere(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(e env) error
	}{
		{"nothing", func(env) error { return nil }},
		{"a symlink to another zone", func(e env) error {
			return os.Symlink(filepath.Join(e.zoneinfo, "Etc/UTC"), e.localtime)
		}},
		{"a copied zone file", func(e env) error {
			return os.WriteFile(e.localtime, []byte("TZif"), 0o644)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			if err := tc.setup(e); err != nil {
				t.Fatal(err)
			}
			if err := e.c.Apply(context.Background(), tzSetting("Asia/Taipei")); err != nil {
				t.Fatal(err)
			}
			e.check(t, "Asia/Taipei")
			// No temporary link may be left behind.
			entries, err := os.ReadDir(filepath.Dir(e.localtime))
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 2 {
				t.Errorf("etc holds %d entries, want timezone and localtime only: %v", len(entries), entries)
			}
		})
	}
}

func TestApplyRefusesUnknownZone(t *testing.T) {
	e := newEnv(t)
	if err := e.c.Apply(context.Background(), tzSetting("Mars/Olympus")); err == nil {
		t.Fatal("Apply accepted a zone that is not under zoneinfo_dir")
	}
	if _, err := os.Lstat(e.localtime); !os.IsNotExist(err) {
		t.Errorf("localtime was created for an unknown zone (%v)", err)
	}
	if _, err := os.Lstat(e.timezoneFile); !os.IsNotExist(err) {
		t.Errorf("timezone file was written for an unknown zone (%v)", err)
	}
}

func TestReconcile(t *testing.T) {
	for _, tc := range []struct {
		name     string
		tzFile   string
		link     func(e env) string // "" = regular file instead of a link
		rewrites bool
	}{
		{"in sync", "Asia/Taipei\n", func(e env) string { return filepath.Join(e.zoneinfo, "Asia/Taipei") }, false},
		{"relative link to the same zone", "Asia/Taipei\n", func(e env) string { return "../zoneinfo/Asia/Taipei" }, false},
		{"timezone file names another zone", "Etc/UTC\n", func(e env) string { return filepath.Join(e.zoneinfo, "Asia/Taipei") }, true},
		{"link points at another zone", "Asia/Taipei\n", func(e env) string { return filepath.Join(e.zoneinfo, "Etc/UTC") }, true},
		{"localtime is a copied file", "Asia/Taipei\n", func(env) string { return "" }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			if err := os.WriteFile(e.timezoneFile, []byte(tc.tzFile), 0o644); err != nil {
				t.Fatal(err)
			}
			if target := tc.link(e); target != "" {
				if err := os.Symlink(target, e.localtime); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(e.localtime, []byte("TZif"), 0o644); err != nil {
				t.Fatal(err)
			}
			before := lstat(t, e.timezoneFile, e.localtime)

			if err := e.c.Reconcile(context.Background(), tzSetting("Asia/Taipei")); err != nil {
				t.Fatal(err)
			}
			after := lstat(t, e.timezoneFile, e.localtime)
			for i := range before {
				if same := os.SameFile(before[i], after[i]); same == tc.rewrites {
					t.Errorf("%s rewritten = %v, want %v", after[i].Name(), !same, tc.rewrites)
				}
			}
			if tc.rewrites {
				e.check(t, "Asia/Taipei")
			}
		})
	}
}

// lstat identifies each file by inode without following links, so a test
// can tell an untouched symlink from one replaced by an identical one.
func lstat(t *testing.T, paths ...string) []os.FileInfo {
	t.Helper()
	out := make([]os.FileInfo, len(paths))
	for i, p := range paths {
		info, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = info
	}
	return out
}
