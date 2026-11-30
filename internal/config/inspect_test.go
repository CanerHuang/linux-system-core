package config_test

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"systemcore/internal/config"
)

// TestInspectWritesNothing: no setting file is seeded, and a setting that
// lacks a service is not written back; what a start would do is said.
func TestInspectWritesNothing(t *testing.T) {
	_, paramsPath, settingPath := newStore(t)
	missing := filepath.Join(t.TempDir(), "none", "setting.toml")
	in, err := config.Inspect(paramsPath, missing)
	if err != nil {
		t.Fatal(err)
	}
	if !in.SettingMissing || in.Setting == nil || in.Setting.Hostname.Hostname != in.Params.DefaultSetting.Hostname.Hostname {
		t.Errorf("missing setting: %+v", in)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("Inspect seeded the setting: %v", err)
	}

	raw, err := os.ReadFile(settingPath)
	if err != nil {
		t.Fatal(err)
	}
	var stripped []byte
	skipping := false
	for _, line := range bytes.SplitAfter(raw, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("[")) {
			skipping = bytes.HasPrefix(line, []byte("[service.snmp]")) || bytes.HasPrefix(line, []byte("[service.snmp."))
		}
		if !skipping {
			stripped = append(stripped, line...)
		}
	}
	if err := os.WriteFile(settingPath, stripped, 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(settingPath)
	time.Sleep(10 * time.Millisecond)
	in, err = config.Inspect(paramsPath, settingPath)
	if err != nil {
		t.Fatal(err)
	}
	if in.SettingMissing || !equal(in.Backfill, []string{"snmp"}) || !in.Setting.Service["snmp"].Enabled {
		t.Errorf("backfill: %+v", in)
	}
	after, _ := os.Stat(settingPath)
	if onDisk, _ := os.ReadFile(settingPath); !bytes.Equal(onDisk, stripped) || !after.ModTime().Equal(before.ModTime()) {
		t.Error("Inspect wrote the setting back")
	}
}

// TestInspectKeepsTheParamsOfABadSetting: a setting with problems still
// gives the params, for the host checks that need only them.
func TestInspectKeepsTheParamsOfABadSetting(t *testing.T) {
	_, paramsPath, settingPath := newStore(t)
	if err := os.WriteFile(settingPath, []byte("[hostname]\nhostname = \"bad_host!\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	in, err := config.Inspect(paramsPath, settingPath)
	if in == nil || in.Params == nil || in.Setting != nil || err == nil || !strings.Contains(err.Error(), "bad_host!") {
		t.Errorf("inspection %+v, err %v", in, err)
	}
	// A params file with problems gives nothing.
	if in, err := config.Inspect(filepath.Join(t.TempDir(), "none.toml"), settingPath); in != nil || err == nil {
		t.Errorf("no params file: %+v %v", in, err)
	}
}

var stateDirLineRE = regexp.MustCompile(`(?m)^state_dir[ \t]*=.*$`)

// TestStateDir: left out, it is the default; given, it must be absolute.
func TestStateDir(t *testing.T) {
	store, paramsPath, _ := newStore(t)
	if got := store.Params().Paths.StateDir; got != "/var/lib/systemcore" {
		t.Errorf("shipped state_dir = %q", got)
	}
	raw, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ line, want, problem string }{
		{"", config.DefaultStateDir, ""},
		{`state_dir = "/srv/sc-state"`, "/srv/sc-state", ""},
		{`state_dir = "state"`, "", `paths.state_dir "state" must be an absolute path`},
	} {
		if !stateDirLineRE.Match(raw) {
			t.Fatal("the shipped params file has no state_dir line")
		}
		edited := stateDirLineRE.ReplaceAllString(string(raw), tc.line)
		path := filepath.Join(t.TempDir(), "systemcore.toml")
		if err := os.WriteFile(path, []byte(edited), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := config.LoadParams(path)
		switch {
		case tc.problem != "":
			if err == nil || !strings.Contains(err.Error(), tc.problem) {
				t.Errorf("%q: err = %v", tc.line, err)
			}
		case err != nil:
			t.Errorf("%q: %v", tc.line, err)
		case p.Paths.StateDir != tc.want:
			t.Errorf("%q: state_dir = %q, want %q", tc.line, p.Paths.StateDir, tc.want)
		}
	}
}
