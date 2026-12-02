package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"systemcore/internal/config"
	"systemcore/internal/platform/fake"
)

// tooDeep is how a document nested too deep is refused: where, and the
// limit, and nothing of what is there.
var tooDeep = regexp.MustCompile(`line \d+: (a key has more than 32 levels|arrays and inline tables are nested more than 32 deep)$`)

func checkTooDeep(t *testing.T, what string, err error) {
	t.Helper()
	if err == nil || len(err.Error()) > 300 || !tooDeep.MatchString(err.Error()) {
		t.Errorf("%s: %.300v", what, err)
	}
}

// TestTooDeepIsRefused: two hundred thousand levels, in a service's vars and at the
// top, are an ordinary error of every way a file or payload comes in.
func TestTooDeepIsRefused(t *testing.T) {
	store, paramsPath, settingPath := newStore(t)
	params, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}
	setting, err := os.ReadFile(settingPath)
	if err != nil {
		t.Fatal(err)
	}
	const n = 200_000
	for _, vars := range []bool{false, true} {
		table := ""
		if vars {
			table = "service.snmp.vars"
		}
		for shape, doc := range fake.DeepTOML(table, n) {
			what := shape + " " + table
			err := store.Validate([]byte(doc))
			checkTooDeep(t, what+": Validate", err)
			if !errors.Is(err, config.ErrInvalid) {
				t.Errorf("%s: Validate: not ErrInvalid", what)
			}
			err = store.Import([]byte(doc), func(*config.Setting) error { t.Errorf("%s: applied", what); return nil })
			checkTooDeep(t, what+": Import", err)
			if !errors.Is(err, config.ErrInvalid) {
				t.Errorf("%s: Import: not ErrInvalid", what)
			}
			deepSetting := filepath.Join(t.TempDir(), "setting.toml")
			if err := os.WriteFile(deepSetting, []byte(doc), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err = config.New(paramsPath, deepSetting)
			checkTooDeep(t, what+": New, setting", err)
			_, err = config.Inspect(paramsPath, deepSetting)
			checkTooDeep(t, what+": Inspect, setting", err)
		}
		if vars {
			table = "default_setting." + table
		}
		for shape, doc := range fake.DeepTOML(table, n) {
			what := shape + " " + table
			deepParams := filepath.Join(t.TempDir(), "systemcore.toml")
			if err := os.WriteFile(deepParams, append(append([]byte{}, params...), "\n"+doc...), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := config.New(deepParams, filepath.Join(t.TempDir(), "setting.toml"))
			checkTooDeep(t, what+": New, params", err)
			_, err = config.LoadParams(deepParams)
			checkTooDeep(t, what+": LoadParams", err)
		}
	}
	if got, err := os.ReadFile(settingPath); err != nil || string(got) != string(setting) {
		t.Errorf("the setting file changed (%v)", err)
	}
}

// TestDepthDoesNotStopRealFiles: the shipped files and one exported setting
// are read as they are.
func TestDepthDoesNotStopRealFiles(t *testing.T) {
	store, _, _ := newStore(t)
	raw, err := store.Export()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Validate(raw); err != nil {
		t.Error(err)
	}
}

// TestBareNumberIsNotADuration: a duration without a unit is refused, with
// where it is — never taken as nanoseconds.
func TestBareNumberIsNotADuration(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	raw, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`(?m)^(timeout|min_time|time|delay|cpu_sample_interval|service_check_interval)(\s*=\s*).*$`)
	if got := len(line.FindAllIndex(raw, -1)); got != 7 {
		t.Fatalf("%d durations in the shipped params, want 7", got)
	}
	for i, at := range line.FindAllSubmatchIndex(raw, -1) {
		for _, v := range []string{"5", "+5", "1.5", "true", "-1", `"5"`, `"x"`} {
			doc := append([]byte{}, raw[:at[4]]...)
			doc = append(doc, " = "+v...)
			doc = append(doc, raw[at[1]:]...)
			path := filepath.Join(t.TempDir(), "systemcore.toml")
			if err := os.WriteFile(path, doc, 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := config.LoadParams(path)
			if err == nil || !regexp.MustCompile(`line \d+, column \d+: key "[a-z_.]+\.(timeout|min_time|time|delay|cpu_sample_interval|service_check_interval)": toml: parse duration "`).MatchString(err.Error()) {
				t.Errorf("duration %d = %s: %v", i, v, err)
			}
		}
	}
}
