package svcctl

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"systemcore/internal/config"
)

// templateService is a Service over an ad-hoc template, for render tests that
// need no params file.
func templateService(t *testing.T, tpl string, at time.Time) *Service {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "t.conf")
	if err := os.WriteFile(path, []byte(tpl), 0o644); err != nil {
		t.Fatal(err)
	}
	return &Service{
		name: "t",
		spec: config.ServiceSpec{Template: path, Config: filepath.Join(dir, "out.conf")},
		m:    &Manager{now: func() time.Time { return at }},
	}
}

func TestSentinelDiff(t *testing.T) {
	const tpl = "# v1 Update to: {{.update_time}}\nsysLocation x\nrocommunity {{.community}}\n"
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	svc := templateService(t, tpl, t0)
	r, err := svc.render(map[string]any{"community": "c1"})
	if err != nil {
		t.Fatal(err)
	}
	if want := "# v1 Update to: 2026-01-02T03:04:05.000Z\n"; !strings.HasPrefix(string(r.content), want) {
		t.Errorf("content starts %q, want %q", r.content, want)
	}

	for _, tc := range []struct {
		name string
		disk []byte
		want bool
	}{
		{"identical", r.content, true},
		{"only the time differs", []byte("# v1 Update to: 2031-12-31T23:59:59.999Z\nsysLocation x\nrocommunity c1\n"), true},
		{"time from an older format", []byte("# v1 Update to: yesterday\nsysLocation x\nrocommunity c1\n"), true},
		{"missing file", nil, false},
		{"fixed segment drifted", []byte("# v1 Update to: 2031\nsysLocation y\nrocommunity c1\n"), false},
		{"value drifted", []byte("# v1 Update to: 2031\nsysLocation x\nrocommunity c2\n"), false},
		{"line appended", append(append([]byte(nil), r.content...), "rwcommunity public\n"...), false},
		{"line prepended", append([]byte("rwcommunity public\n"), r.content...), false},
		{"line smuggled into the time", []byte("# v1 Update to: x\nrwcommunity public\nsysLocation x\nrocommunity c1\n"), false},
		{"trailing newline lost", []byte("# v1 Update to: 2031\nsysLocation x\nrocommunity c1"), false},
	} {
		if got := r.matches(tc.disk); got != tc.want {
			t.Errorf("%s: matches = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSentinelDiffWithoutVolatileVar(t *testing.T) {
	svc := templateService(t, "a {{.k}}\n", time.Now())
	r, err := svc.render(map[string]any{"k": "v"})
	if err != nil {
		t.Fatal(err)
	}
	if !r.matches([]byte("a v\n")) || r.matches([]byte("a v\n\n")) || r.matches([]byte("a w\n")) {
		t.Error("a template with no volatile var must compare exactly")
	}
}

func TestSentinelDiffSeveralVolatileValues(t *testing.T) {
	svc := templateService(t, "{{.update_time}} a\nb {{.update_time}}\n", time.Now())
	r, err := svc.render(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !r.matches([]byte("x a\nb y\n")) {
		t.Error("two gaps with different values should match")
	}
	if r.matches([]byte("x a\nc y\n")) {
		t.Error("drift between two gaps went unnoticed")
	}
}

func TestShippedNTPTemplateGuardsOptionalServers(t *testing.T) {
	raw, err := os.ReadFile("../../../template/timesyncd.conf")
	if err != nil {
		t.Fatal(err)
	}
	svc := templateService(t, string(raw), time.Now())

	// The leading space with only server2 set is harmless: systemd trims the
	// value before splitting it.
	for _, tc := range []struct {
		name string
		vars map[string]any
		ntp  string
	}{
		{"both", map[string]any{"server1": "a.example", "server2": "b.example"}, "NTP=a.example b.example"},
		{"only server1, server2 absent", map[string]any{"server1": "a.example"}, "NTP=a.example"},
		{"server2 empty string", map[string]any{"server1": "a.example", "server2": ""}, "NTP=a.example"},
		{"only server2", map[string]any{"server1": "", "server2": "b.example"}, "NTP= b.example"},
		{"both empty strings", map[string]any{"server1": "", "server2": ""}, "NTP="},
		{"neither", nil, "NTP="},
	} {
		r, err := svc.render(tc.vars)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		lines := strings.Split(string(r.content), "\n")
		var ntp []string
		for _, line := range lines {
			if strings.HasPrefix(line, "NTP=") {
				ntp = append(ntp, line)
			}
		}
		if len(ntp) != 1 || ntp[0] != tc.ntp {
			t.Errorf("%s: NTP lines %q, want just %q", tc.name, ntp, tc.ntp)
		}
		// Always there, and always an address that answers nothing: an empty
		// FallbackNTP= is replaced by the pool compiled into timesyncd, which
		// would then be used whenever NTP= is empty or unreachable.
		if !slices.Contains(lines, "FallbackNTP=127.0.0.1") {
			t.Errorf("%s: no FallbackNTP=127.0.0.1 line:\n%s", tc.name, r.content)
		}
		if strings.Contains(string(r.content), "<no value>") {
			t.Errorf("%s: rendered <no value>", tc.name)
		}
	}
}

func TestMissingKeyIsAnError(t *testing.T) {
	// The unguarded form is exactly what missingkey=error exists to catch: a
	// misspelled or unset var must not render as "server  iburst".
	svc := templateService(t, "server {{.server2}} iburst\n", time.Now())
	_, err := svc.render(map[string]any{"server1": "a"})
	if err == nil || !strings.Contains(err.Error(), "server2") {
		t.Errorf("render with a missing key = %v, want an error naming it", err)
	}
}

func TestUpdateTimeIsReserved(t *testing.T) {
	at := time.Date(2026, 10, 31, 1, 2, 3, 0, time.FixedZone("CST", 8*3600))
	svc := templateService(t, "{{.update_time}}\n", at)
	r, err := svc.render(map[string]any{"update_time": "user value"})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(r.content); got != "2026-10-30T17:02:03.000Z\n" {
		t.Errorf("update_time = %q, want the UTC render time overriding the var", got)
	}
}
