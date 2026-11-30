package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
	"systemcore/internal/subsys/dnsctl"
)

// fakeUnits answers systemctl from load / enabled states by unit, and
// changes them on mask, unmask, enable and disable. A unit it has no entry
// for is not installed. failEnable makes every enable fail.
type fakeUnits struct {
	load, enabled map[string]string
	failEnable    bool
}

func (u *fakeUnits) runner() *fake.Runner {
	return &fake.Runner{Handle: func(c fake.Call) ([]byte, error) {
		unit := c.Args[len(c.Args)-1]
		switch c.Args[0] {
		case "show":
			if l, ok := u.load[unit]; ok {
				return []byte(l + "\n"), nil
			}
			return []byte("not-found\n"), nil
		case "is-enabled":
			return []byte(u.enabled[unit] + "\n"), nil
		case "is-active":
			return []byte("inactive\n"), fake.ExitError(c.Name, c.Args, 3, "")
		case "list-unit-files":
			var out []string
			for name, l := range u.load {
				if l == "masked" && strings.HasPrefix(name, "ifup@") {
					out = append(out, name+" masked enabled")
				}
			}
			if len(out) == 0 {
				return nil, fake.ExitError(c.Name, c.Args, 1, "")
			}
			slices.Sort(out)
			return []byte(strings.Join(out, "\n")), nil
		case "unmask":
			u.load[unit] = "loaded"
		case "enable":
			if u.failEnable {
				return nil, fake.ExitError(c.Name, c.Args, 1, "Failed to enable unit")
			}
			u.enabled[unit] = "enabled"
		}
		return nil, nil
	}}
}

type releaseHost struct {
	p          *config.Params
	resolvConf string
	record     *platform.TakeoverLog
}

// newReleaseHost loads the shipped params with resolv_conf and state_dir in
// a temporary directory.
func newReleaseHost(t *testing.T) releaseHost {
	t.Helper()
	dir := t.TempDir()
	resolvConf := filepath.Join(dir, "etc", "resolv.conf")
	if err := os.MkdirAll(filepath.Dir(resolvConf), 0o755); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(dir, "state")
	path := checkParams(t, func(s string) string {
		s = regexp.MustCompile(`(?m)^resolv_conf\s*=.*$`).ReplaceAllString(s, `resolv_conf = "`+resolvConf+`"`)
		return regexp.MustCompile(`(?m)^state_dir\s*=.*$`).ReplaceAllString(s, `state_dir = "`+stateDir+`"`)
	})
	t.Chdir("../..")
	p, err := config.LoadParams(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.Paths.StateDir != stateDir || p.Paths.ResolvConf != resolvConf {
		t.Fatalf("paths = %+v", p.Paths)
	}
	return releaseHost{p: p, resolvConf: resolvConf, record: platform.NewTakeoverLog(stateDir)}
}

func (h releaseHost) run(t *testing.T, u *fakeUnits) ([]string, int, *fake.Runner) {
	t.Helper()
	run := u.runner()
	sc := platform.Systemctl{Path: "/bin/systemctl", Run: run}
	var out bytes.Buffer
	code := release(context.Background(), h.p, sc, dnsctl.New(h.p, sc), t.TempDir(), &out)
	return strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n"), code, run
}

func prefixed(lines []string, prefix string) []string {
	var out []string
	for _, l := range lines {
		if strings.HasPrefix(l, prefix) {
			out = append(out, l)
		}
	}
	return out
}

// TestReleaseGivesBackTheRecord: an ifupdown host and a resolv.conf that was
// a link — the record's units are given back and said to be systemCore's,
// the link goes back, the record goes, and the last line asks for a reboot.
func TestReleaseGivesBackTheRecord(t *testing.T) {
	h := newReleaseHost(t)
	target := filepath.Join(filepath.Dir(h.resolvConf), "resolv.conf.upstream")
	for path, body := range map[string]string{h.resolvConf: "nameserver 9.9.9.9\n", target: "nameserver 10.0.0.53\n"} {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []func() error{
		func() error { return h.record.Unit("networking.service", platform.UnitDisabledByTakeover) },
		func() error { return h.record.Unit("ifup@lo.service", platform.UnitMasked) },
		func() error { return h.record.Unit("systemd-resolved.service", platform.UnitDisabledByTakeover) },
		func() error { return h.record.Unit("wicked.service", platform.UnitDisabledByTakeover) },
		func() error { return h.record.ResolvConf(h.resolvConf, "resolv.conf.upstream") },
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	u := &fakeUnits{
		load: map[string]string{"networking.service": "loaded", "ifup@lo.service": "masked", "systemd-resolved.service": "loaded",
			"systemd-networkd.service": "masked"},
		enabled: map[string]string{"networking.service": "disabled", "systemd-resolved.service": "disabled"},
	}
	lines, code, _ := h.run(t, u)
	all := strings.Join(lines, "\n")
	if code != 0 || lines[0] != "record "+h.record.Path() {
		t.Fatalf("exit %d:\n%s", code, all)
	}
	for _, want := range []string{
		"enabled networking.service: systemcore disabled it at ",
		"unmasked systemd-networkd.service: [network.takeover] networkd masks it, and there is no record of who masked it",
		"unmasked ifup@lo.service: systemcore masked it at ",
		"linked " + h.resolvConf + " to resolv.conf.upstream again",
		"enabled systemd-resolved.service: systemcore disabled it at ",
		"left wicked.service: systemcore disabled it at ",
		"removed " + h.record.Path(),
	} {
		if !strings.Contains(all, want) {
			t.Errorf("lacks %q in:\n%s", want, all)
		}
	}
	if !strings.HasPrefix(lines[len(lines)-1], "reboot to hand the network back") {
		t.Errorf("last line %q", lines[len(lines)-1])
	}
	if rec, err := h.record.Load(); rec != nil || err != nil {
		t.Errorf("record still there: %v %v", rec, err)
	}
	if link, err := os.Readlink(h.resolvConf); err != nil || link != "resolv.conf.upstream" {
		t.Errorf("resolv.conf: %q %v", link, err)
	}
}

// TestReleaseWithNoRecord: said so, mask entries' masked units unmasked,
// and nothing to remove.
func TestReleaseWithNoRecord(t *testing.T) {
	h := newReleaseHost(t)
	u := &fakeUnits{
		load:    map[string]string{"ifup@lo.service": "masked", "networking.service": "loaded"},
		enabled: map[string]string{"networking.service": "disabled"},
	}
	lines, code, _ := h.run(t, u)
	if code != 0 || !strings.HasPrefix(lines[0], "record none: "+h.record.Path()+" is not there") ||
		len(prefixed(lines, "unmasked ifup@lo.service: [network.takeover] ifupdown-hotplug masks it, and there is no record")) != 1 ||
		len(prefixed(lines, "check networking.service: ")) != 1 || len(prefixed(lines, "removed ")) != 0 {
		t.Errorf("exit %d:\n%s", code, strings.Join(lines, "\n"))
	}
}

// TestReleaseKeepsTheRecordOnFailure: what could not be done fails the run,
// and the record stays for the next one.
func TestReleaseKeepsTheRecordOnFailure(t *testing.T) {
	h := newReleaseHost(t)
	if err := h.record.Unit("networking.service", platform.UnitDisabledByTakeover); err != nil {
		t.Fatal(err)
	}
	u := &fakeUnits{load: map[string]string{"networking.service": "loaded"},
		enabled: map[string]string{"networking.service": "disabled"}, failEnable: true}
	lines, code, _ := h.run(t, u)
	if code != 1 || len(prefixed(lines, "failed enable networking.service")) != 1 ||
		lines[len(lines)-1] != "the record stays: run systemcore -release again once what failed is fixed" {
		t.Errorf("exit %d:\n%s", code, strings.Join(lines, "\n"))
	}
	if rec, _ := h.record.Load(); rec == nil {
		t.Error("the record went")
	}
}

// TestReleaseOfABrokenRecord changes nothing.
func TestReleaseOfABrokenRecord(t *testing.T) {
	h := newReleaseHost(t)
	if err := os.MkdirAll(filepath.Dir(h.record.Path()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.record.Path(), []byte("[unit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lines, code, run := h.run(t, &fakeUnits{load: map[string]string{"ifup@lo.service": "masked"}})
	if code != 1 || len(run.Lines()) != 0 || !strings.HasPrefix(lines[len(lines)-1], "nothing was changed") {
		t.Errorf("exit %d, calls %q:\n%s", code, run.Lines(), strings.Join(lines, "\n"))
	}
}

// TestDaemonsRunning: another systemcore running a daemon is found by its
// command line; a -check, systemcorectl and this process are not.
func TestDaemonsRunning(t *testing.T) {
	proc := t.TempDir()
	for pid, cmdline := range map[string]string{
		"100":                     "/opt/systemcore/running/daemon/systemcore/systemcore\x00--config\x00conf/systemcore.toml\x00",
		"101":                     "/opt/x/systemcore\x00-check\x00",
		"102":                     "/usr/local/bin/systemcorectl\x00status\x00",
		"103":                     "",
		"self":                    "systemcore\x00",
		strconv.Itoa(os.Getpid()): "systemcore\x00",
	} {
		if err := os.MkdirAll(filepath.Join(proc, pid), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(proc, pid, "cmdline"), []byte(cmdline), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := daemonsRunning(proc); !slices.Equal(got, []int{100}) {
		t.Errorf("daemons = %v", got)
	}
}

// TestReleaseFlag: -release through main, with a params file that does not
// load: nothing is changed, and the status is 1.
func TestReleaseFlag(t *testing.T) {
	out, code := runMain(t, "-release -config "+filepath.Join(t.TempDir(), "none.toml"))
	if code != 1 || !strings.Contains(out, "nothing was changed: -release needs the params file") || strings.Contains(out, "systemcore starting") {
		t.Errorf("exit %d:\n%s", code, out)
	}
}
