// Package script tests install.sh, update.sh and uninstall.sh. Each test
// runs them on a release staged in a temporary directory, with systemctl,
// journalctl, logrotate and systemcorectl replaced by fakes that record what
// they are asked and keep the unit's state in files, and with every path
// outside the installation moved into the same directory. Nothing on the
// host is touched: the params file points systemctl, resolv_conf and
// state_dir there too, so the real systemcore's -check and -release, which
// some tests run, only read the host.
package script

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// realBinary is systemcore built for the tests, as version v0.2.0.
var realBinary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "script-test-")
	if err != nil {
		panic(err)
	}
	realBinary = filepath.Join(dir, "systemcore")
	build := exec.Command("go", "build", "-o", realBinary,
		"-ldflags", "-X systemcore/pkg/version.Version=v0.2.0 -X systemcore/pkg/version.Commit=abc1234 -X systemcore/pkg/version.Date=261129",
		"../cmd/systemcore")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// lab is one test's host: root holds everything.
type lab struct {
	t                                     *testing.T
	root, fakebin, state, prefix, unitDir string
	env                                   []string
}

const fakeSystemctl = `#!/usr/bin/env bash
# The fake systemctl: the unit's state is in $FAKE_STATE.
echo "$*" >>"$FAKE_STATE/calls"
if [ "$1" = --no-block ]; then shift; fi
unit="${*: -1}"
case "$1" in
    is-active)
        if [ -f "$FAKE_STATE/active" ]; then [ "$2" = --quiet ] || echo active; exit 0; fi
        [ "$2" = --quiet ] || echo inactive
        exit 3 ;;
    show)
        case "$*" in
            *NRestarts*)
                # Each look is one more restart, once the daemon has begun to
                # exit.
                if [ -f "$FAKE_STATE/exits" ]; then
                    n=$(($(cat "$FAKE_STATE/nrestarts" 2>/dev/null || echo 0) + 1))
                    echo "$n" >"$FAKE_STATE/nrestarts"
                    echo "$n"
                else
                    echo 0
                fi ;;
            *MainPID*) if [ -f "$FAKE_STATE/active" ]; then cat "$FAKE_STATE/active"; else echo 0; fi ;;
            *LoadState*) cat "$FAKE_STATE/load/$unit" 2>/dev/null || echo not-found ;;
        esac ;;
    start | restart)
        if [ -f "$FAKE_STATE/no-job" ]; then echo "Job for systemcore.service failed" >&2; exit 1; fi
        rm -f "$FAKE_STATE/active"
        v="$("$FAKE_DAEMON_DIR/systemcore" -version | awk '/^version:/ { print $2 }')"
        mkdir -p "$(dirname "$FAKE_LOG")"
        echo "2026-11-29T00:00:00.000Z INF systemcore starting version=$v" >>"$FAKE_LOG"
        if grep -qxF "$v" "$FAKE_STATE/bad-version" 2>/dev/null; then
            echo "2026-11-29T00:00:00.001Z FTL network takeover error=\"it broke\"" >>"$FAKE_LOG"
            if [ -f "$FAKE_SETTING" ]; then echo "# written by $v" >>"$FAKE_SETTING"; fi
            exit 0
        fi
        echo "2026-11-29T00:00:00.002Z WRN netctl: taking over network management from a conflicting unit unit=networking.service" >>"$FAKE_LOG"
        echo "2026-11-29T00:00:00.003Z INF daemon: startup converge done" >>"$FAKE_LOG"
        rm -f "$FAKE_STATE/exits" "$FAKE_STATE/nrestarts"
        echo 4242 >"$FAKE_STATE/active" ;;
    stop) rm -f "$FAKE_STATE/active" ;;
    disable) if [ "$2" = --now ]; then rm -f "$FAKE_STATE/active"; fi ;;
    enable) if [ "$2" = --now ]; then echo 4243 >"$FAKE_STATE/active"; fi ;;
    is-enabled)
        state="$(cat "$FAKE_STATE/enabled/$unit" 2>/dev/null || echo disabled)"
        echo "$state"
        [ "$state" = enabled ] ;;
    unmask) echo loaded >"$FAKE_STATE/load/$unit" ;;
    list-unit-files)
        prefix="${unit%%\**}"
        found=1
        for f in "$FAKE_STATE"/load/"$prefix"*; do
            [ -f "$f" ] && [ "$(cat "$f")" = masked ] || continue
            echo "$(basename "$f") masked enabled"
            found=0
        done
        exit "$found" ;;
esac
exit 0
`

const fakeCtl = `#!/usr/bin/env bash
echo "$*" >>"$FAKE_STATE/ctl"
printf '{\n  "converge": "%s",\n  "state": {}\n}\n' "$(cat "$FAKE_STATE/converge" 2>/dev/null || echo SERVING)"
`

// fakeDaemon is a systemcore that says it is version %[1]s, answers -check
// with $FAKE_STATE/check-%[1]s.out (exit status in .rc, default: the
// summary and 0), and -release with release.out / release.rc.
const fakeDaemon = `#!/usr/bin/env bash
case " $* " in
    *" -version "*) printf 'version: %[1]s\ncommit:  abc1234\ndate:    261129\n' ;;
    *" -check "*)
        echo "%[1]s $*" >>"$FAKE_STATE/checks"
        if [ -f "$FAKE_STATE/check-%[1]s.out" ]; then cat "$FAKE_STATE/check-%[1]s.out"; else printf '%%s\n' "$FAKE_SUMMARY"; fi
        if [ -f "$FAKE_STATE/check-%[1]s.only-prev" ] && [[ " $* " != *"/.prev/systemcore.toml "* ]]; then exit 1; fi
        exit "$(cat "$FAKE_STATE/check-%[1]s.rc" 2>/dev/null || echo 0)" ;;
    *" -release "*)
        echo "$*" >>"$FAKE_STATE/releases"
        cat "$FAKE_STATE/release.out" 2>/dev/null
        exit "$(cat "$FAKE_STATE/release.rc" 2>/dev/null || echo 0)" ;;
esac
`

// summary is what a fake -check prints when told nothing else: the
// session lines say the connection keeps.
const summary = `version v0.1.0-abc1234-261129
config x
setting y missing
takeover networking.service disable
interface mgmt lo enabled physical
address mgmt lo 192.168.1.150/24
route 0.0.0.0/0 192.168.1.1 mgmt 0
session local 192.168.1.150 lo kept
session peer 10.0.0.9 routed
ok`

func newLab(t *testing.T) *lab {
	t.Helper()
	root := t.TempDir()
	l := &lab{t: t, root: root, fakebin: filepath.Join(root, "fakebin"), state: filepath.Join(root, "state"),
		prefix: filepath.Join(root, "opt", "sc"), unitDir: filepath.Join(root, "etc", "systemd", "system")}
	for _, d := range []string{l.fakebin, filepath.Join(l.state, "load"), filepath.Join(l.state, "enabled"),
		filepath.Join(root, "etc"), filepath.Join(root, "zoneinfo", "Asia")} {
		must(t, os.MkdirAll(d, 0o755))
	}
	must(t, os.WriteFile(filepath.Join(root, "zoneinfo", "Asia", "Taipei"), []byte("TZif"), 0o644))
	must(t, os.WriteFile(filepath.Join(root, "etc", "resolv.conf"), []byte("nameserver 9.9.9.9\n"), 0o644))
	write(t, filepath.Join(l.fakebin, "systemctl"), fakeSystemctl, 0o755)
	write(t, filepath.Join(l.fakebin, "journalctl"), "#!/bin/sh\necho 'fake journal'\n", 0o755)
	write(t, filepath.Join(l.fakebin, "logrotate"), "#!/bin/sh\nexit 0\n", 0o755)
	daemonDir := filepath.Join(l.prefix, "running", "daemon", "systemcore")
	l.env = append(withoutSSH(os.Environ()),
		"PATH="+l.fakebin+":/usr/sbin:/usr/bin:/sbin:/bin",
		"FAKE_STATE="+l.state,
		"FAKE_DAEMON_DIR="+daemonDir,
		"FAKE_LOG="+filepath.Join(l.prefix, "running", "log", "systemcore.log"),
		"FAKE_SETTING="+filepath.Join(l.prefix, "running", "config", "systemcore-setting.toml"),
		"FAKE_SUMMARY="+summary,
		"SYSTEMCORE_UNIT_DIR="+l.unitDir,
		"SYSTEMCORE_BIN_DIR="+filepath.Join(root, "usr", "local", "bin"),
		"SYSTEMCORE_LOGROTATE_DIR="+filepath.Join(root, "etc", "logrotate.d"),
		"SYSTEMCORE_BACKUP_ROOT="+filepath.Join(root, "backup"),
		"SYSTEMCORE_HEALTH_WAIT=4",
		"SYSTEMCORE_HEALTH_STEADY=1",
	)
	return l
}

func withoutSSH(env []string) []string {
	return slices.DeleteFunc(env, func(e string) bool { return strings.HasPrefix(e, "SSH_CONNECTION=") })
}

// params is the shipped params file for the lab: the NIC is lo, the
// firewall tools /bin/true, and systemctl, resolv_conf, state_dir and the
// files systemcore owns are the lab's.
func (l *lab) params() string {
	raw, err := os.ReadFile("../conf/systemcore.toml")
	must(l.t, err)
	s := strings.Replace(string(raw), "[network.physical.mgmt]\ndevice  = \"eth0\"", "[network.physical.mgmt]\ndevice  = \"lo\"", 1)
	set := func(key, value string) {
		re := regexp.MustCompile(`(?m)^` + key + `\s*=.*$`)
		if !re.MatchString(s) {
			l.t.Fatalf("no %s in the params file", key)
		}
		s = re.ReplaceAllString(s, key+` = "`+value+`"`)
	}
	for _, k := range []string{"iptables", "iptables_restore", "ip6tables", "ip6tables_restore"} {
		set(k, "/bin/true")
	}
	set("systemctl", filepath.Join(l.fakebin, "systemctl"))
	set("zoneinfo_dir", filepath.Join(l.root, "zoneinfo"))
	set("state_dir", filepath.Join(l.root, "var", "lib", "systemcore"))
	for _, k := range []string{"resolv_conf", "hostname_file", "hosts_file", "timezone_file", "localtime_file"} {
		set(k, filepath.Join(l.root, "etc", k))
	}
	set("resolv_conf", filepath.Join(l.root, "etc", "resolv.conf"))
	return s
}

// release stages a release of version in root/<dir>: the scripts and the
// repository's files, with the real systemcore when real is set, else a
// fake one of that version.
func (l *lab) release(dir, version string, real bool) string {
	rel := filepath.Join(l.root, dir, "systemcore")
	must(l.t, os.MkdirAll(filepath.Join(rel, "lib"), 0o755))
	must(l.t, os.MkdirAll(filepath.Join(rel, "conf"), 0o755))
	for _, f := range []string{"install.sh", "update.sh", "uninstall.sh"} {
		copyFile(l.t, f, filepath.Join(rel, f), 0o755)
	}
	copyFile(l.t, "lib/common.sh", filepath.Join(rel, "lib", "common.sh"), 0o644)
	copyFile(l.t, "../systemd/systemcore.service", filepath.Join(rel, "systemcore.service"), 0o644)
	copyFile(l.t, "../logrotate/systemcore", filepath.Join(rel, "systemcore.logrotate"), 0o644)
	cp := exec.Command("cp", "-R", "../template", filepath.Join(rel, "template"))
	if out, err := cp.CombinedOutput(); err != nil {
		l.t.Fatalf("%v: %s", err, out)
	}
	write(l.t, filepath.Join(rel, "conf", "systemcore.toml.example"), l.params(), 0o644)
	if real {
		copyFile(l.t, realBinary, filepath.Join(rel, "systemcore"), 0o755)
	} else {
		write(l.t, filepath.Join(rel, "systemcore"), fmt.Sprintf(fakeDaemon, version), 0o755)
	}
	write(l.t, filepath.Join(rel, "systemcorectl"), fakeCtl, 0o755)
	return rel
}

// run runs script of release rel with args, and env added; it returns the
// output and the exit status.
func (l *lab) run(rel, script string, env []string, args ...string) (string, int) {
	l.t.Helper()
	cmd := exec.Command(filepath.Join(rel, script), append([]string{"--prefix", l.prefix}, args...)...)
	cmd.Env = append(append([]string(nil), l.env...), env...)
	cmd.Dir = l.root
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		l.t.Fatal(err)
	}
	return string(out), code
}

func (l *lab) calls() []string { return lines(l.t, filepath.Join(l.state, "calls")) }

func (l *lab) daemonDir() string { return filepath.Join(l.prefix, "running", "daemon", "systemcore") }

// version is what the installed systemcore says it is.
func (l *lab) version() string {
	out, err := exec.Command(filepath.Join(l.daemonDir(), "systemcore"), "-version").Output()
	must(l.t, err)
	return strings.Fields(string(out))[1]
}

func (l *lab) set(name, content string) {
	write(l.t, filepath.Join(l.state, name), content, 0o644)
}

func lines(t *testing.T, path string) []string {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	must(t, err)
	return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Dir(path), 0o755))
	must(t, os.WriteFile(path, []byte(content), mode))
	must(t, os.Chmod(path, mode))
}

func copyFile(t *testing.T, from, to string, mode os.FileMode) {
	t.Helper()
	raw, err := os.ReadFile(from)
	must(t, err)
	write(t, to, string(raw), mode)
}

func exists(path string) bool { _, err := os.Lstat(path); return err == nil }

func contains(t *testing.T, out string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("lacks %q in:\n%s", w, out)
		}
	}
}

// TestScriptsPassShellcheck: bash -n always; shellcheck, with the
// repository's .shellcheckrc, when the host has it.
func TestScriptsPassShellcheck(t *testing.T) {
	files := []string{"install.sh", "update.sh", "uninstall.sh", "lib/common.sh"}
	for _, f := range files {
		if out, err := exec.Command("bash", "-n", f).CombinedOutput(); err != nil {
			t.Errorf("bash -n %s: %v\n%s", f, err, out)
		}
	}
	if _, err := exec.LookPath("shellcheck"); err != nil {
		t.Skip("no shellcheck on this host")
	}
	if out, err := exec.Command("shellcheck", files...).CombinedOutput(); err != nil {
		t.Errorf("shellcheck: %v\n%s", err, out)
	}
}

// TestInstall: the real systemcore, a --prefix of its own, no setting and
// no SSH connection — installed, enabled, started, up, and said so.
func TestInstall(t *testing.T) {
	l := newLab(t)
	rel := l.release("r2", "", true)
	out, code := l.run(rel, "install.sh", nil, "--yes")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if testing.Verbose() {
		t.Log("\n" + out)
	}
	contains(t, out, "[1/8] Check this host", "[8/8] Done",
		"      | interface mgmt lo enabled physical", "      | ok",
		"cannot tell which address you are connected through",
		"running (pid 4242", "converged: yes", "installed v0.2.0 (abc1234, 261129) in "+l.prefix,
		"| 2026-11-29T00:00:00.002Z WRN netctl: taking over")
	unit, err := os.ReadFile(filepath.Join(l.unitDir, "systemcore.service"))
	must(t, err)
	if strings.Contains(string(unit), "/opt/systemcore") || !strings.Contains(string(unit), "ExecStart="+l.daemonDir()+"/systemcore") ||
		!strings.Contains(string(unit), "StandardOutput=append:"+l.prefix+"/running/log/systemcore.log") {
		t.Errorf("unit:\n%s", unit)
	}
	rotate, err := os.ReadFile(filepath.Join(l.root, "etc", "logrotate.d", "systemcore"))
	if err != nil || !strings.Contains(string(rotate), l.prefix+"/running/log/systemcore.log {") || !strings.Contains(string(rotate), "copytruncate") {
		t.Errorf("logrotate: %v\n%s", err, rotate)
	}
	if link, err := os.Readlink(filepath.Join(l.root, "usr", "local", "bin", "systemcorectl")); err != nil || link != l.daemonDir()+"/systemcorectl" {
		t.Errorf("systemcorectl link: %q %v", link, err)
	}
	for _, f := range []string{"systemcore", "systemcorectl", "conf/systemcore.toml", "conf/systemcore.toml.example", "template/snmpd.conf"} {
		if !exists(filepath.Join(l.daemonDir(), f)) {
			t.Errorf("no %s", f)
		}
	}
	// -check wrote no setting; the start would.
	if exists(filepath.Join(l.prefix, "running", "config", "systemcore-setting.toml")) {
		t.Error("a setting was written")
	}
	calls := l.calls()
	for _, want := range []string{"daemon-reload", "enable systemcore.service", "--no-block start systemcore.service"} {
		if !slices.Contains(calls, want) {
			t.Errorf("no %q in %q", want, calls)
		}
	}

	// Installed: left alone.
	out, code = l.run(rel, "install.sh", nil, "--yes")
	if code != 1 || !strings.Contains(out, "already installed") {
		t.Errorf("again: exit %d:\n%s", code, out)
	}
}

// TestInstallAsks: without a terminal and without --yes it stops before the
// unit is installed.
func TestInstallAsks(t *testing.T) {
	l := newLab(t)
	rel := l.release("r1", "v0.1.0", false)
	out, code := l.run(rel, "install.sh", nil)
	if code != 1 || !strings.Contains(out, "there is no terminal to answer on") || exists(filepath.Join(l.unitDir, "systemcore.service")) {
		t.Errorf("exit %d:\n%s", code, out)
	}
	// And carries on the next time.
	out, code = l.run(rel, "install.sh", nil, "--yes", "--no-start")
	if code != 0 || !strings.Contains(out, "carrying on an install that stopped part way") || !strings.Contains(out, "--no-start: it starts at the next boot") ||
		slices.Contains(l.calls(), "--no-block start systemcore.service") {
		t.Errorf("again: exit %d:\n%s", code, out)
	}
}

// TestInstallConnection: what the check says of the SSH connection.
func TestInstallConnection(t *testing.T) {
	ssh := "SSH_CONNECTION=10.0.0.9 50022 192.168.1.150 22"
	for _, tc := range []struct {
		name, local, peer string
		args              []string
		code              int
		wants             []string
	}{
		{"kept", "192.168.1.150 lo kept", "10.0.0.9 routed", nil, 0,
			[]string{"you are connected to 192.168.1.150 on lo, which stays", "you are connected from 10.0.0.9, which a route that stays leads to"}},
		{"unmanaged", "192.168.1.150 eth9 unmanaged", "10.0.0.9 unmanaged", nil, 0,
			[]string{"systemcore does not manage: it leaves the address as it is", "through a device systemcore does not manage"}},
		{"removed", "192.168.1.150 lo removed", "10.0.0.9 onlink", nil, 1,
			[]string{"systemcore removes it when it starts", "would cut the connection this runs over", "--allow-disconnect"}},
		{"unrouted", "192.168.1.150 lo kept", "10.0.0.9 unrouted", nil, 1,
			[]string{"after the start no route leads back to it"}},
		{"allowed", "192.168.1.150 lo removed", "10.0.0.9 unrouted", []string{"--allow-disconnect"}, 0,
			[]string{"--allow-disconnect: going on"}},
		{"unknown", "192.168.1.150 - unknown", "10.0.0.9 unknown", nil, 0,
			[]string{"cannot tell what the start does to 192.168.1.150", "cannot tell whether a route leads back to 10.0.0.9"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t)
			rel := l.release("r1", "v0.1.0", false)
			l.set("check-v0.1.0.out", strings.Replace(strings.Replace(summary,
				"session local 192.168.1.150 lo kept", "session local "+tc.local, 1),
				"session peer 10.0.0.9 routed", "session peer "+tc.peer, 1)+"\n")
			out, code := l.run(rel, "install.sh", []string{ssh}, append([]string{"--yes"}, tc.args...)...)
			if code != tc.code {
				t.Errorf("exit %d:\n%s", code, out)
			}
			contains(t, out, tc.wants...)
			if checks := lines(t, filepath.Join(l.state, "checks")); len(checks) != 1 || !strings.HasSuffix(checks[0], "-ssh-connection 10.0.0.9 50022 192.168.1.150 22") {
				t.Errorf("checks = %q", checks)
			}
			if installed := exists(filepath.Join(l.unitDir, "systemcore.service")); installed != (tc.code == 0) {
				t.Errorf("unit installed: %v", installed)
			}
		})
	}
	// Without a terminal, what could not be checked is in the question.
	l := newLab(t)
	rel := l.release("r1", "v0.1.0", false)
	out, _ := l.run(rel, "install.sh", nil)
	contains(t, out, "with the interfaces and routes above (your connection could not be checked)?: there is no terminal")
}

// TestInstallStops: a check that fails, iptables not there, a daemon that
// does not come up.
func TestInstallStops(t *testing.T) {
	l := newLab(t)
	rel := l.release("r1", "v0.1.0", false)
	l.set("check-v0.1.0.out", "setting \"x\": hostname.hostname \"bad!\" is not a valid host name\n1 problem: systemcore does not start with these files on this host\n")
	l.set("check-v0.1.0.rc", "1")
	out, code := l.run(rel, "install.sh", nil, "--yes")
	if code != 1 || !strings.Contains(out, "      | 1 problem: systemcore does not start") || !strings.Contains(out, "the check failed (above): nothing was started") ||
		exists(filepath.Join(l.unitDir, "systemcore.service")) {
		t.Errorf("check: exit %d:\n%s", code, out)
	}

	l = newLab(t)
	rel = l.release("r1", "v0.1.0", false)
	conf := filepath.Join(l.root, "host.toml")
	write(t, conf, regexp.MustCompile(`(?m)^iptables\s*=.*$`).ReplaceAllString(l.params(), `iptables = "/nonexistent/iptables"`), 0o644)
	out, code = l.run(rel, "install.sh", nil, "--yes", "--config", conf)
	if code != 1 || !strings.Contains(out, "/nonexistent/iptables: not on this host") || !strings.Contains(out, "apt-get install iptables") ||
		exists(l.daemonDir()) {
		t.Errorf("iptables: exit %d:\n%s", code, out)
	}

	l = newLab(t)
	rel = l.release("r1", "v0.1.0", false)
	l.set("bad-version", "v0.1.0")
	out, code = l.run(rel, "install.sh", nil, "--yes")
	if code != 1 || !strings.Contains(out, "did not come up within 4 seconds") || !strings.Contains(out, "FTL network takeover") ||
		!strings.Contains(out, "./uninstall.sh") {
		t.Errorf("not up: exit %d:\n%s", code, out)
	}
}

// TestInstallGivenFiles: --config and --setting are what is installed.
func TestInstallGivenFiles(t *testing.T) {
	l := newLab(t)
	rel := l.release("r1", "v0.1.0", false)
	conf, setting := filepath.Join(l.root, "host.toml"), filepath.Join(l.root, "host-setting.toml")
	write(t, conf, "# this host\n"+l.params(), 0o600)
	write(t, setting, "[hostname]\nhostname = \"box\"\n", 0o600)
	out, code := l.run(rel, "install.sh", nil, "--yes", "--config", conf, "--setting", setting)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	got, _ := os.ReadFile(filepath.Join(l.daemonDir(), "conf", "systemcore.toml"))
	gotSetting, _ := os.ReadFile(filepath.Join(l.prefix, "running", "config", "systemcore-setting.toml"))
	if !strings.HasPrefix(string(got), "# this host\n") || string(gotSetting) != "[hostname]\nhostname = \"box\"\n" {
		t.Errorf("files: %q / %q", string(got)[:20], gotSetting)
	}
	if out, code := l.run(rel, "install.sh", nil, "--config", filepath.Join(l.root, "none.toml")); code != 1 || !strings.Contains(out, "no such file") {
		t.Errorf("missing --config: exit %d:\n%s", code, out)
	}
	if out, code := l.run(rel, "install.sh", nil, "--prefix", "relative/dir"); code != 1 || !strings.Contains(out, "must be an absolute path") {
		t.Errorf("relative prefix: exit %d:\n%s", code, out)
	}
}

// installed is a lab with v0.1.0 installed and running, a setting written,
// and v0.2.0 staged.
func installed(t *testing.T) (*lab, string) {
	l := newLab(t)
	old := l.release("r1", "v0.1.0", false)
	if out, code := l.run(old, "install.sh", nil, "--yes"); code != 0 {
		t.Fatalf("install: exit %d:\n%s", code, out)
	}
	write(t, filepath.Join(l.prefix, "running", "config", "systemcore-setting.toml"), "[hostname]\nhostname = \"before\"\n", 0o644)
	must(t, os.Remove(filepath.Join(l.state, "calls")))
	return l, l.release("r2", "v0.2.0", false)
}

// TestUpdate: the running version kept in .prev/, the new one in place and
// restarted.
func TestUpdate(t *testing.T) {
	l, rel := installed(t)
	backup := filepath.Join(l.root, "bk")
	out, code := l.run(rel, "update.sh", nil, "--yes", "--backup", backup)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	contains(t, out, "v0.1.0 (abc1234, 261129) -> v0.2.0 (abc1234, 261129)", "[9/9] Done", "running v0.2.0", "update.sh --rollback goes back to it",
		"restarting: the management connections drop for a moment")
	if v := l.version(); v != "v0.2.0" {
		t.Errorf("installed %s", v)
	}
	prev := filepath.Join(l.prefix, ".prev")
	for _, f := range []string{"systemcore", "systemcorectl", "template", "systemcore.service", "systemcore.toml", "systemcore-setting.toml", "systemcore.toml.example"} {
		if !exists(filepath.Join(prev, f)) {
			t.Errorf("no .prev/%s", f)
		}
	}
	if out, _ := exec.Command(filepath.Join(prev, "systemcore"), "-version").Output(); !strings.Contains(string(out), "v0.1.0") {
		t.Errorf(".prev has %s", out)
	}
	if calls := l.calls(); !slices.Contains(calls, "--no-block restart systemcore.service") {
		t.Errorf("calls %q", calls)
	}
	if matches, _ := filepath.Glob(filepath.Join(backup, "systemcore-*.tar.gz")); len(matches) != 1 ||
		!slices.Equal(tarNames(t, matches[0]), []string{strings.TrimPrefix(l.prefix, "/") + "/running/config/systemcore-setting.toml",
			strings.TrimPrefix(l.daemonDir(), "/") + "/conf/systemcore.toml"}) {
		t.Errorf("backup: %q", matches)
	}

	// --rollback: back to v0.1.0, and v0.2.0 in .prev/ for the next one.
	out, code = l.run(rel, "update.sh", nil, "--yes", "--rollback")
	if code != 0 || l.version() != "v0.1.0" || !strings.Contains(out, "v0.2.0 stays in "+prev) {
		t.Errorf("rollback: exit %d, %s:\n%s", code, l.version(), out)
	}
	out, code = l.run(rel, "update.sh", nil, "--yes", "--rollback")
	if code != 0 || l.version() != "v0.2.0" {
		t.Errorf("rollback again: exit %d, %s:\n%s", code, l.version(), out)
	}
}

// prevVersion is the version in .prev/, "" when there is none.
func (l *lab) prevVersion() string {
	out, err := exec.Command(filepath.Join(l.prefix, ".prev", "systemcore"), "-version").Output()
	if err != nil {
		return ""
	}
	return strings.Fields(string(out))[1]
}

// TestUpdateCheckFails: the running version is put back, never stopped,
// and .prev/ is as it was: with none before there is none, and the one an
// earlier upgrade left is still there for --rollback.
func TestUpdateCheckFails(t *testing.T) {
	l, rel := installed(t)
	l.set("check-v0.2.0.out", "params \"x\": line 3: unknown key \"network.interface\"\n1 problem: systemcore does not start with these files on this host\n")
	l.set("check-v0.2.0.rc", "1")
	out, code := l.run(rel, "update.sh", nil, "--yes")
	if code != 1 || !strings.Contains(out, "the running version was put back, and never stopped") || !strings.Contains(out, "unknown key") ||
		!strings.Contains(out, "There was no "+filepath.Join(l.prefix, ".prev")+"/ before, and there is none now.") ||
		!strings.Contains(out, "no --backup: the params file and the setting are not packed anywhere; their only copies go with the running version kept, in "+
			filepath.Join(l.prefix, ".prev")+"/ once the upgrade goes through") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	if l.version() != "v0.1.0" || exists(filepath.Join(l.prefix, ".prev")) || exists(filepath.Join(l.prefix, ".prev.new")) {
		t.Errorf("version %s, .prev %q, .prev.new there: %v", l.version(), l.prevVersion(), exists(filepath.Join(l.prefix, ".prev.new")))
	}
	for _, c := range l.calls() {
		if c = strings.TrimPrefix(c, "--no-block "); strings.HasPrefix(c, "restart") || strings.HasPrefix(c, "stop") || strings.HasPrefix(c, "start") {
			t.Errorf("restarted: %q", c)
		}
	}

	// After an upgrade that went through, a failed one keeps its .prev/.
	must(t, os.Remove(filepath.Join(l.state, "check-v0.2.0.rc")))
	if out, code := l.run(rel, "update.sh", nil, "--yes"); code != 0 || l.prevVersion() != "v0.1.0" {
		t.Fatalf("upgrade: exit %d, .prev %q:\n%s", code, l.prevVersion(), out)
	}
	newer := l.release("r3", "v0.3.0", false)
	l.set("check-v0.3.0.rc", "1")
	out, code = l.run(newer, "update.sh", nil, "--yes")
	if code != 1 || l.version() != "v0.2.0" || l.prevVersion() != "v0.1.0" || exists(filepath.Join(l.prefix, ".prev.new")) ||
		!strings.Contains(out, "/.prev/ is as it was before (v0.1.0 (abc1234, 261129)): update.sh --rollback still goes back to it.") {
		t.Errorf("second: exit %d, %s, .prev %q:\n%s", code, l.version(), l.prevVersion(), out)
	}
	if out, code := l.run(newer, "update.sh", nil, "--yes", "--rollback"); code != 0 || l.version() != "v0.1.0" {
		t.Errorf("rollback after it: exit %d, %s:\n%s", code, l.version(), out)
	}
}

// TestUpdateDoesNotComeUp: the previous version, its unit and the setting
// from before are put back and started, and the new version's log shown.
func TestUpdateDoesNotComeUp(t *testing.T) {
	l, rel := installed(t)
	l.set("bad-version", "v0.2.0")
	unitBefore, _ := os.ReadFile(filepath.Join(l.unitDir, "systemcore.service"))
	must(t, os.WriteFile(filepath.Join(l.unitDir, "systemcore.service"), append(unitBefore, []byte("# v0.1.0's unit\n")...), 0o644))
	out, code := l.run(rel, "update.sh", nil, "--yes")
	if code != 1 || !strings.Contains(out, "going back to v0.1.0") || !strings.Contains(out, "v0.1.0 (abc1234, 261129) was put back and runs") ||
		!strings.Contains(out, "| 2026-11-29T00:00:00.001Z FTL network takeover") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	if l.version() != "v0.1.0" {
		t.Errorf("installed %s", l.version())
	}
	if unit, _ := os.ReadFile(filepath.Join(l.unitDir, "systemcore.service")); !strings.HasSuffix(string(unit), "# v0.1.0's unit\n") {
		t.Error("the unit was not put back")
	}
	if setting, _ := os.ReadFile(filepath.Join(l.prefix, "running", "config", "systemcore-setting.toml")); string(setting) != "[hostname]\nhostname = \"before\"\n" {
		t.Errorf("setting: %q", setting)
	}
	if !exists(filepath.Join(l.state, "active")) {
		t.Error("the previous version is not running")
	}
	if exists(filepath.Join(l.prefix, ".prev")) || exists(filepath.Join(l.prefix, ".prev.new")) {
		t.Error("a .prev/ or .prev.new/ is left where there was none")
	}
}

// TestUpdateDoesNotComeUpKeepsPrev: the .prev/ of an earlier upgrade is
// still there after the new version did not come up.
func TestUpdateDoesNotComeUpKeepsPrev(t *testing.T) {
	l, rel := installed(t)
	if out, code := l.run(rel, "update.sh", nil, "--yes"); code != 0 {
		t.Fatalf("upgrade: exit %d:\n%s", code, out)
	}
	newer := l.release("r3", "v0.3.0", false)
	l.set("bad-version", "v0.3.0\n")
	out, code := l.run(newer, "update.sh", nil, "--yes")
	if code != 1 || l.version() != "v0.2.0" || l.prevVersion() != "v0.1.0" || exists(filepath.Join(l.prefix, ".prev.new")) ||
		!strings.Contains(out, "update.sh --rollback still goes back to it") {
		t.Errorf("exit %d, %s, .prev %q:\n%s", code, l.version(), l.prevVersion(), out)
	}
}

// TestUpdateNeitherComesUp: the previous version does not come up either;
// what it was stays in .prev.new/, said so, and .prev/ is untouched.
func TestUpdateNeitherComesUp(t *testing.T) {
	l, rel := installed(t)
	if out, code := l.run(rel, "update.sh", nil, "--yes"); code != 0 {
		t.Fatalf("upgrade: exit %d:\n%s", code, out)
	}
	newer := l.release("r3", "v0.3.0", false)
	l.set("bad-version", "v0.3.0\nv0.2.0\n")
	out, code := l.run(newer, "update.sh", nil, "--yes")
	stage := filepath.Join(l.prefix, ".prev.new")
	if code != 1 || !strings.Contains(out, "the previous version did not come up either") || !strings.Contains(out, "is still in "+stage+"/") ||
		!exists(filepath.Join(stage, "systemcore")) || l.prevVersion() != "v0.1.0" || l.version() != "v0.2.0" {
		t.Errorf("exit %d, %s, .prev %q:\n%s", code, l.version(), l.prevVersion(), out)
	}

	// The next upgrade clears what that one left, and says so.
	must(t, os.Remove(filepath.Join(l.state, "bad-version")))
	out, code = l.run(newer, "update.sh", nil, "--yes")
	if code != 0 || !strings.Contains(out, "an earlier upgrade stopped half way and left "+stage+"/ (v0.2.0 (abc1234, 261129)); removed it") ||
		exists(stage) || l.version() != "v0.3.0" || l.prevVersion() != "v0.2.0" {
		t.Errorf("next: exit %d, %s, .prev %q:\n%s", code, l.version(), l.prevVersion(), out)
	}
}

// TestUpdateKeepsExiting: a new version systemd has to start again and again
// is given up on long before the time is up, and says so.
func TestUpdateKeepsExiting(t *testing.T) {
	l, rel := installed(t)
	l.set("bad-version", "v0.2.0")
	l.set("exits", "")
	out, code := l.run(rel, "update.sh", []string{"SYSTEMCORE_HEALTH_WAIT=60"}, "--yes")
	if code != 1 || !strings.Contains(out, "the new version keeps exiting (systemd has started it again 2 times): going back to v0.1.0") ||
		!strings.Contains(out, "was put back and runs") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	if l.version() != "v0.1.0" {
		t.Errorf("installed %s", l.version())
	}
}

// TestJobNotTaken: systemd refusing the job is a start that did not come up,
// handled as one and not the end of the script: the install says what
// systemd and the log say, an upgrade goes back.
func TestJobNotTaken(t *testing.T) {
	l := newLab(t)
	l.set("no-job", "")
	rel := l.release("r1", "v0.1.0", false)
	out, code := l.run(rel, "install.sh", nil, "--yes")
	if code != 1 || !strings.Contains(out, "systemcore could not be started: systemd did not take the job (above)") ||
		!strings.Contains(out, "fake journal") || !exists(filepath.Join(l.unitDir, "systemcore.service")) {
		t.Errorf("install: exit %d:\n%s", code, out)
	}

	l, rel = installed(t)
	l.set("no-job", "")
	out, code = l.run(rel, "update.sh", nil, "--yes")
	if code != 1 || !strings.Contains(out, "the new version could not be started: systemd did not take the job: going back to v0.1.0") ||
		!strings.Contains(out, "the previous version did not come up either") || l.version() != "v0.1.0" {
		t.Errorf("update: exit %d, %s:\n%s", code, l.version(), out)
	}

	l, rel = installed(t)
	must(t, os.Remove(filepath.Join(l.state, "active")))
	if out, code := l.run(rel, "update.sh", nil, "--yes"); code != 0 {
		t.Fatalf("upgrade: exit %d:\n%s", code, out)
	}
	l.set("no-job", "")
	out, code = l.run(rel, "update.sh", nil, "--yes", "--rollback")
	if code != 1 || !strings.Contains(out, "v0.1.0 could not be started: systemd did not take the job (above)") {
		t.Errorf("rollback: exit %d:\n%s", code, out)
	}
}

// TestUnitFile: the daemon says when it is ready, the network's units wait for
// it, and the scripts wait longer than it can take and less than systemd does.
func TestUnitFile(t *testing.T) {
	raw, err := os.ReadFile("../systemd/systemcore.service")
	must(t, err)
	unit := string(raw)
	for _, want := range []string{"Type=notify\n", "TimeoutStartSec=90\n", "After=network-pre.target\n",
		"Before=network.target network-online.target\n", "Wants=network.target\n", "WantedBy=multi-user.target\n"} {
		if !strings.Contains(unit, want) {
			t.Errorf("the unit lacks %q", want)
		}
	}
	for _, not := range []string{"\nAfter=network-online.target", "Wants=network-online.target"} {
		if strings.Contains(unit, not) {
			t.Errorf("the unit has %q: it would wait for itself", strings.TrimSpace(not))
		}
	}
	common, err := os.ReadFile("lib/common.sh")
	must(t, err)
	m := regexp.MustCompile(`SYSTEMCORE_HEALTH_WAIT:-(\d+)}`).FindSubmatch(common)
	wait, _ := strconv.Atoi(string(m[1]))
	if wait <= 60 || wait >= 90 {
		t.Errorf("the scripts wait %d seconds: the daemon is ready at the latest after 60, and systemd gives up after 90", wait)
	}
	if update, err := os.ReadFile("update.sh"); err != nil || !strings.Contains(string(update), fmt.Sprintf("not within %d seconds", wait)) {
		t.Errorf("update.sh does not say it waits %d seconds (%v)", wait, err)
	}
}

// TestUpdateAsksAboutAnOlderVersion, and --yes answers.
func TestUpdateAsksAboutAnOlderVersion(t *testing.T) {
	l, _ := installed(t)
	older := l.release("r0", "v0.0.9", false)
	out, code := l.run(older, "update.sh", nil)
	if code != 1 || !strings.Contains(out, "the new version is older than the running one") || !strings.Contains(out, "there is no terminal") ||
		l.version() != "v0.1.0" {
		t.Errorf("exit %d:\n%s", code, out)
	}
	same := l.release("r1b", "v0.1.0", false)
	if out, code := l.run(same, "update.sh", nil); code != 1 || !strings.Contains(out, "It is the same version") {
		t.Errorf("same: exit %d:\n%s", code, out)
	}
	if out, code := l.run(older, "update.sh", nil, "--yes"); code != 0 || l.version() != "v0.0.9" {
		t.Errorf("--yes: exit %d:\n%s", code, out)
	}
}

// TestRollbackWithTheCopies: a previous version that does not accept the
// files as they are now is given the copies from before the upgrade.
func TestRollbackWithTheCopies(t *testing.T) {
	l, rel := installed(t)
	if out, code := l.run(rel, "update.sh", nil, "--yes"); code != 0 {
		t.Fatalf("update: exit %d:\n%s", code, out)
	}
	write(t, filepath.Join(l.prefix, "running", "config", "systemcore-setting.toml"), "[hostname]\nhostname = \"after\"\n", 0o644)
	l.set("check-v0.1.0.only-prev", "")
	out, code := l.run(rel, "update.sh", nil, "--yes", "--rollback")
	if code != 0 || !strings.Contains(out, "trying the copies from before the upgrade") || l.version() != "v0.1.0" {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if setting, _ := os.ReadFile(filepath.Join(l.prefix, "running", "config", "systemcore-setting.toml")); string(setting) != "[hostname]\nhostname = \"before\"\n" {
		t.Errorf("setting: %q", setting)
	}
	if setting, _ := os.ReadFile(filepath.Join(l.prefix, ".prev", "systemcore-setting.toml")); string(setting) != "[hostname]\nhostname = \"after\"\n" {
		t.Errorf(".prev setting: %q", setting)
	}
	// Nothing to go back to before any upgrade.
	l2 := newLab(t)
	r := l2.release("r1", "v0.1.0", false)
	if out, code := l2.run(r, "install.sh", nil, "--yes"); code != 0 {
		t.Fatal(out)
	}
	if out, code := l2.run(r, "update.sh", nil, "--yes", "--rollback"); code != 1 || !strings.Contains(out, "nothing to go back to") {
		t.Errorf("no .prev: exit %d:\n%s", code, out)
	}
}

// TestUninstall: the real systemcore's -release on the lab's record, the
// backup, and everything removed.
func TestUninstall(t *testing.T) {
	l := newLab(t)
	rel := l.release("r2", "", true)
	if out, code := l.run(rel, "install.sh", nil, "--yes"); code != 0 {
		t.Fatalf("install: exit %d:\n%s", code, out)
	}
	stateDir := filepath.Join(l.root, "var", "lib", "systemcore")
	write(t, filepath.Join(stateDir, "takeover.toml"), "[unit.'ifup@lo.service']\naction = 'mask'\nat = 2026-11-29T01:00:00Z\n\n"+
		"[unit.'networking.service']\naction = 'disable'\nat = 2026-11-29T01:00:00Z\n", 0o644)
	write(t, filepath.Join(stateDir, "nics.toml"), "permanent = ['08:35:71:34:c7:d5']\n", 0o644)
	l.set("load/ifup@lo.service", "masked\n")
	l.set("load/networking.service", "loaded\n")
	out, code := l.run(rel, "uninstall.sh", nil, "--yes")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if testing.Verbose() {
		t.Log("\n" + out)
	}
	contains(t, out, "[7/7] Done", "| unmasked ifup@lo.service: systemcore masked it at 2026-11-29T01:00:00Z",
		"| enabled networking.service: systemcore disabled it at", "| removed "+filepath.Join(stateDir, "takeover.toml"),
		"      removed "+filepath.Join(stateDir, "nics.toml"), "the NIC record "+filepath.Join(stateDir, "nics.toml"),
		"Reboot to hand the network back", "stopped and disabled")
	calls := l.calls()
	for _, want := range []string{"disable --now systemcore.service", "unmask ifup@lo.service", "enable networking.service"} {
		if !slices.Contains(calls, want) {
			t.Errorf("no %q in %q", want, calls)
		}
	}
	for _, gone := range []string{filepath.Join(l.unitDir, "systemcore.service"), l.prefix, filepath.Join(l.root, "usr", "local", "bin", "systemcorectl"),
		filepath.Join(l.root, "etc", "logrotate.d", "systemcore"), stateDir} {
		if exists(gone) {
			t.Errorf("%s is still there", gone)
		}
	}
	matches, _ := filepath.Glob(filepath.Join(l.root, "backup", "systemcore-*.tar.gz"))
	if len(matches) != 1 {
		t.Fatalf("backups: %q", matches)
	}
	names := tarNames(t, matches[0])
	if len(names) != 2 || !strings.HasSuffix(names[0], "/conf/systemcore.toml") || !strings.HasSuffix(names[1], "/takeover.toml") {
		t.Errorf("backup has %q", names)
	}
	if info, _ := os.Stat(matches[0]); info.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %s", info.Mode())
	}
}

// TestUninstallAsksFirst: without an answer nothing is done, no backup
// either; a takeover record that is not there is not listed.
func TestUninstallAsksFirst(t *testing.T) {
	l, _ := installed(t)
	rel := filepath.Join(l.root, "r1", "systemcore")
	out, code := l.run(rel, "uninstall.sh", nil)
	if code != 1 || !strings.Contains(out, "there is no terminal to answer on") || exists(filepath.Join(l.root, "backup")) ||
		!exists(filepath.Join(l.unitDir, "systemcore.service")) {
		t.Errorf("exit %d:\n%s", code, out)
	}
	contains(t, out, "backup: first the params file, the setting and the takeover record, those that are there, into "+filepath.Join(l.root, "backup")+"/")
	if strings.Contains(out, "takeover.toml") {
		t.Errorf("lists a record that is not there:\n%s", out)
	}
	if strings.Index(out, "[2/7] Confirm") < 0 || strings.Contains(out, "[3/7]") {
		t.Errorf("steps:\n%s", out)
	}
	write(t, filepath.Join(l.root, "var", "lib", "systemcore", "takeover.toml"), "[unit.'x.service']\naction = 'mask'\n", 0o644)
	out, _ = l.run(rel, "uninstall.sh", nil, "--no-backup")
	contains(t, out, "the takeover record "+filepath.Join(l.root, "var", "lib", "systemcore", "takeover.toml"), "backup: none (--no-backup)")
}

// TestUninstallReleaseFails: systemcore is started again, and nothing is
// removed.
func TestUninstallReleaseFails(t *testing.T) {
	l, _ := installed(t)
	rel := filepath.Join(l.root, "r1", "systemcore")
	l.set("release.out", "failed enable networking.service: exit status 1\nthe record stays: run systemcore -release again once what failed is fixed\n")
	l.set("release.rc", "1")
	out, code := l.run(rel, "uninstall.sh", nil, "--yes", "--no-backup")
	if code != 1 || !strings.Contains(out, "systemcore was enabled and started again, and nothing was removed") || !strings.Contains(out, "| failed enable") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	if calls := l.calls(); !slices.Contains(calls, "enable --now systemcore.service") {
		t.Errorf("calls %q", calls)
	}
	if !exists(filepath.Join(l.unitDir, "systemcore.service")) || !exists(l.daemonDir()) {
		t.Error("something was removed")
	}
	if exists(filepath.Join(l.root, "backup")) {
		t.Error("--no-backup made a backup")
	}
}

// TestUninstallKeepTakeover: no -release; the takeover record stays, and
// the end lists what it still holds and how to give each back.
func TestUninstallKeepTakeover(t *testing.T) {
	l, _ := installed(t)
	rel := filepath.Join(l.root, "r1", "systemcore")
	record := filepath.Join(l.root, "var", "lib", "systemcore", "takeover.toml")
	body := "# systemcore keeps here what its network takeover changed on this host,\n\n[unit]\n" +
		"[unit.'ifup@eth\\x2d0.service']\naction = 'mask'\nat = 2026-11-29T01:00:00Z\n\n" +
		"[unit.'networking.service']\naction = 'disable'\nat = 2026-11-29T01:00:00Z\n\n" +
		"[resolv_conf]\npath = '/etc/resolv.conf'\ntarget = '../run/systemd/resolve/stub-resolv.conf'\nat = 2026-11-29T01:00:00Z\n"
	write(t, record, body, 0o644)
	nics := filepath.Join(l.root, "var", "lib", "systemcore", "nics.toml")
	write(t, nics, "permanent = ['08:35:71:34:c7:d5']\n", 0o644)
	out, code := l.run(rel, "uninstall.sh", nil, "--yes", "--keep-takeover", "--no-backup")
	if code != 0 || exists(filepath.Join(l.state, "releases")) || exists(l.prefix) {
		t.Errorf("exit %d:\n%s", code, out)
	}
	contains(t, out, "after a reboot nothing configures it unless something else has been set up to",
		"the takeover record "+record+" stays, for giving it back later",
		"kept "+record+" (--keep-takeover)",
		"The takeover record stays in "+record+":",
		"| [unit.'networking.service']",
		`ifup@eth\x2d0.service: masked by systemcore — systemctl unmask ifup@eth\x2d0.service`,
		"networking.service: disabled by systemcore — systemctl enable networking.service",
		"/etc/resolv.conf: a link to ../run/systemd/resolve/stub-resolv.conf before systemcore made it a file — ln -sfn ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf",
		"install systemcore again and run uninstall.sh, or systemcore -release")
	if got, err := os.ReadFile(record); err != nil || string(got) != body {
		t.Errorf("record: %v %q", err, got)
	}
	if exists(nics) || !strings.Contains(out, "removed "+nics) {
		t.Errorf("the NIC record is kept with the takeover:\n%s", out)
	}
	if strings.Contains(out, "Reboot to hand the network back") {
		t.Errorf("asks for a reboot to hand back what it kept:\n%s", out)
	}
	// Not installed any more.
	if out, code := l.run(rel, "uninstall.sh", nil, "--yes"); code != 1 || !strings.Contains(out, "not installed in") {
		t.Errorf("again: exit %d:\n%s", code, out)
	}
}

// TestHelp: -h prints the header.
func TestHelp(t *testing.T) {
	l := newLab(t)
	rel := l.release("r1", "v0.1.0", false)
	for _, s := range []string{"install.sh", "update.sh", "uninstall.sh"} {
		out, code := l.run(rel, s, nil, "-h")
		if code != 0 || !strings.Contains(out, "Usage (as root") || strings.Contains(out, "set -euo pipefail") {
			t.Errorf("%s -h: exit %d:\n%s", s, code, out)
		}
	}
	if out, code := l.run(rel, "update.sh", nil, "--bogus"); code != 1 || !strings.Contains(out, "unknown option: --bogus") {
		t.Errorf("bogus: exit %d:\n%s", code, out)
	}
}

func tarNames(t *testing.T, path string) []string {
	f, err := os.Open(path)
	must(t, err)
	defer f.Close()
	gz, err := gzip.NewReader(f)
	must(t, err)
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		must(t, err)
		names = append(names, h.Name)
	}
	slices.Sort(names)
	return names
}

// TestUninstallKeepTakeoverWithoutARecord says there is none.
func TestUninstallKeepTakeoverWithoutARecord(t *testing.T) {
	l, _ := installed(t)
	rel := filepath.Join(l.root, "r1", "systemcore")
	out, code := l.run(rel, "uninstall.sh", nil, "--yes", "--keep-takeover")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	contains(t, out, "there is no takeover record ("+filepath.Join(l.root, "var", "lib", "systemcore", "takeover.toml")+") to keep",
		"There is no takeover record", "[network.takeover] of its params file lists the units it may have masked or disabled")
}
