package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// checkParams is the shipped params file for a check on any host: the NIC
// is lo, and the firewall tools are /bin/true, which runs with -V.
func checkParams(t *testing.T, edit func(string) string) string {
	t.Helper()
	params := shippedWith(t, func(s string) string {
		s = strings.Replace(s, "[network.physical.mgmt]\ndevice  = \"eth0\"", "[network.physical.mgmt]\ndevice  = \"lo\"", 1)
		s = regexp.MustCompile(`(?m)^(ip6?tables(_restore)?)\s*=.*$`).ReplaceAllString(s, `$1 = "/bin/true"`)
		s = regexp.MustCompile(`(?m)^zoneinfo_dir\s*=.*$`).ReplaceAllString(s, `zoneinfo_dir = "`+zoneinfo(t)+`"`)
		if !strings.Contains(s, `device  = "lo"`) {
			t.Fatal("could not point mgmt at lo")
		}
		if edit != nil {
			s = edit(s)
		}
		return s
	})
	path := filepath.Join(t.TempDir(), "systemcore.toml")
	if err := os.WriteFile(path, []byte(params), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// zoneinfo is a zoneinfo directory with the zone the shipped seed asks for.
func zoneinfo(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "zoneinfo")
	if err := os.MkdirAll(filepath.Join(dir, "Asia"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Asia", "Taipei"), []byte("TZif"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func check(t *testing.T, params, setting string) ([]string, int) {
	t.Helper()
	var out bytes.Buffer
	code := runCheck(context.Background(), params, setting, nil, &out)
	return strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n"), code
}

// TestCheckSummary: with no setting file, the summary is the seed's, in the
// fixed form, and nothing is written.
func TestCheckSummary(t *testing.T) {
	params := checkParams(t, nil)
	t.Chdir("../..")
	setting := filepath.Join(t.TempDir(), "setting.toml")
	lines, code := check(t, params, setting)
	want := []string{
		"version dev-unknown-unknown",
		"config " + params,
		"setting " + setting + " missing",
		"takeover NetworkManager.service disable",
		"takeover network-manager.service disable",
		"takeover networking.service disable",
		"takeover systemd-networkd.service mask",
		"takeover ifup@.service mask",
		"interface mgmt lo enabled physical",
		"address mgmt lo 192.168.1.150/24",
		"route 0.0.0.0/0 192.168.1.1 mgmt 0",
		"note the setting file is not there: the first start writes [default_setting] to it, which is what the lines here are",
		"ok",
	}
	if code != 0 || strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("exit %d:\n%s\nwant:\n%s", code, strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	if _, err := os.Stat(setting); !os.IsNotExist(err) {
		t.Errorf("-check wrote the setting: %v", err)
	}
}

// TestCheckSummaryOfASetting: an existing setting's interfaces, disabled
// ones without addresses, IPv6 written the short way, and a VLAN.
func TestCheckSummaryOfASetting(t *testing.T) {
	params := checkParams(t, nil)
	t.Chdir("../..")
	setting := filepath.Join(t.TempDir(), "setting.toml")
	body := `
[hostname]
hostname = "box"
[timezone]
timezone = "Asia/Taipei"
[network.interface.mgmt]
ips = ["192.168.1.41/24", "2001:DB8:0::0001/64"]
[network.interface."mgmt.100"]
kind = "vlan"
parent = "mgmt"
vlan_id = 100
ips = ["10.100.0.1/24"]
[[route]]
destination = "10.9.0.0/16"
gateway = "192.168.1.254"
interface = "mgmt"
metric = 20
`
	if err := os.WriteFile(setting, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	lines, code := check(t, params, setting)
	got := strings.Join(lines, "\n")
	for _, want := range []string{
		"setting " + setting + " existing",
		"address mgmt lo 192.168.1.41/24\naddress mgmt lo 2001:db8::1/64",
		"interface mgmt.100 mgmt.100 enabled vlan\naddress mgmt.100 mgmt.100 10.100.0.1/24",
		"route 10.9.0.0/16 192.168.1.254 mgmt 20",
		"note the start adds these services from [default_setting] to the setting file: ",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q", want)
		}
	}
	if code != 0 || lines[len(lines)-1] != "ok" {
		t.Errorf("exit %d:\n%s", code, got)
	}
	raw, _ := os.ReadFile(setting)
	if string(raw) != body {
		t.Error("-check wrote the setting back")
	}
}

// TestCheckReportsBridgeMACs: a bridge without a mac is reported as getting
// one at the start, and the file is not written; a mac in [default_setting]
// is a problem.
func TestCheckReportsBridgeMACs(t *testing.T) {
	params := checkParams(t, nil)
	withMAC := checkParams(t, func(s string) string {
		return s + "\n[default_setting.network.interface.br9]\nkind = \"bridge\"\nips = []\nmac = \"02:00:00:00:00:09\"\n"
	})
	t.Chdir("../..")
	setting := filepath.Join(t.TempDir(), "setting.toml")
	body := `
[hostname]
hostname = "box"
[timezone]
timezone = "Asia/Taipei"
[network.interface.mgmt]
ips = ["192.168.1.41/24"]
[network.interface.br0]
kind = "bridge"
ips = []
[network.interface.br1]
kind = "bridge"
ips = []
mac = "02:00:00:00:00:01"
`
	if err := os.WriteFile(setting, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	lines, code := check(t, params, setting)
	got := strings.Join(lines, "\n")
	if code != 0 || !strings.Contains(got, "\nnote the start gives these bridges a random mac and writes it to the setting file: br0\n") {
		t.Errorf("exit %d:\n%s", code, got)
	}
	if raw, _ := os.ReadFile(setting); string(raw) != body {
		t.Error("-check wrote the setting back")
	}

	lines, code = check(t, withMAC, setting)
	if got := strings.Join(lines, "\n"); code != 1 || !strings.Contains(got, "default_setting.network.interface.br9.mac: the params file cannot give a mac") {
		t.Errorf("a mac in [default_setting]: exit %d:\n%s", code, got)
	}
}

// TestCheckSeedTooLarge: with no setting file, a [default_setting] whose
// setting would be too large to write is a problem, as the start would stop
// on it.
func TestCheckSeedTooLarge(t *testing.T) {
	params := checkParams(t, func(s string) string {
		s = strings.Replace(s, "[network.bridge]\nmax     = 4", "[network.bridge]\nmax     = 5000", 1)
		var b strings.Builder
		for i := range 5000 {
			fmt.Fprintf(&b, "\n[default_setting.network.interface.b%d]\nkind = \"bridge\"\nips = []\n", i)
		}
		return s + b.String()
	})
	t.Chdir("../..")
	setting := filepath.Join(t.TempDir(), "setting.toml")
	lines, code := check(t, params, setting)
	got := strings.Join(lines, "\n")
	if code != 1 || !strings.Contains(got, "seed setting from [default_setting]: the setting would be too large to write: line") {
		t.Errorf("exit %d:\n%s", code, got)
	}
	if _, err := os.Stat(setting); !os.IsNotExist(err) {
		t.Errorf("-check wrote the setting: %v", err)
	}
}

// TestCheckListsEveryProblem: the setting's problems and the host's come
// out together, a line each, then how many; and still nothing is written.
func TestCheckListsEveryProblem(t *testing.T) {
	params := checkParams(t, func(s string) string {
		s = strings.Replace(s, `device  = "lo"`, `device  = "nosuchdev0"`, 1)
		return regexp.MustCompile(`(?m)^iptables\s*=.*$`).ReplaceAllString(s, `iptables = "/nonexistent/iptables"`)
	})
	t.Chdir("../..")
	setting := filepath.Join(t.TempDir(), "setting.toml")
	if err := os.WriteFile(setting, []byte("[hostname]\nhostname = \"bad_host!\"\n[timezone]\ntimezone = \"Asia/Taipei\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lines, code := check(t, params, setting)
	if code != 1 || len(lines) != 4 ||
		!strings.HasPrefix(lines[0], `setting "`+setting+`": hostname.hostname "bad_host!"`) ||
		!strings.HasPrefix(lines[1], `host: firewall.iptables "/nonexistent/iptables": probe iptables:`) ||
		lines[2] != `host: network.physical.mgmt: device "nosuchdev0" is not on this host` ||
		lines[3] != "3 problems: systemcore does not start with these files on this host" {
		t.Errorf("exit %d:\n%s", code, strings.Join(lines, "\n"))
	}
	for _, l := range lines {
		if regexp.MustCompile(`\d{4}-\d\d-\d\dT`).MatchString(l) {
			t.Errorf("a time stamp: %q", l)
		}
	}
}

// TestCheckParamsProblems: a params file that does not load leaves nothing
// to check the host with; one problem is "1 problem".
func TestCheckParamsProblems(t *testing.T) {
	params := checkParams(t, func(s string) string {
		return strings.Replace(s, "[server.grpc]\n", "[server.grpc]\nlisen = \":30051\"\n", 1)
	})
	t.Chdir("../..")
	lines, code := check(t, params, filepath.Join(t.TempDir(), "setting.toml"))
	if code != 1 || len(lines) != 2 || !strings.Contains(lines[0], `unknown key "server.grpc.lisen"`) ||
		lines[1] != "1 problem: systemcore does not start with these files on this host" {
		t.Errorf("exit %d:\n%s", code, strings.Join(lines, "\n"))
	}
}

// TestCheckTLSThatDoesNotLoad: files that are there but are not a
// certificate and its key stop a start, and the check says so.
func TestCheckTLSThatDoesNotLoad(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	for _, f := range []string{cert, key} {
		if err := os.WriteFile(f, []byte("not PEM\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	params := checkParams(t, func(s string) string {
		return strings.Replace(s, "mode      = \"plaintext\"\ncert      = \"\"\nkey       = \"\"",
			"mode      = \"tls\"\ncert      = \""+cert+"\"\nkey       = \""+key+"\"", 1)
	})
	t.Chdir("../..")
	lines, code := check(t, params, filepath.Join(t.TempDir(), "setting.toml"))
	if code != 1 || len(lines) != 2 || !strings.HasPrefix(lines[0], "host: server.grpc.tls: load cert ") {
		t.Errorf("exit %d:\n%s", code, strings.Join(lines, "\n"))
	}
}

// TestCheckFlag: -check through main, from the command line, with the
// process exit status.
func TestCheckFlag(t *testing.T) {
	params := checkParams(t, nil)
	out, code := runMain(t, "-check -config "+params+" -setting "+filepath.Join(t.TempDir(), "s.toml"))
	if code != 0 || !strings.HasSuffix(out, "\nok\n") || strings.Contains(out, "systemcore starting") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	if out, code := runMain(t, "-check -release"); code != 2 || !strings.Contains(out, "give one of them") {
		t.Errorf("both: exit %d: %s", code, out)
	}
}

// runMain runs main with args from the project root, and returns its output
// and exit status.
func runMain(t *testing.T, args string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Dir = "../.."
	cmd.Env = append(os.Environ(), "SYSTEMCORE_MAIN="+args)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), code
}

// TestCheckSession: with -ssh-connection, two lines after the routes say
// what the start does to the connection's local address and the way back to
// its peer.
func TestCheckSession(t *testing.T) {
	params := checkParams(t, nil)
	t.Chdir("../..")
	conn, err := parseSSHConnection("192.168.1.9 50022 127.0.0.1 22")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code := runCheck(context.Background(), params, filepath.Join(t.TempDir(), "s.toml"), conn, &out)
	got := out.String()
	// 127.0.0.1 is lo's own (scope host), which the converge leaves. What
	// the peer gets depends on this host's routes (netctl's tests have the
	// cases); only lo is managed here.
	want := regexp.MustCompile(`\nroute 0\.0\.0\.0/0 192\.168\.1\.1 mgmt 0\nsession local 127\.0\.0\.1 lo kept\n` +
		`session peer 192\.168\.1\.9 (onlink|unmanaged)\nnote `)
	if code != 0 || !want.MatchString(got) {
		t.Errorf("exit %d:\n%s", code, got)
	}
}

func TestParseSSHConnection(t *testing.T) {
	for _, s := range []string{"", "  "} {
		if c, err := parseSSHConnection(s); c != nil || err != nil {
			t.Errorf("%q: %v %v", s, c, err)
		}
	}
	c, err := parseSSHConnection("2001:db8::9 50022 2001:db8::41 22")
	if err != nil || c.peer.String() != "2001:db8::9" || c.local.String() != "2001:db8::41" {
		t.Errorf("v6: %+v %v", c, err)
	}
	c, err = parseSSHConnection("fe80::9%enp6s18 50022 fe80::1%enp6s18 22")
	if err != nil || c.local.WithZone("").String() != "fe80::1" {
		t.Errorf("zone: %+v %v", c, err)
	}
	for _, bad := range []string{"192.168.1.9 50022 192.168.1.41", "x 1 192.168.1.41 22", "192.168.1.9 port 192.168.1.41 22",
		"192.168.1.9 1 192.168.1.41 70000"} {
		if _, err := parseSSHConnection(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	params := checkParams(t, nil)
	if out, code := runMain(t, "-check -config "+params+" -ssh-connection bad"); code != 2 || !strings.Contains(out, "SSH_CONNECTION's four fields") {
		t.Errorf("exit %d: %s", code, out)
	}
}

// TestCheckStateDir: the nearest part of state_dir that is there must be a
// directory that can be written; nothing is made.
func TestCheckStateDir(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "var", "lib", "systemcore")
	if p, n := checkStateDir(missing); p != "" || n != "" {
		t.Errorf("missing: %q %q", p, n)
	}
	if _, err := os.Stat(filepath.Join(root, "var")); !os.IsNotExist(err) {
		t.Errorf("made something: %v", err)
	}
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if p, _ := checkStateDir(filepath.Join(file, "state")); p != `host: paths.state_dir "`+file+`/state": `+file+` is not a directory` {
		t.Errorf("file in the way: %q", p)
	}
	saved := writable
	defer func() { writable = saved }()
	writable = func(string) error { return unix.EROFS }
	if p, _ := checkStateDir(missing); p != `host: paths.state_dir "`+missing+`": `+root+`, where it would be made, cannot be written to (read-only file system), and the takeover record goes there` {
		t.Errorf("read-only: %q", p)
	}
	if p, _ := checkStateDir(root); p != `host: paths.state_dir "`+root+`": it cannot be written to (read-only file system), and the takeover record goes there` {
		t.Errorf("read-only dir: %q", p)
	}
	writable = saved
	if err := os.WriteFile(filepath.Join(root, "takeover.toml"), []byte("[unit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if p, n := checkStateDir(root); p != "" || !strings.HasPrefix(n, "the takeover record does not parse") {
		t.Errorf("broken record: %q %q", p, n)
	}
}

// TestCheckStateDirIsAProblem: through -check, a state_dir that cannot be
// made is a host problem.
func TestCheckStateDirIsAProblem(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	params := checkParams(t, func(s string) string {
		return regexp.MustCompile(`(?m)^state_dir\s*=.*$`).ReplaceAllString(s, `state_dir = "`+file+`/state"`)
	})
	t.Chdir("../..")
	lines, code := check(t, params, filepath.Join(t.TempDir(), "s.toml"))
	if code != 1 || len(lines) != 2 || !strings.HasPrefix(lines[0], "host: paths.state_dir ") {
		t.Errorf("exit %d:\n%s", code, strings.Join(lines, "\n"))
	}
}

// TestCheckIptablesRestore: a restore tool that does not run stops a start as
// iptables itself does; the IPv6 one is a note.
func TestCheckIptablesRestore(t *testing.T) {
	missing := func(key string) func(string) string {
		return func(s string) string {
			return regexp.MustCompile(`(?m)^`+key+`\s*=.*$`).ReplaceAllString(s, key+` = "/nonexistent/`+key+`"`)
		}
	}
	none := filepath.Join(t.TempDir(), "none.toml")
	v4, v6 := checkParams(t, missing("iptables_restore")), checkParams(t, missing("ip6tables_restore"))
	t.Chdir("../..")
	lines, code := check(t, v4, none)
	if code != 1 || !strings.HasPrefix(lines[0], `host: firewall.iptables_restore "/nonexistent/iptables_restore": probe iptables-restore:`) {
		t.Errorf("exit %d:\n%s", code, strings.Join(lines, "\n"))
	}
	lines, code = check(t, v6, none)
	if code != 0 || !strings.Contains(strings.Join(lines, "\n"),
		`note firewall.ip6tables_restore "/nonexistent/ip6tables_restore" does not run: IPv6 is not firewalled`) {
		t.Errorf("exit %d:\n%s", code, strings.Join(lines, "\n"))
	}
}
