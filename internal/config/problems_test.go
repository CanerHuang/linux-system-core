package config_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"systemcore/internal/config"
)

// lines is err's message, one problem per line.
func lines(err error) []string {
	if err == nil {
		return nil
	}
	return strings.Split(err.Error(), "\n")
}

func containsAll(t *testing.T, err error, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("lacks %q:\n%v", want, err)
		}
	}
}

// TestHostnameAndTimezoneBothReported: two problems in two sections are two
// lines, and the result is still ErrInvalid.
func TestHostnameAndTimezoneBothReported(t *testing.T) {
	store, _, _ := newStore(t)
	err := store.Validate([]byte("[hostname]\nhostname = \"bad_host!\"\n\n[timezone]\ntimezone = \"Asia/Taipe\"\n"))
	if !errors.Is(err, config.ErrInvalid) {
		t.Errorf("not ErrInvalid: %v", err)
	}
	if got := lines(err); len(got) != 2 ||
		got[0] != `validate: hostname.hostname "bad_host!" is not a valid host name` ||
		!strings.HasPrefix(got[1], `validate: timezone.timezone "Asia/Taipe" is not a zone under`) {
		t.Errorf("got %q", got)
	}
	list, n := config.List(err)
	if n != 2 || len(list) != 2 {
		t.Errorf("List = %d of %d", len(list), n)
	}
}

// TestEmptySettingListsWhatIsMissing: an empty setting file lacks both of
// its required fields, and both are reported.
func TestEmptySettingListsWhatIsMissing(t *testing.T) {
	_, paramsPath, settingPath := newStore(t)
	if err := os.WriteFile(settingPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := config.New(paramsPath, settingPath)
	containsAll(t, err, "hostname.hostname is required", "timezone.timezone is required")
	if len(lines(err)) != 2 {
		t.Errorf("want two problems:\n%v", err)
	}
}

// TestEmptyParamsListsWhatIsMissing: an empty params file is a problem per
// required value, not just the first one met.
func TestEmptyParamsListsWhatIsMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "systemcore.toml")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := config.New(path, filepath.Join(t.TempDir(), "setting.toml"))
	containsAll(t, err,
		"server.grpc.listen and server.grpc.unix_socket are both empty",
		"server.grpc.keepalive.time is 0s",
		"system.cmd.timeout must be positive",
		"system.power.delay must be positive",
		"paths.systemctl is required",
		"paths.zoneinfo_dir is required",
		"monitor.cpu_sample_interval is 0s",
		"firewall.iptables and firewall.iptables_restore are required",
		"default_setting: hostname.hostname is required",
		"default_setting: timezone.timezone is required",
	)
	for _, l := range lines(err) {
		if !strings.HasPrefix(l, fmt.Sprintf("params %q: ", path)) {
			t.Errorf("a line without the file: %q", l)
		}
	}
}

// TestUnknownKeysSayWhereTheyAre: each key the file has and the struct does
// not is a problem with its path and line, and the rest of the file is still
// validated.
func TestUnknownKeysSayWhereTheyAre(t *testing.T) {
	store, _, _ := newStore(t)
	err := store.Validate([]byte("[hostname]\nhostnme = \"box\"\n\n[timezon]\ntimezone = \"Asia/Taipei\"\n"))
	if got := lines(err); len(got) < 2 || got[0] != `parse: line 2: unknown key "hostname.hostnme"` ||
		got[1] != `parse: line 4: unknown key "timezon"` {
		t.Errorf("got %q", got)
	}
	// What the typos left out is reported too.
	containsAll(t, err, "validate: hostname.hostname is required", "validate: timezone.timezone is required")
	if !errors.Is(err, config.ErrInvalid) {
		t.Errorf("not ErrInvalid: %v", err)
	}
}

// TestSyntaxErrorSaysLineAndColumn: the parser stops at a syntax error, which
// is the one problem, with where it is.
func TestSyntaxErrorSaysLineAndColumn(t *testing.T) {
	store, _, _ := newStore(t)
	err := store.Validate([]byte("[hostname]\nhostname = \"box\"\n[timezone\ntimezone = \"Asia/Taipei\"\n"))
	if got := lines(err); len(got) != 1 || got[0] != "parse: line 3, column 10: toml: expected ']' to close table name" {
		t.Errorf("got %q", got)
	}
	err = store.Validate([]byte("[hostname]\nhostname = 5\n"))
	containsAll(t, err, `parse: line 2, column 12: key "hostname.hostname": toml: cannot decode TOML integer`)
}

// TestRenamedTableSaysWhere: a params file from before [network.interface]
// became [network.physical] is told so, with the line.
func TestRenamedTableSaysWhere(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	raw, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(string(raw), "[network.physical.mgmt]", "[network.interface.mgmt]", 1)
	line := strings.Count(old[:strings.Index(old, "[network.interface.mgmt]")], "\n") + 1
	if err := os.WriteFile(paramsPath, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = config.New(paramsPath, filepath.Join(t.TempDir(), "setting.toml"))
	if !regexp.MustCompile(fmt.Sprintf(`line %d: unknown key "network\.interface[".]`, line)).MatchString(fmt.Sprint(err)) {
		t.Errorf("want line %d and network.interface in:\n%v", line, err)
	}
}

// TestOneInterfaceOneProblem: an interface whose address does not parse is
// not also told its addresses repeat; another interface is still checked.
func TestOneInterfaceOneProblem(t *testing.T) {
	store, p := networkParams(t)
	s := store.Setting().Clone()
	s.Network.Interface = map[string]config.SettingInterface{
		"lan1": {IPs: []string{"10.0.0.1/24", "x", "10.0.0.1/24"}},
		"mgmt": {IPs: []string{"10.1.0.1/24", "10.1.0.1/24"}},
	}
	got := lines(s.Validate(p))
	if len(got) != 2 || !strings.Contains(got[0], `network.interface.lan1.ips[1] "x" is not a CIDR prefix`) ||
		!strings.Contains(got[1], `network.interface.mgmt.ips[1] "10.1.0.1/24" is the same prefix as [0]`) {
		t.Errorf("got %q", got)
	}
}

// TestRepeatsAmongWhatPassed: a route that fails its own checks is not then
// also a repeat; two good routes that repeat are.
func TestRepeatsAmongWhatPassed(t *testing.T) {
	store, p := networkParams(t)
	s := store.Setting().Clone()
	good := config.SettingRoute{Destination: "10.9.0.0/16", Gateway: "192.168.1.254", Interface: "mgmt"}
	bad := good
	bad.Gateway = "nowhere"
	s.Route = []config.SettingRoute{good, bad, bad, good}
	got := lines(s.Validate(p))
	if len(got) != 3 || !strings.HasPrefix(got[0], "route[1].gateway") || !strings.HasPrefix(got[1], "route[2].gateway") ||
		got[2] != "route[3] (10.9.0.0/16 via 192.168.1.254 on mgmt) is the same route as route[0]" {
		t.Errorf("got %q", got)
	}
}

// TestFiftyProblemsAtMost: past 50, the rest are counted on one last line.
func TestFiftyProblemsAtMost(t *testing.T) {
	store, p := networkParams(t)
	s := store.Setting().Clone()
	s.Route = nil
	for i := range 60 {
		s.Route = append(s.Route, config.SettingRoute{Destination: fmt.Sprintf("bad%d", i), Gateway: "1.1.1.1", Interface: "mgmt"})
	}
	err := s.Validate(p)
	got := lines(err)
	if len(got) != 51 || got[50] != "… and 10 more problems" || !strings.HasPrefix(got[49], "route[49]") {
		t.Errorf("%d lines, last %q", len(got), got[len(got)-1])
	}
	if list, n := config.List(err); len(list) != 50 || n != 60 {
		t.Errorf("List = %d of %d", len(list), n)
	}
}

// TestSectionsAfterAProblemAreStillChecked: problems in the network, routes,
// firewall, dns and services sections of one setting all come out, in that
// order.
func TestSectionsAfterAProblemAreStillChecked(t *testing.T) {
	store, p := firewallParams(t)
	s := store.Setting().Clone()
	s.Network.Interface = map[string]config.SettingInterface{"lan1": {MTU: 1}}
	s.Route = []config.SettingRoute{{Destination: "x"}}
	s.Firewall.Dnat = map[string]config.SettingDnat{"web": {Protocol: "sctp"}}
	s.DNS.Nameservers = []string{"y"}
	s.Service = map[string]config.SettingService{"nope": {}}
	got := lines(s.Validate(p))
	want := []string{"network.interface.lan1.mtu", "route[0].destination", "firewall.dnat.web.protocol",
		"dns.nameservers[0]", "service.nope is not declared"}
	if len(got) != len(want) {
		t.Fatalf("got %q", got)
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("line %d = %q, want %s…", i, got[i], want[i])
		}
	}
}

// TestEachVarOnItsOwn: ValidateVars reports every var that is wrong.
func TestEachVarOnItsOwn(t *testing.T) {
	store, _, _ := newStore(t)
	p := store.Params()
	var service string
	for _, name := range p.ServiceNames() {
		if len(p.Service[name].Vars) > 0 {
			service = name
			break
		}
	}
	if service == "" {
		t.Skip("no shipped service with vars")
	}
	vars := map[string]any{"bogus1": "x", "bogus2": "y"}
	err := p.ValidateVars(service, true, vars)
	containsAll(t, err, "vars.bogus1 is not declared", "vars.bogus2 is not declared")
	_, err = p.CoerceVars(service, map[string]string{"bogus1": "x", "bogus2": "y"})
	if len(lines(err)) != 2 {
		t.Errorf("CoerceVars: %v", err)
	}
}

// TestMissingMetricsAreOneProblem: routes to one destination without metrics
// are one problem, reported once at the first of them, as it was before
// problems were collected; a repeated metric is still one per route.
func TestMissingMetricsAreOneProblem(t *testing.T) {
	store, p := networkParams(t)
	s := store.Setting().Clone()
	route := func(gw string, metric int64) config.SettingRoute {
		return config.SettingRoute{Destination: "10.2.0.0/16", Gateway: gw, Interface: "mgmt", Metric: metric}
	}
	s.Route = []config.SettingRoute{route("192.168.1.1", 0), route("192.168.1.2", 0), route("192.168.1.3", 0)}
	if err := s.Validate(p); err == nil || err.Error() != "route[0]: 3 routes go to 10.2.0.0/16, so each of them needs a metric" {
		t.Errorf("got %v", err)
	}
	s.Route = []config.SettingRoute{route("192.168.1.1", 0), route("192.168.1.2", 10), route("192.168.1.3", 10), route("192.168.1.4", 10)}
	got := lines(s.Validate(p))
	if len(got) != 3 || got[0] != "route[0]: 4 routes go to 10.2.0.0/16, so each of them needs a metric" ||
		!strings.HasPrefix(got[1], "route[2].metric 10 is route[1]'s too") || !strings.HasPrefix(got[2], "route[3].metric 10 is route[1]'s too") {
		t.Errorf("got %q", got)
	}
}
