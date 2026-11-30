package config_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"systemcore/internal/config"
)

// firewallParams is networkParams with a ranged input rule "app" next to the
// shipped fixed ones, and the shipped rule limits.
func firewallParams(t *testing.T) (*config.Store, *config.Params) {
	t.Helper()
	store, p := networkParams(t)
	p.Firewall.Input["app"] = config.InputSpec{Protocol: "tcp", Ports: []any{"8000-8099", int64(8100)}, Control: true}
	return store, p
}

func expect(t *testing.T, err error, want string) {
	t.Helper()
	switch {
	case want == "" && err != nil:
		t.Errorf("rejected: %v", err)
	case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
		t.Errorf("got %v, want it to contain %q", err, want)
	}
}

func TestFirewallParamsRules(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(p *config.Params)
		want string
	}{
		{"the shipped limits", func(*config.Params) {}, ""},
		{"a port list", func(p *config.Params) { p.Firewall.Dnat.Ports = []any{int64(80), int64(443), "8000-8100"} }, ""},
		{"ports that overlap", func(p *config.Params) { p.Firewall.Dnat.Ports = []any{"8000-8100", int64(8050)} },
			"firewall.dnat.ports: 8000-8100 and 8050 overlap"},
		{"a range backwards", func(p *config.Params) { p.Firewall.Dnat.Ports = []any{"90-80"} },
			`firewall.dnat.ports[0] "90-80" must be ports within 1..65535`},
		{"port 0", func(p *config.Params) { p.Firewall.Dnat.Ports = []any{int64(0)} },
			"firewall.dnat.ports[0] 0 is outside 1..65535"},
		{"a word", func(p *config.Params) { p.Firewall.Dnat.Ports = []any{"http"} },
			`firewall.dnat.ports[0] "http" must be a port or "start-end"`},
		{"a negative max", func(p *config.Params) { p.Firewall.Snat.Max = -1 }, "firewall.snat.max -1 is negative"},
		{"interfaces with a prefix", func(p *config.Params) { p.Firewall.Forward.Interfaces = []string{"lan1", "vlan*"} }, ""},
		{"a star alone", func(p *config.Params) { p.Firewall.Forward.Interfaces = []string{"*"} },
			`firewall.forward.interfaces[0] "*": "*" may only end a name`},
		{"the device behind an alternative name", func(p *config.Params) { p.Firewall.Snat.Interfaces = []string{"eth1"} },
			`firewall.snat.interfaces[0] "eth1": there is no interface by that name`},
		{"a name twice", func(p *config.Params) { p.Firewall.Snat.Interfaces = []string{"lan1", "lan1"} },
			`firewall.snat.interfaces[1] "lan1" is the same as [0]`},
		{"an input rule's interfaces", func(p *config.Params) {
			spec := p.Firewall.Input["ssh"]
			spec.Interfaces = []string{"mgmt", "eth9", "vlan*"}
			p.Firewall.Input["ssh"] = spec
		}, ""},
		{"port and ports", func(p *config.Params) {
			p.Firewall.Input["app"] = config.InputSpec{Protocol: "tcp", Port: 80, Ports: []any{int64(81)}}
		}, "firewall.input.app: protocol tcp takes port (a fixed port) or ports"},
		{"neither", func(p *config.Params) { p.Firewall.Input["app"] = config.InputSpec{Protocol: "udp"} },
			"firewall.input.app: protocol udp takes port (a fixed port) or ports"},
		{"icmp with ports", func(p *config.Params) {
			p.Firewall.Input["app"] = config.InputSpec{Protocol: "icmp", Ports: []any{int64(1)}}
		}, "firewall.input.app: icmp takes no port"},
		{"a ranged rule over a fixed port", func(p *config.Params) {
			p.Firewall.Input["app"] = config.InputSpec{Protocol: "tcp", Ports: []any{"1-1000"}}
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, p := firewallParams(t)
			tc.edit(p)
			expect(t, p.Validate(), tc.want)
		})
	}
}

// TestFirewallParamsDecode: a port list mixes integers and strings, and the
// shipped file has the three limit tables with nothing in their lists.
func TestFirewallParamsDecode(t *testing.T) {
	store, paramsPath, _ := newStore(t)
	fw := store.Params().Firewall
	if fw.Forward.Max != 32 || fw.Dnat.Max != 32 || fw.Snat.Max != 8 || !fw.Forward.Controlled() ||
		len(fw.Dnat.Ports) != 0 || len(fw.Forward.Interfaces) != 0 || len(fw.Snat.Interfaces) != 0 {
		t.Errorf("shipped limits %+v %+v %+v", fw.Forward, fw.Dnat, fw.Snat)
	}
	raw, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}
	raw = regexp.MustCompile(`(?m)^ports\s*=\s*\[\]`).ReplaceAll(raw, []byte(`ports = [80, 443, "8000-8100"]`))
	raw = append(raw, "\n[firewall.input.app]\nprotocol = \"tcp\"\nports = [\"9000-9099\"]\ncontrol = true\n"...)
	if err := os.WriteFile(paramsPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := config.New(paramsPath, filepath.Join(t.TempDir(), "setting.toml"))
	if err != nil {
		t.Fatal(err)
	}
	fw = s.Params().Firewall
	if got := fw.Dnat.PortRanges(); len(got) != 3 || got[2] != (config.PortRange{Start: 8000, End: 8100}) {
		t.Errorf("dnat ports %v", got)
	}
	if app := fw.Input["app"]; !app.Ranged() || app.PortRanges()[0] != (config.PortRange{Start: 9000, End: 9099}) {
		t.Errorf("app = %+v", app)
	}
}

func TestInputSettingRules(t *testing.T) {
	type inputs = map[string]config.SettingInput
	world := []string{"0.0.0.0/0"}
	for _, tc := range []struct {
		name   string
		inputs inputs
		params func(p *config.Params)
		want   string
	}{
		{name: "no sources is allowed", inputs: inputs{"ssh": {Enabled: true}}},
		{name: "interfaces by alternative name and entry",
			inputs: inputs{"ssh": {Enabled: true, Interfaces: []string{"mgmt", "v10"}}}},
		{name: "an interface with no entry",
			inputs: inputs{"ssh": {Enabled: true, Interfaces: []string{"eth7"}}},
			want:   `firewall.input.ssh.interfaces[0] "eth7" is neither an alternative name`},
		{name: "the device behind an alternative name",
			inputs: inputs{"ssh": {Enabled: true, Interfaces: []string{"eth0"}}},
			want:   `firewall.input.ssh.interfaces[0] "eth0": there is no interface by that name`},
		{name: "an interface the params file does not allow",
			inputs: inputs{"ssh": {Enabled: true, Interfaces: []string{"lan1"}}},
			params: func(p *config.Params) {
				spec := p.Firewall.Input["ssh"]
				spec.Interfaces = []string{"mgmt", "v*"}
				p.Firewall.Input["ssh"] = spec
			},
			want: `firewall.input.ssh.interfaces[0] "lan1" is not one the params file allows this rule on (mgmt, v*)`},
		{name: "a prefix the params file allows",
			inputs: inputs{"ssh": {Enabled: true, Interfaces: []string{"v10"}}},
			params: func(p *config.Params) {
				spec := p.Firewall.Input["ssh"]
				spec.Interfaces = []string{"mgmt", "v*"}
				p.Firewall.Input["ssh"] = spec
			}},
		{name: "an interface twice",
			inputs: inputs{"ssh": {Enabled: true, Interfaces: []string{"mgmt", "mgmt"}}},
			want:   `firewall.input.ssh.interfaces[1] "mgmt" is the same as [0]`},
		{name: "a port picked from the range",
			inputs: inputs{"app": {Enabled: true, Port: 8050, PortEnd: 8100, Sources: world}}},
		{name: "a ranged rule enabled without a port",
			inputs: inputs{"app": {Enabled: true}},
			want:   "firewall.input.app.port is required: the params file gives this rule the range 8000-8099, 8100"},
		{name: "a ranged rule disabled without a port",
			inputs: inputs{"app": {}}},
		{name: "a port outside the range",
			inputs: inputs{"app": {Enabled: true, Port: 8090, PortEnd: 8101}},
			want:   "firewall.input.app: port 8090-8101 is outside the range 8000-8099, 8100"},
		{name: "port_end below port",
			inputs: inputs{"app": {Enabled: true, Port: 8050, PortEnd: 8040}},
			want:   "firewall.input.app.port_end 8040 is below port 8050"},
		{name: "a port on a fixed rule",
			inputs: inputs{"ssh": {Enabled: true, Port: 22}},
			want:   "firewall.input.ssh: the params file fixes this rule's port at 22; it is not set here"},
		{name: "a port on icmp",
			inputs: inputs{"icmp": {Enabled: true, Port: 1}},
			want:   "firewall.input.icmp: icmp takes no port"},
		{name: "two rules on one port",
			inputs: inputs{"https": {Enabled: true}, "app": {Enabled: true, Port: 8000}},
			params: func(p *config.Params) {
				p.Firewall.Input["app"] = config.InputSpec{Protocol: "tcp", Ports: []any{"1-9000"}}
			},
		},
		{name: "a picked port on an open fixed one",
			inputs: inputs{"https": {Enabled: true}, "app": {Enabled: true, Port: 400, PortEnd: 500}},
			params: func(p *config.Params) {
				p.Firewall.Input["app"] = config.InputSpec{Protocol: "tcp", Ports: []any{"1-9000"}}
			},
			want: "firewall.input.app and firewall.input.https open overlapping tcp ports: 400-500 and 443"},
		{name: "the same port on a disabled rule",
			inputs: inputs{"https": {}, "app": {Enabled: true, Port: 443}},
			params: func(p *config.Params) {
				p.Firewall.Input["app"] = config.InputSpec{Protocol: "tcp", Ports: []any{"1-9000"}}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, p := firewallParams(t)
			if tc.params != nil {
				tc.params(p)
			}
			s := store.Setting().Clone()
			s.Network.Interface = map[string]config.SettingInterface{"v10": {Kind: config.KindVlan, Parent: "mgmt", VlanID: 10}}
			s.Firewall.Input = tc.inputs
			expect(t, s.Validate(p), tc.want)
		})
	}
}

func TestForwardRules(t *testing.T) {
	type rules = map[string]config.SettingForward
	lanOut := config.SettingForward{Enabled: true, In: "lan1", Out: "mgmt", Sources: []string{"192.168.10.0/24"}}
	for _, tc := range []struct {
		name   string
		rules  rules
		params func(p *config.Params)
		want   string
	}{
		{name: "a plain rule", rules: rules{"lan-out": lanOut}},
		{name: "everything left out", rules: rules{"all": {Enabled: true}}},
		{name: "not available", rules: rules{"lan-out": lanOut}, params: func(p *config.Params) { p.Firewall.Forward.Max = 0 },
			want: "firewall.forward: forward rules are not available on this box ([firewall.forward] max is 0)"},
		{name: "over max", rules: rules{"a": lanOut, "b": lanOut}, params: func(p *config.Params) { p.Firewall.Forward.Max = 1 },
			want: "firewall.forward: 2 rules, more than the 1 [firewall.forward] allows"},
		{name: "a name with a space", rules: rules{"lan out": lanOut},
			want: "firewall.forward.lan out: a rule name is 1-32 letters"},
		{name: "an interface with no entry", rules: rules{"x": {In: "eth7"}},
			want: `firewall.forward.x.in "eth7" is neither an alternative name`},
		{name: "a list that leaves out out", rules: rules{"x": {In: "lan1"}},
			params: func(p *config.Params) { p.Firewall.Forward.Interfaces = []string{"lan1", "mgmt"} },
			want:   "firewall.forward.x.out is required: [firewall.forward].interfaces limits the interfaces"},
		{name: "a name the list does not have", rules: rules{"x": {In: "lan1", Out: "v10"}},
			params: func(p *config.Params) { p.Firewall.Forward.Interfaces = []string{"lan1", "mgmt"} },
			want:   `firewall.forward.x.out "v10" is not in [firewall.forward].interfaces (lan1, mgmt)`},
		{name: "a prefix in the list", rules: rules{"x": {In: "lan1", Out: "v10"}},
			params: func(p *config.Params) { p.Firewall.Forward.Interfaces = []string{"lan1", "v*"} }},
		{name: "a source twice", rules: rules{"x": {Sources: []string{"10.0.0.0/8", "10.0.0.0/8"}}},
			want: `firewall.forward.x.sources[1] "10.0.0.0/8" is the same prefix as [0]`},
		{name: "no family in common", rules: rules{"x": {Sources: []string{"10.0.0.0/8"}, Destinations: []string{"fd00::/8"}}},
			want: "firewall.forward.x: sources and destinations have no address family in common"},
		{name: "one family in common", rules: rules{"x": {Sources: []string{"10.0.0.0/8", "fd01::/16"}, Destinations: []string{"fd00::/8"}}}},
		{name: "a port without a protocol", rules: rules{"x": {Port: 443}},
			want: "firewall.forward.x: a port needs protocol tcp, udp or sctp"},
		{name: "icmp", rules: rules{"x": {Protocol: "icmp"}}},
		{name: "sctp", rules: rules{"x": {Protocol: "sctp", Port: 38412}}},
		{name: "gre", rules: rules{"x": {Protocol: "gre"}},
			want: `firewall.forward.x.protocol "gre" must be tcp, udp, sctp or icmp`},
		{name: "a port run", rules: rules{"x": {Protocol: "tcp", Port: 443, PortEnd: 450}}},
		{name: "port_end alone", rules: rules{"x": {Protocol: "tcp", PortEnd: 450}},
			want: "firewall.forward.x.port_end needs port"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, p := firewallParams(t)
			if tc.params != nil {
				tc.params(p)
			}
			s := store.Setting().Clone()
			s.Network.Interface = map[string]config.SettingInterface{"v10": {Kind: config.KindVlan, Parent: "mgmt", VlanID: 10}}
			s.Firewall.Forward = tc.rules
			expect(t, s.Validate(p), tc.want)
		})
	}
}

func TestDnatRules(t *testing.T) {
	type rules = map[string]config.SettingDnat
	web := config.SettingDnat{Enabled: true, In: "mgmt", Protocol: "tcp", Port: 8080, To: "192.168.10.20", ToPort: 80}
	with := func(d config.SettingDnat, edit func(*config.SettingDnat)) config.SettingDnat {
		edit(&d)
		return d
	}
	for _, tc := range []struct {
		name   string
		rules  rules
		params func(p *config.Params)
		want   string
	}{
		{name: "a plain rule", rules: rules{"web": web}},
		{name: "no protocol", rules: rules{"web": with(web, func(d *config.SettingDnat) { d.Protocol = "" })},
			want: `firewall.dnat.web.protocol "" must be tcp or udp`},
		{name: "no port", rules: rules{"web": with(web, func(d *config.SettingDnat) { d.Port = 0 })},
			want: "firewall.dnat.web.port is required"},
		{name: "no to", rules: rules{"web": with(web, func(d *config.SettingDnat) { d.To = "" })},
			want: `firewall.dnat.web.to "" is not an IP address`},
		{name: "to_port with a range", rules: rules{"web": with(web, func(d *config.SettingDnat) { d.PortEnd = 8090 })},
			want: "firewall.dnat.web: to_port goes with a single port"},
		{name: "a source of the other family", rules: rules{"web": with(web, func(d *config.SettingDnat) { d.Sources = []string{"fd00::/8"} })},
			want: `firewall.dnat.web.sources[0] "fd00::/8" is not of to's address family`},
		{name: "IPv6", rules: rules{"web": with(web, func(d *config.SettingDnat) { d.To, d.Sources = "fd00::20", []string{"fd01::/16"} })}},
		{name: "a port the list has", rules: rules{"web": web},
			params: func(p *config.Params) { p.Firewall.Dnat.Ports = []any{int64(80), "8000-8100"} }},
		{name: "a port the list lacks", rules: rules{"web": web},
			params: func(p *config.Params) { p.Firewall.Dnat.Ports = []any{int64(80), int64(443)} },
			want:   "firewall.dnat.web: port 8080 is not among the ports [firewall.dnat].ports allows (80, 443)"},
		{name: "a range across two items", rules: rules{"web": with(web, func(d *config.SettingDnat) { d.PortEnd, d.ToPort = 8150, 0 })},
			params: func(p *config.Params) { p.Firewall.Dnat.Ports = []any{"8000-8100", "8101-8200"} }},
		{name: "a range past the list", rules: rules{"web": with(web, func(d *config.SettingDnat) { d.PortEnd, d.ToPort = 8150, 0 })},
			params: func(p *config.Params) { p.Firewall.Dnat.Ports = []any{"8000-8100", "8102-8200"} },
			want:   "firewall.dnat.web: port 8080-8150 is not among the ports"},
		{name: "the daemon's gRPC port", rules: rules{"web": with(web, func(d *config.SettingDnat) { d.Port, d.PortEnd, d.ToPort = 30000, 30100, 0 })},
			want: "firewall.dnat.web: port 30000-30100 covers 30051, the port the daemon serves gRPC on"},
		{name: "the gRPC port over udp", rules: rules{"web": with(web, func(d *config.SettingDnat) { d.Protocol, d.Port = "udp", 30051 })}},
		{name: "two rules on one port and interface",
			rules: rules{"a": web, "b": with(web, func(d *config.SettingDnat) { d.To = "192.168.10.21" })},
			want:  "firewall.dnat.a and firewall.dnat.b forward overlapping tcp ports on the same interface: 8080 and 8080"},
		{name: "one of them on every interface",
			rules: rules{"a": web, "b": with(web, func(d *config.SettingDnat) { d.In = "" })},
			want:  "firewall.dnat.a and firewall.dnat.b forward overlapping tcp ports"},
		{name: "the same port for IPv4 and IPv6, topic 9 lab",
			rules: rules{"web8080": web, "web6": with(web, func(d *config.SettingDnat) { d.To = "fd09:1::2" })}},
		{name: "the same port twice for IPv6",
			rules: rules{"a6": with(web, func(d *config.SettingDnat) { d.To = "fd09:1::2" }),
				"b6": with(web, func(d *config.SettingDnat) { d.To = "fd09:1::3" })},
			want: "firewall.dnat.a6 and firewall.dnat.b6 forward overlapping tcp ports on the same interface: 8080 and 8080"},
		{name: "on two interfaces",
			rules: rules{"a": web, "b": with(web, func(d *config.SettingDnat) { d.In = "lan1" })}},
		{name: "one of them disabled",
			rules: rules{"a": web, "b": with(web, func(d *config.SettingDnat) { d.Enabled = false })}},
		{name: "not available", rules: rules{"web": web}, params: func(p *config.Params) { p.Firewall.Dnat = config.DnatLimit{} },
			want: "firewall.dnat: dnat rules are not available on this box"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, p := firewallParams(t)
			if tc.params != nil {
				tc.params(p)
			}
			s := store.Setting().Clone()
			s.Firewall.Dnat = tc.rules
			expect(t, s.Validate(p), tc.want)
		})
	}
}

func TestSnatRules(t *testing.T) {
	type rules = map[string]config.SettingSnat
	for _, tc := range []struct {
		name   string
		rules  rules
		params func(p *config.Params)
		want   string
	}{
		{name: "masquerade", rules: rules{"lan": {Enabled: true, Out: "mgmt", Sources: []string{"192.168.10.0/24"}}}},
		{name: "to a fixed address", rules: rules{"lan": {Enabled: true, Out: "mgmt", To: "203.0.113.2"}}},
		{name: "no out", rules: rules{"lan": {Enabled: true}}, want: "firewall.snat.lan.out is required"},
		{name: "an out the list lacks", rules: rules{"lan": {Out: "lan1"}},
			params: func(p *config.Params) { p.Firewall.Snat.Interfaces = []string{"mgmt", "wan*"} },
			want:   `firewall.snat.lan.out "lan1" is not in [firewall.snat].interfaces (mgmt, wan*)`},
		{name: "a source of the other family", rules: rules{"lan": {Out: "mgmt", To: "203.0.113.2", Sources: []string{"fd00::/8"}}},
			want: `firewall.snat.lan.sources[0] "fd00::/8" is not of to's address family`},
		{name: "to not an address", rules: rules{"lan": {Out: "mgmt", To: "203.0.113.0/24"}},
			want: `firewall.snat.lan.to "203.0.113.0/24" is not an IP address`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, p := firewallParams(t)
			if tc.params != nil {
				tc.params(p)
			}
			s := store.Setting().Clone()
			s.Firewall.Snat = tc.rules
			expect(t, s.Validate(p), tc.want)
		})
	}
}

// TestFirewallRulesInTheFile: the three tables are written only when the
// setting has rules, round-trip, and Clone shares nothing.
func TestFirewallRulesInTheFile(t *testing.T) {
	store, p := firewallParams(t)
	s := store.Setting().Clone()
	raw, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "firewall.forward") || strings.Contains(string(raw), "firewall.dnat") {
		t.Errorf("a setting without rules writes the tables:\n%s", raw)
	}
	s.Firewall.Forward = map[string]config.SettingForward{"lan-out": {Enabled: true, Out: "mgmt", Sources: []string{"192.168.10.0/24"}}}
	s.Firewall.Dnat = map[string]config.SettingDnat{"web": {Enabled: true, Protocol: "tcp", Port: 8080, To: "192.168.10.20", ToPort: 80}}
	s.Firewall.Snat = map[string]config.SettingSnat{"lan": {Enabled: true, Out: "mgmt"}}
	c := s.Clone()
	s.Firewall.Forward["lan-out"].Sources[0] = "10.0.0.0/8"
	if c.Firewall.Forward["lan-out"].Sources[0] != "192.168.10.0/24" {
		t.Error("Clone shares a forward rule's sources")
	}
	raw, err = c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"[firewall.forward.lan-out]", "[firewall.dnat.web]", "to_port = 80", "[firewall.snat.lan]"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("encoded lacks %q:\n%s", want, raw)
		}
	}
	// The store holds the shipped params: mgmt is the one alternative name.
	if err := store.Validate(raw); err != nil {
		t.Errorf("the encoded setting does not load: %v", err)
	}
	_ = p
}

// TestSctpInputRules: an sctp input rule is written as a tcp or udp one —
// fixed or ranged, with interfaces and sources — and its ports overlap only
// other sctp rules' (topic 21).
func TestSctpInputRules(t *testing.T) {
	for _, tc := range []struct {
		name   string
		specs  map[string]config.InputSpec
		inputs map[string]config.SettingInput
		want   string
	}{
		{name: "a fixed port",
			specs:  map[string]config.InputSpec{"ngap": {Protocol: "sctp", Port: 38412, Control: true}},
			inputs: map[string]config.SettingInput{"ngap": {Enabled: true, Interfaces: []string{"lan1"}, Sources: []string{"10.9.0.0/24", "fd09::/64"}}}},
		{name: "a ranged port",
			specs:  map[string]config.InputSpec{"ngap": {Protocol: "sctp", Ports: []any{"38412-38420"}, Control: true}},
			inputs: map[string]config.SettingInput{"ngap": {Enabled: true, Port: 38412, PortEnd: 38415}}},
		{name: "no port",
			specs: map[string]config.InputSpec{"ngap": {Protocol: "sctp"}},
			want:  "firewall.input.ngap: protocol sctp takes port (a fixed port) or ports"},
		{name: "the same port as a tcp rule",
			specs:  map[string]config.InputSpec{"ngap": {Protocol: "sctp", Port: 22}},
			inputs: map[string]config.SettingInput{"ngap": {Enabled: true}, "ssh": {Enabled: true}}},
		{name: "two sctp rules on one port",
			specs: map[string]config.InputSpec{"ngap": {Protocol: "sctp", Port: 38412}, "ngap2": {Protocol: "sctp", Port: 38412}},
			want:  "firewall.input.ngap2: sctp/38412 already covered by firewall.input.ngap"},
		{name: "a picked port on an sctp rule's",
			specs: map[string]config.InputSpec{"ngap": {Protocol: "sctp", Port: 38412},
				"app": {Protocol: "sctp", Ports: []any{"38000-39000"}}},
			inputs: map[string]config.SettingInput{"ngap": {Enabled: true}, "app": {Enabled: true, Port: 38410, PortEnd: 38413}},
			want:   "firewall.input.app and firewall.input.ngap open overlapping sctp ports: 38410-38413 and 38412"},
		{name: "a protocol not listed",
			specs: map[string]config.InputSpec{"esp": {Protocol: "esp"}},
			want:  `firewall.input.esp: unknown protocol "esp" (expected tcp, udp, sctp or icmp)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, p := firewallParams(t)
			for name, spec := range tc.specs {
				p.Firewall.Input[name] = spec
			}
			err := p.Validate()
			if err == nil && tc.inputs != nil {
				s := store.Setting().Clone()
				s.Firewall.Input = tc.inputs
				err = s.Validate(p)
			}
			expect(t, err, tc.want)
		})
	}
}

// TestSctpDnatRefused: dnat stays tcp and udp; an SCTP association carries
// its addresses inside the packets, where translation does not reach them.
func TestSctpDnatRefused(t *testing.T) {
	store, p := firewallParams(t)
	s := store.Setting().Clone()
	s.Firewall.Dnat = map[string]config.SettingDnat{"ngap": {Enabled: true, Protocol: "sctp", Port: 38412, To: "192.168.10.20"}}
	expect(t, s.Validate(p), `firewall.dnat.ngap.protocol "sctp" must be tcp or udp`)
}
