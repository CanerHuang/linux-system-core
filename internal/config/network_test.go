package config_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"systemcore/internal/config"
)

// networkParams is the shipped params with two more alternative names — lan1
// on eth1, and lock on eth2 with control = false — and room for three VLANs
// and two bridges.
func networkParams(t *testing.T) (*config.Store, *config.Params) {
	t.Helper()
	store, _, _ := newStore(t)
	p := store.Params()
	off := false
	p.Network.Physical["lan1"] = config.PhysicalSpec{Device: "eth1"}
	p.Network.Physical["lock"] = config.PhysicalSpec{Device: "eth2", Control: &off}
	p.Network.Vlan = config.KindLimit{Max: 3}
	p.Network.Bridge = config.KindLimit{Max: 2}
	return store, p
}

func TestResolveNetworkNames(t *testing.T) {
	_, p := networkParams(t)
	for _, tc := range []struct {
		name string
		want config.NetName
		ok   bool
	}{
		{"mgmt", config.NetName{Device: "eth0", Alias: true, Control: true}, true},
		{"lock", config.NetName{Device: "eth2", Alias: true, Control: false}, true},
		{"enp7s0", config.NetName{Device: "enp7s0", Control: true}, true},
		{"eth0", config.NetName{}, false}, // answers to mgmt only
	} {
		got, ok := p.Network.Resolve(tc.name)
		if got != tc.want || ok != tc.ok {
			t.Errorf("Resolve(%q) = %+v, %v; want %+v, %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
	// The shipped mgmt writes control = true; lan1 leaves it out.
	if !p.Network.Physical["lan1"].Controlled() {
		t.Error("control left out should mean true")
	}
}

// TestNetworkSettingRules covers the setting-side rules for physical, VLAN and
// bridge entries. Each case replaces the setting's interfaces and routes.
func TestNetworkSettingRules(t *testing.T) {
	type ifcs = map[string]config.SettingInterface
	vlan := func(parent string, id int) config.SettingInterface {
		return config.SettingInterface{Kind: config.KindVlan, Parent: parent, VlanID: id}
	}
	bridge := func(ports ...string) config.SettingInterface {
		return config.SettingInterface{Kind: config.KindBridge, Ports: ports}
	}
	bridgeOf := bridge
	withMTU := func(ifc config.SettingInterface, mtu int) config.SettingInterface {
		ifc.MTU = mtu
		return ifc
	}
	withIPs := func(ifc config.SettingInterface, ips ...string) config.SettingInterface {
		ifc.IPs = ips
		return ifc
	}
	route := func(iface string) []config.SettingRoute {
		return []config.SettingRoute{{Destination: "10.9.0.0/16", Gateway: "192.168.1.254", Interface: iface}}
	}

	for _, tc := range []struct {
		name   string
		ifcs   ifcs
		routes []config.SettingRoute
		limits func(p *config.Params)
		want   string // "" = accepted
		hide   string // must not appear in the error
	}{
		{name: "a NIC without an alternative name, by its device",
			ifcs: ifcs{"enp7s0": withIPs(config.SettingInterface{}, "10.1.0.1/24")}},
		{name: "the device behind an alternative name",
			ifcs: ifcs{"eth0": {}}, want: "network.interface.eth0: there is no interface by that name", hide: "mgmt"},
		{name: "a key the kernel would refuse",
			ifcs: ifcs{"a;b": {}}, want: `network.interface key "a;b" must be letters`},
		{name: "unknown kind",
			ifcs: ifcs{"x0": {Kind: "bond"}}, want: `network.interface.x0.kind "bond" must be "vlan" or "bridge"`},
		{name: "a physical entry with vlan fields",
			ifcs: ifcs{"enp7s0": {Parent: "mgmt"}}, want: "network.interface.enp7s0: parent, vlan_id and ports belong to a vlan or bridge"},

		{name: "vlans on a NIC, on a locked NIC, on a bridge, and one as a port",
			ifcs: ifcs{
				"vlan100": vlan("mgmt", 100),
				"vlan5":   vlan("lock", 5),
				"br0":     bridge("lan1", "enp7s0", "vlan101"),
				"vlan101": vlan("mgmt", 101),
			}},
		{name: "a vlan on a bridge",
			ifcs: ifcs{"br0": bridge("lan1"), "vlan200": vlan("br0", 200)}},
		{name: "the same id on two parents",
			ifcs: ifcs{"a100": vlan("mgmt", 100), "b100": vlan("lan1", 100)}},
		{name: "a vlan named like an alternative name",
			ifcs: ifcs{"mgmt": vlan("lan1", 1)}, want: "network.interface.mgmt: the name is taken by [network.physical.mgmt]"},
		{name: "a vlan named like a hidden device",
			ifcs: ifcs{"eth0": vlan("lan1", 1)}, want: "network.interface.eth0: this name cannot be used", hide: "mgmt"},
		{name: "a vlan without a parent",
			ifcs: ifcs{"v1": {Kind: config.KindVlan, VlanID: 1}}, want: "network.interface.v1.parent is required"},
		{name: "a vlan on a hidden device",
			ifcs: ifcs{"v1": vlan("eth0", 1)}, want: `network.interface.v1.parent "eth0": there is no interface by that name`, hide: "mgmt"},
		{name: "a vlan on a vlan",
			ifcs: ifcs{"v1": vlan("mgmt", 1), "v2": vlan("v1", 2)}, want: `network.interface.v2.parent "v1" is a vlan`},
		{name: "a vlan on a bridge port",
			ifcs: ifcs{"br0": bridge("lan1"), "v1": vlan("lan1", 1)}, want: `network.interface.v1.parent "lan1" is a port of br0`},
		{name: "vlan id 0",
			ifcs: ifcs{"v1": vlan("mgmt", 0)}, want: "network.interface.v1.vlan_id 0 is outside 1..4094"},
		{name: "vlan id 4095",
			ifcs: ifcs{"v1": vlan("mgmt", 4095)}, want: "network.interface.v1.vlan_id 4095 is outside 1..4094"},
		{name: "one id twice on a parent",
			ifcs: ifcs{"a": vlan("mgmt", 7), "b": vlan("mgmt", 7)}, want: "network.interface.b.vlan_id 7 on mgmt is already network.interface.a"},
		{name: "a vlan with ports",
			ifcs: ifcs{"v1": {Kind: config.KindVlan, Parent: "mgmt", VlanID: 1, Ports: []string{"lan1"}}}, want: "network.interface.v1.ports: a vlan has no ports"},
		{name: "a vlan above its parent's mtu",
			ifcs: ifcs{"mgmt": withMTU(config.SettingInterface{}, 1500), "v1": withMTU(vlan("mgmt", 1), 9000)},
			want: "network.interface.v1.mtu 9000 is larger than the mtu 1500 of its parent mgmt"},
		{name: "a vlan at or below its parent's mtu",
			ifcs: ifcs{"mgmt": withMTU(config.SettingInterface{}, 9000), "v1": withMTU(vlan("mgmt", 1), 9000)}},

		{name: "a bridge with no ports",
			ifcs: ifcs{"br0": bridge()}},
		{name: "a bridge with vlan fields",
			ifcs: ifcs{"br0": {Kind: config.KindBridge, VlanID: 3}}, want: "network.interface.br0: parent and vlan_id belong to a vlan, not a bridge"},
		{name: "a bridge as a port",
			ifcs: ifcs{"br0": bridge("br1"), "br1": bridge()}, want: `network.interface.br0.ports[0] "br1" is a bridge`},
		{name: "a port listed twice",
			ifcs: ifcs{"br0": bridge("lan1", "lan1")}, want: `network.interface.br0.ports[1] "lan1" is listed twice`},
		{name: "a port in two bridges",
			ifcs: ifcs{"br0": bridge("lan1"), "br1": bridge("lan1")}, want: `network.interface.br1.ports[0] "lan1" is already a port of br0`},
		{name: "a locked NIC as a port",
			ifcs: ifcs{"br0": bridge("lock")}, want: `network.interface.br0.ports[0] "lock" has control = false`},
		{name: "a hidden device as a port",
			ifcs: ifcs{"br0": bridge("eth0")}, want: `network.interface.br0.ports[0] "eth0": there is no interface by that name`, hide: "mgmt"},
		{name: "a vlan on a bridge as a port",
			ifcs: ifcs{"br0": bridge(), "br1": bridge("v1"), "v1": vlan("br0", 1)},
			want: `network.interface.br1.ports[0] "v1" is a vlan on br0; a vlan on a bridge cannot be a bridge port`},
		{name: "a port with addresses",
			ifcs: ifcs{"br0": bridge("lan1"), "lan1": withIPs(config.SettingInterface{}, "10.1.0.1/24")},
			want: "network.interface.lan1 is a port of br0 and takes no ips or mtu"},
		{name: "a port with an mtu",
			ifcs: ifcs{"br0": bridge("lan1"), "lan1": withMTU(config.SettingInterface{}, 9000)},
			want: "network.interface.lan1 is a port of br0 and takes no ips or mtu"},
		{name: "a bridge mtu above a vlan port's parent",
			ifcs: ifcs{"mgmt": withMTU(config.SettingInterface{}, 1500), "v1": vlan("mgmt", 1), "br0": withMTU(bridge("v1"), 9000)},
			want: "network.interface.br0.mtu 9000 is larger than the mtu 1500 of mgmt, the parent of its port v1"},

		{name: "vlans turned off",
			ifcs: ifcs{"v1": vlan("mgmt", 1)}, limits: func(p *config.Params) { p.Network.Vlan.Max = 0 },
			want: "network.interface: vlan interfaces are not available on this box ([network.vlan] max is 0)"},
		{name: "more bridges than allowed",
			ifcs: ifcs{"br0": bridge(), "br1": bridge()}, limits: func(p *config.Params) { p.Network.Bridge.Max = 1 },
			want: "network.interface: 2 bridge interfaces, more than the 1 [network.bridge] allows"},

		{name: "a name [network.discover].hide matches",
			ifcs: ifcs{"docker0": {}}, limits: hideDocker,
			want: "network.interface.docker0: the name is hidden by [network.discover].hide"},
		// hide keeps out devices that exist on their own; what the setting
		// creates is not one of them.
		{name: "a vlan named like a hidden name",
			ifcs: ifcs{"br-x": vlan("mgmt", 1)}, limits: hideDocker},
		{name: "a vlan on a bridge named like a hidden name",
			ifcs: ifcs{"br-lan": bridgeOf(), "v1": vlan("br-lan", 1)}, limits: hideDocker},
		{name: "everything hidden, and a bridge of the setting's own",
			ifcs:   ifcs{"br0": bridgeOf("lan1"), "v1": vlan("br0", 1)},
			limits: func(p *config.Params) { p.Network.Discover.Hide = []string{"*"} }},
		{name: "a loopback address",
			ifcs: ifcs{"lo": withIPs(config.SettingInterface{}, "127.0.0.1/8")},
			want: `network.interface.lo.ips[0] "127.0.0.1/8" is a loopback address`},
		{name: "a v6 loopback address",
			ifcs: ifcs{"lo": withIPs(config.SettingInterface{}, "10.9.0.1/32", "::1/128")},
			want: `network.interface.lo.ips[1] "::1/128" is a loopback address`},
		{name: "another address on lo",
			ifcs: ifcs{"lo": withIPs(config.SettingInterface{}, "10.9.0.1/32")}},
		{name: "a vlan on a hidden name",
			ifcs: ifcs{"v1": vlan("docker0", 1)}, limits: hideDocker,
			want: `network.interface.v1.parent "docker0": the name is hidden by [network.discover].hide`},
		{name: "a hidden name as a port",
			ifcs: ifcs{"br0": bridge("br-x")}, limits: hideDocker,
			want: `network.interface.br0.ports[0] "br-x": the name is hidden by [network.discover].hide`},
		{name: "hide does not reach an alternative name or its device",
			ifcs:   ifcs{"mgmt": withIPs(config.SettingInterface{}, "10.1.0.1/24")},
			limits: func(p *config.Params) { p.Network.Discover.Hide = []string{"mgmt", "eth*"} }},

		{name: "a route on a vlan",
			ifcs: ifcs{"v1": withIPs(vlan("mgmt", 1), "192.168.1.1/24")}, routes: route("v1")},
		{name: "a route on an alternative name without an entry",
			ifcs: ifcs{}, routes: route("lan1")},
		{name: "a route on a name with no entry",
			ifcs: ifcs{}, routes: route("enp7s0"),
			want: `route[0].interface "enp7s0" is neither an alternative name from the params file nor an interface in the setting`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, p := networkParams(t)
			if tc.limits != nil {
				tc.limits(p)
			}
			s := store.Setting().Clone()
			s.Network.Interface = tc.ifcs
			s.Route = tc.routes
			err := s.Validate(p)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("rejected: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %v, want it to contain %q", err, tc.want)
			case tc.hide != "" && err != nil && strings.Contains(err.Error(), tc.hide):
				t.Errorf("%v gives away %q", err, tc.hide)
			}
		})
	}
}

func hideDocker(p *config.Params) { p.Network.Discover.Hide = []string{"docker0", "br-*"} }

func TestDiscoverDefaults(t *testing.T) {
	var d config.DiscoverParams
	for _, kind := range []string{"physical", "loopback", "veth"} {
		if !d.Lists(kind) {
			t.Errorf("no kinds should list every kind, %s too", kind)
		}
	}
	d.Kinds = []string{"physical"}
	if d.Lists("veth") || !d.Lists("physical") {
		t.Error("kinds = [physical] should list physical NICs only")
	}
	d.Hide = []string{"*"}
	if !d.Hides("eth0") {
		t.Error(`hide = ["*"] should hide everything`)
	}
	d.Hide = []string{"docker0", "veth*"}
	for name, want := range map[string]bool{"docker0": true, "docker1": false, "veth": true, "veth12ab": true, "eth0": false} {
		if got := d.Hides(name); got != want {
			t.Errorf("Hides(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestPhysicalParamsRules(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(p *config.Params)
		want string
	}{
		{"an alternative name the kernel would refuse", func(p *config.Params) {
			p.Network.Physical["a b"] = config.PhysicalSpec{Device: "eth3"}
		}, `network.physical key "a b" must be letters`},
		{"a negative max", func(p *config.Params) { p.Network.Vlan.Max = -1 },
			"network.vlan.max -1 is negative"},
		{"a kind that is not a word", func(p *config.Params) { p.Network.Discover.Kinds = []string{"Veth"} },
			`network.discover.kinds[0] "Veth" must be a link kind`},
		{"a kind twice", func(p *config.Params) { p.Network.Discover.Kinds = []string{"physical", "veth", "physical"} },
			`network.discover.kinds[2] "physical" is the same as [0]`},
		{"hide everything", func(p *config.Params) { p.Network.Discover.Hide = []string{"*"} }, ""},
		{"a star inside a hide name", func(p *config.Params) { p.Network.Discover.Hide = []string{"br*x"} },
			`network.discover.hide[0] "br*x": "*" may only end a name`},
		{"a hide name twice", func(p *config.Params) { p.Network.Discover.Hide = []string{"veth*", "veth*"} },
			`network.discover.hide[1] "veth*" is the same as [0]`},
		{"kinds and hide written out", func(p *config.Params) {
			p.Network.Discover = config.DiscoverParams{Kinds: []string{"physical", "veth", "bond"}, Hide: []string{"docker0", "br-*"}}
		}, ""},
		{"no alternative names at all", func(p *config.Params) {
			p.Network.Physical = nil
			p.DefaultSetting.Network.Interface = nil
			p.DefaultSetting.Route = nil
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, p := networkParams(t)
			tc.edit(p)
			err := p.Validate()
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("rejected: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestTakeoverRules(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(p *config.Params)
		want string
	}{
		{"the shipped five", func(*config.Params) {}, ""},
		{"none at all", func(p *config.Params) { p.Network.Takeover = nil }, ""},
		{"no action", func(p *config.Params) {
			p.Network.Takeover["x"] = config.TakeoverSpec{Unit: "x.service"}
		}, `network.takeover.x.action is required`},
		{"an unknown action", func(p *config.Params) {
			p.Network.Takeover["x"] = config.TakeoverSpec{Unit: "x.service", Action: "stop"}
		}, `network.takeover.x.action "stop" must be "disable" or "mask"`},
		{"a unit twice", func(p *config.Params) {
			p.Network.Takeover["x"] = config.TakeoverSpec{Unit: "networking.service", Action: "mask"}
		}, `.unit "networking.service" is also network.takeover.`},
		{"a service's unit", func(p *config.Params) {
			p.Network.Takeover["x"] = config.TakeoverSpec{Unit: "ssh.service", Action: "disable"}
		}, `network.takeover.x.unit "ssh.service" is service.ssh's unit`},
		{"a unit systemctl would read as an option", func(p *config.Params) {
			p.Network.Takeover["x"] = config.TakeoverSpec{Unit: "-H.service", Action: "mask"}
		}, `must not begin with '-'`},
		{"a name the header scan cannot see", func(p *config.Params) {
			p.Network.Takeover["a b"] = config.TakeoverSpec{Unit: "x.service", Action: "mask"}
		}, `network.takeover.a b: the name must be`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, p := networkParams(t)
			tc.edit(p)
			err := p.Validate()
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("rejected: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestTakeoverKeepsFileOrder: units are taken over in the order they are
// written, which is not their names' order.
func TestTakeoverKeepsFileOrder(t *testing.T) {
	_, p := networkParams(t)
	want := []string{"networkmanager", "network-manager", "ifupdown", "networkd", "ifupdown-hotplug"}
	if got := p.TakeoverNames(); !slices.Equal(got, want) {
		t.Errorf("TakeoverNames() = %q, want %q", got, want)
	}
	if tpl := p.Network.Takeover["ifupdown-hotplug"]; !tpl.Template() {
		t.Error("ifup@.service is not seen as a template")
	}
	if p.Network.Takeover["networkd"].Template() {
		t.Error("systemd-networkd.service is seen as a template")
	}
}

// TestRouteMetrics: one route to a destination may leave its metric to the
// kernel; two or more each need a metric of their own.
func TestRouteMetrics(t *testing.T) {
	route := func(dst, gw string, metric int64) config.SettingRoute {
		return config.SettingRoute{Destination: dst, Gateway: gw, Interface: "mgmt", Metric: metric}
	}
	for _, tc := range []struct {
		name   string
		routes []config.SettingRoute
		want   string
	}{
		{"one route, no metric", []config.SettingRoute{route("0.0.0.0/0", "192.168.1.1", 0)}, ""},
		{"a main and a backup", []config.SettingRoute{route("0.0.0.0/0", "192.168.1.1", 10), route("0.0.0.0/0", "192.168.1.2", 20)}, ""},
		{"two without metrics", []config.SettingRoute{route("0.0.0.0/0", "192.168.1.1", 0), route("0.0.0.0/0", "192.168.1.2", 0)},
			"route[0]: 2 routes go to 0.0.0.0/0, so each of them needs a metric"},
		{"one of two without", []config.SettingRoute{route("0.0.0.0/0", "192.168.1.1", 10), route("0.0.0.0/0", "192.168.1.2", 0)},
			"route[1]: 2 routes go to 0.0.0.0/0, so each of them needs a metric"},
		{"the same metric twice", []config.SettingRoute{route("0.0.0.0/0", "192.168.1.1", 10), route("0.0.0.0/0", "192.168.1.2", 10)},
			"route[1].metric 10 is route[0]'s too; routes to 0.0.0.0/0 need different metrics"},
		// The destination is compared as the network the kernel stores.
		{"one network written two ways", []config.SettingRoute{route("10.0.0.0/8", "192.168.1.1", 0), route("10.1.2.3/8", "192.168.1.2", 0)},
			"2 routes go to 10.0.0.0/8"},
		{"v4 and v6 defaults are two destinations", []config.SettingRoute{route("0.0.0.0/0", "192.168.1.1", 0), route("::/0", "2001:db8::1", 0)}, ""},
		{"a metric above 32 bits", []config.SettingRoute{route("0.0.0.0/0", "192.168.1.1", 1<<32)},
			"route[0].metric 4294967296 is outside 1..4294967295"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, p := networkParams(t)
			s := store.Setting().Clone()
			s.Network.Interface = map[string]config.SettingInterface{"mgmt": {IPs: []string{"192.168.1.150/24", "2001:db8::150/64"}}}
			s.Route = tc.routes
			err := s.Validate(p)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("rejected: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestEnabledIsWrittenOnlyWhenFalse: true is the default, so the file carries
// enabled only for a disabled interface, however it got its value.
func TestEnabledIsWrittenOnlyWhenFalse(t *testing.T) {
	store, _ := networkParams(t)
	on, off := true, false
	s := store.Setting().Clone()
	s.Network.Interface = map[string]config.SettingInterface{
		"mgmt": {Enabled: &on, IPs: []string{"192.168.1.150/24"}},
		"eth3": {Enabled: &off},
	}
	raw, err := s.Clone().Encode()
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	mgmt := text[strings.Index(text, "[network.interface.mgmt]"):]
	if i := strings.Index(mgmt[1:], "\n["); i >= 0 {
		mgmt = mgmt[:i+1]
	}
	if strings.Contains(mgmt, "enabled") || strings.Count(text, "enabled = false") != 1 {
		t.Errorf("encoded:\n%s", raw)
	}
	if !s.Network.Interface["mgmt"].On() || s.Network.Interface["eth3"].On() {
		t.Error("On() does not read Enabled")
	}
}

func intp(v int) *int { return &v }

func TestKernelParamsRules(t *testing.T) {
	for _, tc := range []struct {
		name string
		k    config.KernelParams
		want string
	}{
		{"none written", config.KernelParams{}, ""},
		{"all four", config.KernelParams{IPv6Forwarding: intp(1), RPFilter: intp(2), IgnoreRoutesWithLinkdown: intp(1), KeepAddrOnDown: intp(0)}, ""},
		{"rp_filter beyond loose", config.KernelParams{RPFilter: intp(3)}, "network.kernel.rp_filter 3 must be 0, 1 or 2"},
		{"a negative one", config.KernelParams{KeepAddrOnDown: intp(-1)}, "network.kernel.keep_addr_on_down -1 must be 0 or 1"},
		{"forwarding 2", config.KernelParams{IPv6Forwarding: intp(2)}, "network.kernel.ipv6_forwarding 2 must be 0 or 1"},
		{"linkdown 7", config.KernelParams{IgnoreRoutesWithLinkdown: intp(7)}, "network.kernel.ignore_routes_with_linkdown 7 must be 0 or 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, p := networkParams(t)
			p.Network.Kernel = tc.k
			err := p.Validate()
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("rejected: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestKernelParamsTellUnsetFromZero: a value written as 0 is a value; a line
// left out is nil, and the shipped file writes none.
func TestKernelParamsTellUnsetFromZero(t *testing.T) {
	store, paramsPath, _ := newStore(t)
	if k := store.Params().Network.Kernel; k != (config.KernelParams{}) {
		t.Errorf("shipped [network.kernel] = %+v, want nothing written", k)
	}
	raw, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, "\n[network.kernel]\nrp_filter = 2\nkeep_addr_on_down = 0\n"...)
	if err := os.WriteFile(paramsPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := config.New(paramsPath, filepath.Join(t.TempDir(), "setting.toml"))
	if err != nil {
		t.Fatal(err)
	}
	k := s.Params().Network.Kernel
	if k.RPFilter == nil || *k.RPFilter != 2 || k.KeepAddrOnDown == nil || *k.KeepAddrOnDown != 0 ||
		k.IPv6Forwarding != nil || k.IgnoreRoutesWithLinkdown != nil {
		t.Errorf("decoded %+v", k)
	}
}

func TestKernelSettingRules(t *testing.T) {
	type ifcs = map[string]config.SettingInterface
	v6route := []config.SettingRoute{{Destination: "fd09::/48", Gateway: "fd01::1", Interface: "lan1"}}
	for _, tc := range []struct {
		name   string
		ifcs   ifcs
		routes []config.SettingRoute
		want   string
	}{
		{name: "all three",
			ifcs: ifcs{"lan1": {IPForward: intp(1), AcceptRA: intp(2), DisableIPv6: intp(0), IPs: []string{"fd01::2/64"}}}},
		{name: "zeros",
			ifcs: ifcs{"lan1": {IPForward: intp(0), AcceptRA: intp(0), DisableIPv6: intp(0)}}},
		{name: "ip_forward 2",
			ifcs: ifcs{"lan1": {IPForward: intp(2)}}, want: "network.interface.lan1.ip_forward 2 must be 0 or 1"},
		{name: "accept_ra 3",
			ifcs: ifcs{"lan1": {AcceptRA: intp(3)}}, want: "network.interface.lan1.accept_ra 3 must be 0, 1 or 2"},
		{name: "disable_ipv6 -1",
			ifcs: ifcs{"lan1": {DisableIPv6: intp(-1)}}, want: "network.interface.lan1.disable_ipv6 -1 must be 0 or 1"},
		{name: "an IPv6 address with IPv6 off",
			ifcs: ifcs{"lan1": {DisableIPv6: intp(1), IPs: []string{"192.168.5.1/24", "fd01::2/64"}}},
			want: `network.interface.lan1.ips[1] "fd01::2/64" is an IPv6 address, and disable_ipv6 = 1 turns IPv6 off on it`},
		{name: "IPv4 only with IPv6 off",
			ifcs: ifcs{"lan1": {DisableIPv6: intp(1), IPs: []string{"192.168.5.1/24"}}}},
		{name: "an IPv6 route on an interface with IPv6 off",
			ifcs: ifcs{"lan1": {DisableIPv6: intp(1)}}, routes: v6route,
			want: "route[0]: fd09::/48 is an IPv6 route, and network.interface.lan1.disable_ipv6 = 1 turns IPv6 off on it"},
		{name: "an IPv6 route with IPv6 on",
			ifcs: ifcs{"lan1": {DisableIPv6: intp(0), IPs: []string{"fd01::2/64"}}}, routes: v6route},
		{name: "on a bridge port",
			ifcs: ifcs{"br0": {Kind: config.KindBridge, Ports: []string{"lan1"}}, "lan1": {DisableIPv6: intp(1), IPForward: intp(1)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, p := networkParams(t)
			s := store.Setting().Clone()
			s.Network.Interface = tc.ifcs
			s.Route = tc.routes
			err := s.Validate(p)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("rejected: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestKernelFieldsAreWrittenOnlyWhenSet: 0 is written as 0, a field left out
// is not written, and Clone does not share the values.
func TestKernelFieldsAreWrittenOnlyWhenSet(t *testing.T) {
	store, _ := networkParams(t)
	s := store.Setting().Clone()
	s.Network.Interface = map[string]config.SettingInterface{
		"mgmt": {IPs: []string{"192.168.1.150/24"}},
		"lan1": {IPForward: intp(0), AcceptRA: intp(2)},
	}
	c := s.Clone()
	*s.Network.Interface["lan1"].IPForward = 1
	if *c.Network.Interface["lan1"].IPForward != 0 {
		t.Error("Clone shares ip_forward")
	}
	raw, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "ip_forward = 0") || !strings.Contains(text, "accept_ra = 2") ||
		strings.Contains(text, "disable_ipv6") || strings.Count(text, "ip_forward") != 1 {
		t.Errorf("encoded:\n%s", raw)
	}
	if err := store.Validate(raw); err != nil {
		t.Errorf("the encoded setting does not validate: %v", err)
	}
}

// TestReservedNames: all and default are the kernel's, in every place that
// takes an interface name; the prefixes all* and default* are beginnings of
// names, and fine.
func TestReservedNames(t *testing.T) {
	type ifcs = map[string]config.SettingInterface
	const msg = "no interface can have it"
	for _, name := range []string{"all", "default"} {
		for where, edit := range map[string]func(p *config.Params, s *config.Setting){
			"alias": func(p *config.Params, _ *config.Setting) {
				p.Network.Physical[name] = config.PhysicalSpec{Device: "eth9"}
			},
			"device": func(p *config.Params, _ *config.Setting) {
				p.Network.Physical["lan9"] = config.PhysicalSpec{Device: name}
			},
			"hide": func(p *config.Params, _ *config.Setting) { p.Network.Discover.Hide = []string{name} },
			"forward list": func(p *config.Params, _ *config.Setting) {
				p.Firewall.Forward.Interfaces = []string{"mgmt", name}
			},
			"snat list": func(p *config.Params, _ *config.Setting) { p.Firewall.Snat.Interfaces = []string{name} },
			"input list": func(p *config.Params, _ *config.Setting) {
				in := p.Firewall.Input["ssh"]
				in.Interfaces = []string{name}
				p.Firewall.Input["ssh"] = in
			},
			"default setting": func(p *config.Params, _ *config.Setting) {
				p.DefaultSetting.Network.Interface[name] = config.SettingInterface{Kind: config.KindBridge}
			},
			"setting bridge": func(_ *config.Params, s *config.Setting) {
				s.Network.Interface[name] = config.SettingInterface{Kind: config.KindBridge}
			},
			"setting vlan": func(_ *config.Params, s *config.Setting) {
				s.Network.Interface[name] = config.SettingInterface{Kind: config.KindVlan, Parent: "mgmt", VlanID: 5}
			},
			"setting NIC": func(_ *config.Params, s *config.Setting) { s.Network.Interface[name] = config.SettingInterface{} },
			"bridge port": func(_ *config.Params, s *config.Setting) {
				s.Network.Interface["br0"] = config.SettingInterface{Kind: config.KindBridge, Ports: []string{name}}
			},
			"vlan parent": func(_ *config.Params, s *config.Setting) {
				s.Network.Interface["v5"] = config.SettingInterface{Kind: config.KindVlan, Parent: name, VlanID: 5}
			},
			"forward rule": func(_ *config.Params, s *config.Setting) {
				s.Firewall.Forward = map[string]config.SettingForward{"x": {Enabled: true, In: name}}
			},
			"dnat rule": func(_ *config.Params, s *config.Setting) {
				s.Firewall.Dnat = map[string]config.SettingDnat{"x": {Enabled: true, In: name, Protocol: "tcp", Port: 80, To: "192.0.2.1"}}
			},
			"snat rule": func(_ *config.Params, s *config.Setting) {
				s.Firewall.Snat = map[string]config.SettingSnat{"x": {Enabled: true, Out: name}}
			},
			"input rule": func(_ *config.Params, s *config.Setting) {
				s.Firewall.Input["ssh"] = config.SettingInput{Enabled: true, Interfaces: []string{name}}
			},
		} {
			store, p := networkParams(t)
			p.Firewall.Forward.Max, p.Firewall.Dnat.Max, p.Firewall.Snat.Max = 8, 8, 8
			s := store.Setting().Clone()
			if s.Network.Interface == nil {
				s.Network.Interface = ifcs{}
			}
			edit(p, s)
			err := p.Validate()
			if err == nil {
				err = s.Validate(p)
			}
			if err == nil || !strings.Contains(err.Error(), msg) || !strings.Contains(err.Error(), `"`+name+`"`) {
				t.Errorf("%s %q: %v", where, name, err)
			}
			t.Chdir("internal/config")
		}

		// A prefix is the beginning of a name, and so is a longer name.
		store, p := networkParams(t)
		p.Network.Discover.Hide = []string{name + "*"}
		p.Firewall.Forward.Interfaces = []string{name + "*"}
		p.Firewall.Snat.Interfaces = []string{name + "x"}
		if err := p.Validate(); err != nil {
			t.Errorf("%s*: %v", name, err)
		}
		s := store.Setting().Clone()
		s.Network.Interface[name+"1"] = config.SettingInterface{Kind: config.KindBridge}
		if err := s.Validate(p); err != nil {
			t.Errorf("%s1: %v", name, err)
		}
		t.Chdir("internal/config")
	}
}
