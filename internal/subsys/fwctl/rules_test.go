package fwctl

import (
	"context"
	"slices"
	"strings"
	"testing"

	"systemcore/internal/config"
	"systemcore/internal/platform/fake"
)

// netParams has mgmt on eth0 and lan on eth1, as an alternative name renders
// as its device.
func netParams() config.NetworkParams {
	return config.NetworkParams{Physical: map[string]config.PhysicalSpec{
		"mgmt": {Device: "eth0"}, "lan": {Device: "eth1"},
	}}
}

func withNet(c *Controller) *Controller {
	c.net = netParams()
	return c
}

func lines(payload string) []string {
	var out []string
	for _, l := range strings.Split(payload, "\n") {
		if strings.HasPrefix(l, "-A ") {
			out = append(out, l)
		}
	}
	return out
}

// TestInputInterfaces: the setting's list, or else what the params allow —
// its prefixes taken against the names the box knows — each ACCEPT per
// device, the DROP on all of them. A params list that matches nothing
// closes the port rather than opening it everywhere.
func TestInputInterfaces(t *testing.T) {
	fw, order := firewall()
	ssh := fw.Input["ssh"]
	ssh.Interfaces = []string{"mgmt", "v*"}
	fw.Input["ssh"] = ssh
	c, _, _ := newTest(t, fw, order)
	withNet(c)
	s := setting(true, map[string]config.SettingInput{"ssh": {Enabled: true, Sources: []string{"10.0.0.0/8"}, Interfaces: []string{"lan"}}})
	if got, want := lines(c.inputPayload(c.v4, s)), []string{
		"-A SYSTEMCORE -s 10.0.0.0/8 -i eth1 -p tcp --dport 22 -j ACCEPT",
		"-A SYSTEMCORE -p tcp --dport 22 -j DROP",
	}; !slices.Equal(got, want) {
		t.Errorf("the setting's list: %q", got)
	}

	s.Firewall.Input["ssh"] = config.SettingInput{Enabled: true}
	s.Network.Interface = map[string]config.SettingInterface{"v10": {}, "v20": {}, "w1": {}}
	if got, want := lines(c.inputPayload(c.v4, s)), []string{
		"-A SYSTEMCORE -i eth0 -p tcp --dport 22 -j ACCEPT",
		"-A SYSTEMCORE -i v10 -p tcp --dport 22 -j ACCEPT",
		"-A SYSTEMCORE -i v20 -p tcp --dport 22 -j ACCEPT",
		"-A SYSTEMCORE -p tcp --dport 22 -j DROP",
	}; !slices.Equal(got, want) {
		t.Errorf("what the params allow: %q", got)
	}

	ssh.Interfaces = []string{"x*"}
	fw.Input["ssh"] = ssh
	c, _, _ = newTest(t, fw, order)
	if got := lines(c.inputPayload(c.v4, s)); !slices.Equal(got, []string{"-A SYSTEMCORE -p tcp --dport 22 -j DROP"}) {
		t.Errorf("a list that matches nothing: %q", got)
	}
}

// TestInputPortRange: a ranged rule opens the port, or run, the setting
// picked.
func TestInputPortRange(t *testing.T) {
	fw, order := firewall()
	fw.Input["app"] = config.InputSpec{Protocol: "tcp", Ports: []any{"8000-8999"}}
	c, _, _ := newTest(t, fw, append(order, "app"))
	s := setting(true, map[string]config.SettingInput{"app": {Enabled: true, Port: 8080, PortEnd: 8089}})
	if got := lines(c.inputPayload(c.v4, s)); !slices.Equal(got, []string{
		"-A SYSTEMCORE -p tcp --dport 8080:8089 -j ACCEPT", "-A SYSTEMCORE -p tcp --dport 8080:8089 -j DROP",
	}) {
		t.Errorf("a run: %q", got)
	}
	s.Firewall.Input["app"] = config.SettingInput{Enabled: true, Port: 8443}
	if got := lines(c.inputPayload(c.v4, s)); !slices.Equal(got, []string{
		"-A SYSTEMCORE -p tcp --dport 8443 -j ACCEPT", "-A SYSTEMCORE -p tcp --dport 8443 -j DROP",
	}) {
		t.Errorf("one port: %q", got)
	}
}

func fwdSetting() *config.Setting {
	s := setting(true, nil)
	s.Network.Interface = map[string]config.SettingInterface{"br0": {Kind: config.KindBridge}, "v10": {Kind: config.KindVlan}}
	s.Firewall.Forward = map[string]config.SettingForward{
		"lan-out": {Enabled: true, In: "lan", Out: "mgmt", Sources: []string{"192.168.10.0/24", "fd10::/64"}},
		"web":     {Enabled: true, Out: "v10", Destinations: []string{"10.1.0.0/16"}, Protocol: "tcp", Port: 443, PortEnd: 450},
		"ping":    {Enabled: true, Protocol: "icmp"},
		"off":     {In: "lan"},
	}
	return s
}

// TestForwardPayload: established, dnat'd, each bridge, then the rules by
// name, split by family, with the name as a comment.
func TestForwardPayload(t *testing.T) {
	fw, order := firewall()
	c, _, _ := newTest(t, fw, order)
	withNet(c)
	s := fwdSetting()
	head := []string{
		"-A SYSTEMCORE-FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-A SYSTEMCORE-FORWARD -m conntrack --ctstate DNAT -j ACCEPT",
		"-A SYSTEMCORE-FORWARD -i br0 -o br0 -j ACCEPT",
	}
	if got, want := lines(c.forwardPayload(c.v4, s)), append(slices.Clone(head),
		"-A SYSTEMCORE-FORWARD -s 192.168.10.0/24 -i eth1 -o eth0 -m comment --comment lan-out -j ACCEPT",
		"-A SYSTEMCORE-FORWARD -p icmp -m comment --comment ping -j ACCEPT",
		"-A SYSTEMCORE-FORWARD -d 10.1.0.0/16 -o v10 -p tcp --dport 443:450 -m comment --comment web -j ACCEPT",
	); !slices.Equal(got, want) {
		t.Errorf("v4:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got, want := lines(c.forwardPayload(*c.v6, s)), append(slices.Clone(head),
		"-A SYSTEMCORE-FORWARD -s fd10::/64 -i eth1 -o eth0 -m comment --comment lan-out -j ACCEPT",
		"-A SYSTEMCORE-FORWARD -p ipv6-icmp -m comment --comment ping -j ACCEPT",
	); !slices.Equal(got, want) {
		t.Errorf("v6:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func natSetting() *config.Setting {
	s := setting(true, nil)
	s.Firewall.Dnat = map[string]config.SettingDnat{
		"web":   {Enabled: true, In: "mgmt", Protocol: "tcp", Port: 8080, To: "192.168.10.20", ToPort: 80, Sources: []string{"203.0.113.0/24"}},
		"games": {Enabled: true, Protocol: "udp", Port: 27000, PortEnd: 27015, To: "192.168.10.30"},
		"web6":  {Enabled: true, Protocol: "tcp", Port: 8443, To: "fd10::20", ToPort: 443},
	}
	s.Firewall.Snat = map[string]config.SettingSnat{
		"lan":   {Enabled: true, Out: "mgmt", Sources: []string{"192.168.10.0/24"}},
		"fixed": {Enabled: true, Out: "lan", To: "203.0.113.2"},
		"all":   {Enabled: true, Out: "v10"},
	}
	return s
}

// TestNatPayload: dnat only to this box's own addresses, by its to's family;
// snat by its to's, its sources', or both.
func TestNatPayload(t *testing.T) {
	fw, order := firewall()
	c, _, _ := newTest(t, fw, order)
	withNet(c)
	s := natSetting()
	got, any := c.natPayload(c.v4, s)
	want := []string{
		"-A SYSTEMCORE-DNAT -p udp -m addrtype --dst-type LOCAL --dport 27000:27015 -m comment --comment games -j DNAT --to-destination 192.168.10.30",
		"-A SYSTEMCORE-DNAT -s 203.0.113.0/24 -i eth0 -p tcp -m addrtype --dst-type LOCAL --dport 8080 -m comment --comment web -j DNAT --to-destination 192.168.10.20:80",
		"-A SYSTEMCORE-SNAT -o v10 -m comment --comment all -j MASQUERADE",
		"-A SYSTEMCORE-SNAT -o eth1 -m comment --comment fixed -j SNAT --to-source 203.0.113.2",
		"-A SYSTEMCORE-SNAT -s 192.168.10.0/24 -o eth0 -m comment --comment lan -j MASQUERADE",
	}
	if !any || !slices.Equal(lines(got), want) {
		t.Errorf("v4 (%v):\n%s\nwant:\n%s", any, strings.Join(lines(got), "\n"), strings.Join(want, "\n"))
	}
	got, _ = c.natPayload(*c.v6, s)
	want = []string{
		"-A SYSTEMCORE-DNAT -p tcp -m addrtype --dst-type LOCAL --dport 8443 -m comment --comment web6 -j DNAT --to-destination [fd10::20]:443",
		"-A SYSTEMCORE-SNAT -o v10 -m comment --comment all -j MASQUERADE",
	}
	if !slices.Equal(lines(got), want) {
		t.Errorf("v6:\n%s\nwant:\n%s", strings.Join(lines(got), "\n"), strings.Join(want, "\n"))
	}
	if _, any := c.natPayload(c.v4, setting(true, nil)); any {
		t.Error("no rules, yet the nat table would be touched")
	}
}

// TestNatComesAndGoes: the chains and jumps go in with the first nat rule
// and come out with the last, or with the firewall; without one the nat
// table is never written to.
func TestNatComesAndGoes(t *testing.T) {
	fw, order := firewall()
	fw.IP6Tables, fw.IP6TablesRestore = "", ""
	c, run, h := newTest(t, fw, order)
	withNet(c)
	ctx := context.Background()
	if err := c.Apply(ctx, natSetting()); err != nil {
		t.Fatal(err)
	}
	ls := run.Lines()
	for _, want := range []string{
		ipt + " -t nat -N SYSTEMCORE-DNAT",
		ipt + " -t nat -A PREROUTING -j SYSTEMCORE-DNAT",
		ipt + " -t nat -N SYSTEMCORE-SNAT",
		ipt + " -t nat -A POSTROUTING -j SYSTEMCORE-SNAT",
		iptR + " --noflush --table=nat",
	} {
		if !slices.Contains(ls, want) {
			t.Errorf("missing %q in\n  %s", want, strings.Join(ls, "\n  "))
		}
	}
	if !before(ls, ipt+" -P FORWARD DROP", ipt+" -t nat -N SYSTEMCORE-DNAT") {
		t.Error("nat before the policies were in place")
	}

	run.Reset()
	if err := c.Apply(ctx, setting(true, nil)); err != nil {
		t.Fatal(err)
	}
	if h.chains[ipt+" nat SYSTEMCORE-DNAT"] || h.chains[ipt+" nat SYSTEMCORE-SNAT"] ||
		h.rules[chainKey(ipt, "nat", "PREROUTING", []string{"-j", "SYSTEMCORE-DNAT"})] {
		t.Errorf("nat left behind: %v %v", h.chains, h.rules)
	}
	for _, l := range run.Lines() {
		if strings.Contains(l, "--table=nat") || strings.Contains(l, "-t nat -A") || strings.Contains(l, "-t nat -N") {
			t.Errorf("wrote to nat without a rule: %s", l)
		}
	}

	if err := c.Apply(ctx, natSetting()); err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, setting(false, nil)); err != nil {
		t.Fatal(err)
	}
	if len(h.chains) != 0 || len(h.rules) != 0 {
		t.Errorf("firewall off left %v %v", h.chains, h.rules)
	}
}

func before(ls []string, a, b string) bool {
	i, j := slices.Index(ls, a), slices.Index(ls, b)
	return i >= 0 && j >= 0 && i < j
}

// TestRefresh: nothing runs while the setting renders the same; a bridge
// that comes, or a failed last apply, applies again.
func TestRefresh(t *testing.T) {
	fw, order := firewall()
	c, run, h := newTest(t, fw, order)
	ctx := context.Background()
	s := setting(true, map[string]config.SettingInput{"ssh": {Enabled: true}})
	if err := c.Apply(ctx, s); err != nil {
		t.Fatal(err)
	}
	run.Reset()
	if err := c.Refresh(ctx, s); err != nil || len(run.Lines()) != 0 {
		t.Errorf("unchanged: %v, ran %q", err, run.Lines())
	}
	s.Network.Interface = map[string]config.SettingInterface{"br0": {Kind: config.KindBridge}}
	if err := c.Refresh(ctx, s); err != nil || !slices.Contains(run.Lines(), iptR+" --noflush --table=filter") {
		t.Errorf("a new bridge: %v, ran %q", err, run.Lines())
	}
	h.fail = func(call fake.Call) bool { return call.Name == iptR }
	if err := c.Apply(ctx, s); err == nil {
		t.Fatal("the apply did not fail")
	}
	h.fail = nil
	run.Reset()
	if err := c.Refresh(ctx, s); err != nil || len(run.Lines()) == 0 {
		t.Errorf("after a failure: %v, ran %q", err, run.Lines())
	}
}

// TestSctpRules: sctp input and forward rules are -p sctp with --dport, the
// same in both families (topic 21).
func TestSctpRules(t *testing.T) {
	fw, order := firewall()
	fw.Input["ngap"] = config.InputSpec{Protocol: "sctp", Port: 38412}
	fw.Input["ngapr"] = config.InputSpec{Protocol: "sctp", Ports: []any{"38412-38420"}}
	c, _, _ := newTest(t, fw, append(order, "ngap", "ngapr"))
	withNet(c)
	s := setting(true, map[string]config.SettingInput{
		"ngap":  {Enabled: true, Sources: []string{"10.9.0.0/24", "fd09::/64"}, Interfaces: []string{"lan"}},
		"ngapr": {Enabled: true, Port: 38414, PortEnd: 38416},
	})
	s.Firewall.Forward = map[string]config.SettingForward{"n2": {Enabled: true, Out: "mgmt", Protocol: "sctp", Port: 38412}}
	for _, tc := range []struct {
		f   family
		src string
	}{{c.v4, "10.9.0.0/24"}, {*c.v6, "fd09::/64"}} {
		got := lines(c.inputPayload(tc.f, s))
		for _, want := range []string{
			"-A SYSTEMCORE -s " + tc.src + " -i eth1 -p sctp --dport 38412 -j ACCEPT",
			"-A SYSTEMCORE -p sctp --dport 38412 -j DROP",
			"-A SYSTEMCORE -p sctp --dport 38414:38416 -j ACCEPT",
		} {
			if !slices.Contains(got, want) {
				t.Errorf("%s input lacks %q:\n%s", tc.f.name, want, strings.Join(got, "\n"))
			}
		}
		if got := lines(c.forwardPayload(tc.f, s)); !slices.Contains(got,
			"-A SYSTEMCORE-FORWARD -o eth0 -p sctp --dport 38412 -m comment --comment n2 -j ACCEPT") {
			t.Errorf("%s forward:\n%s", tc.f.name, strings.Join(got, "\n"))
		}
	}
}

// TestSctpFailureNamesTheModule: an sctp rule the host refuses says the kernel
// needs xt_sctp; another rule says nothing of it.
func TestSctpFailureNamesTheModule(t *testing.T) {
	fw, order := firewall()
	fw.IP6Tables, fw.IP6TablesRestore = "", ""
	fw.Input["ngap"] = config.InputSpec{Protocol: "sctp", Port: 38412}
	c, _, h := newTest(t, fw, append(order, "ngap"))
	h.fail = func(call fake.Call) bool {
		return strings.Contains(call.Stdin, " -p sctp ") || strings.Contains(call.Stdin, "--dport 22 ")
	}
	err := c.Apply(context.Background(), setting(true, map[string]config.SettingInput{"ngap": {Enabled: true}}))
	if err == nil || !strings.Contains(err.Error(), "rebuild SYSTEMCORE chain: firewall.input.ngap is refused: simulated (the setting has sctp rules, which need the kernel module xt_sctp)") {
		t.Errorf("with sctp: %v", err)
	}
	err = c.Apply(context.Background(), setting(true, map[string]config.SettingInput{"ssh": {Enabled: true}}))
	if err == nil || strings.Contains(err.Error(), "xt_sctp") {
		t.Errorf("without sctp: %v", err)
	}
}
