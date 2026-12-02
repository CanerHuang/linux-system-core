package fwctl

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"systemcore/internal/config"
	"systemcore/internal/platform/fake"
)

const (
	ipt   = "/usr/sbin/iptables"
	iptR  = "/usr/sbin/iptables-restore"
	ip6t  = "/usr/sbin/ip6tables"
	ip6tR = "/usr/sbin/ip6tables-restore"
)

// firewall is a params block with the shipped tools and three rules declared
// out of alphabetical order, so a test can tell declaration order from a sort.
func firewall() (config.FirewallParams, []string) {
	return config.FirewallParams{
		IPTables: ipt, IPTablesRestore: iptR, IP6Tables: ip6t, IP6TablesRestore: ip6tR,
		Input: map[string]config.InputSpec{
			"ssh":  {Protocol: "tcp", Port: 22},
			"icmp": {Protocol: "icmp"},
			"snmp": {Protocol: "udp", Port: 161},
		},
	}, []string{"ssh", "icmp", "snmp"}
}

func setting(enabled bool, inputs map[string]config.SettingInput) *config.Setting {
	return &config.Setting{Firewall: config.SettingFirewall{Enabled: enabled, Input: inputs}}
}

// host is a stateful stand-in for iptables: it remembers which INPUT rules and
// chains exist, so -C answers what earlier -I / -A / -D calls left behind.
// fail, when set, decides first whether a call errors.
type host struct {
	rules    map[string]bool
	chains   map[string]bool
	policies map[string]string // by binary and chain
	// contents is what each chain holds, by binary, table and chain, as the
	// last restore left it.
	contents map[string]string
	fail     func(c fake.Call) bool
}

func newHost() *host {
	return &host{rules: map[string]bool{}, chains: map[string]bool{}, policies: map[string]string{}, contents: map[string]string{}}
}

// restored puts what a restore's stdin declares into the chains it names.
func (h *host) restored(bin, tbl, stdin string) {
	bin = strings.TrimSuffix(bin, "-restore")
	for _, line := range strings.Split(stdin, "\n") {
		if rest, ok := strings.CutPrefix(line, ":"); ok {
			name := strings.Fields(rest)[0]
			h.chains[bin+" "+tbl+" "+name] = true
			h.contents[bin+" "+tbl+" "+name] = ""
		}
	}
	for _, line := range strings.Split(stdin, "\n") {
		if rest, ok := strings.CutPrefix(line, "-A "); ok {
			name, rule, _ := strings.Cut(rest, " ")
			h.contents[bin+" "+tbl+" "+name] += rule + "\n"
		}
	}
}

// chain is what a chain of IPv4's holds.
func (h *host) chain(bin, name string) string { return h.contents[bin+" filter "+name] }

// ruleKey is a rule on filter's INPUT; chainKey one on any built-in chain.
func ruleKey(bin string, rule []string) string { return chainKey(bin, "filter", "INPUT", rule) }

func chainKey(bin, tbl, from string, rule []string) string {
	return bin + " " + tbl + " " + from + " " + strings.Join(rule, " ")
}

func (h *host) handle(c fake.Call) ([]byte, error) {
	exit1 := fake.ExitError(c.Name, c.Args, 1, "simulated")
	if h.fail != nil && h.fail(c) {
		return nil, exit1
	}
	a, tbl := c.Args, "filter"
	if len(a) > 2 && a[0] == "-t" {
		tbl, a = a[1], a[2:]
	}
	switch a[0] {
	case "-C":
		if !h.rules[chainKey(c.Name, tbl, a[1], a[2:])] {
			return nil, exit1
		}
	case "-I":
		h.rules[chainKey(c.Name, tbl, a[1], a[3:])] = true
	case "-A":
		h.rules[chainKey(c.Name, tbl, a[1], a[2:])] = true
	case "-D":
		if !h.rules[chainKey(c.Name, tbl, a[1], a[2:])] {
			return nil, exit1
		}
		delete(h.rules, chainKey(c.Name, tbl, a[1], a[2:]))
	case "--noflush":
		h.restored(c.Name, strings.TrimPrefix(a[1], "--table="), c.Stdin)
	case "-P":
		h.policies[c.Name+" "+a[1]] = a[2]
	case "-S", "-F":
		if tbl == "filter" && (a[1] == "INPUT" || a[1] == "FORWARD") && a[0] == "-S" {
			pol := h.policies[c.Name+" "+a[1]]
			if pol == "" {
				pol = "ACCEPT"
			}
			out := "-P " + a[1] + " " + pol + "\n"
			for rule := range h.rules {
				if r, ok := strings.CutPrefix(rule, c.Name+" filter "+a[1]+" "); ok {
					out += "-A " + a[1] + " " + r + "\n"
				}
			}
			return []byte(out), nil
		}
		if !h.chains[c.Name+" "+tbl+" "+a[1]] {
			return nil, exit1
		}
	case "-N":
		h.chains[c.Name+" "+tbl+" "+a[1]] = true
	case "-X":
		delete(h.chains, c.Name+" "+tbl+" "+a[1])
	}
	return nil, nil
}

// The payloads, as one string each, for the tests that compare them.
func (c *Controller) inputPayload(f family, s *config.Setting) string {
	return c.inputSection(f, s).payload(nil)
}

func (c *Controller) forwardPayload(f family, s *config.Setting) string {
	return c.forwardSection(f, s).payload(nil)
}

func (c *Controller) natPayload(f family, s *config.Setting) (string, bool) {
	sec := c.natSection(f, s)
	return sec.payload(nil), len(sec.entries) > 0
}

func newTest(t *testing.T, fw config.FirewallParams, order []string) (*Controller, *fake.Runner, *host) {
	t.Helper()
	h := newHost()
	run := &fake.Runner{Handle: h.handle}
	return newController(fw, order, run), run, h
}

// TestPayload pins the restore input for every row of the enabled/sources
// table, both families, in declaration order. Empty sources are every
// source (topic 9): ACCEPT for anyone, both families, then the DROP.
func TestPayload(t *testing.T) {
	fw, order := firewall()
	for _, tc := range []struct {
		name   string
		inputs map[string]config.SettingInput
		v4, v6 []string
	}{
		{
			name:   "disabled rules emit nothing",
			inputs: map[string]config.SettingInput{"ssh": {Enabled: false, Sources: []string{"0.0.0.0/0"}}},
		},
		{
			name: "enabled with no sources is open to every source in both families",
			inputs: map[string]config.SettingInput{
				"ssh":  {Enabled: true},
				"icmp": {Enabled: true, Sources: []string{}},
			},
			v4: []string{"-p tcp --dport 22 -j ACCEPT", "-p tcp --dport 22 -j DROP", "-p icmp -j ACCEPT", "-p icmp -j DROP"},
			v6: []string{"-p tcp --dport 22 -j ACCEPT", "-p tcp --dport 22 -j DROP", "-p ipv6-icmp -j ACCEPT", "-p ipv6-icmp -j DROP"},
		},
		{
			name:   "v4 world open leaves v6 closed",
			inputs: map[string]config.SettingInput{"snmp": {Enabled: true, Sources: []string{"0.0.0.0/0"}}},
			v4:     []string{"-s 0.0.0.0/0 -p udp --dport 161 -j ACCEPT", "-p udp --dport 161 -j DROP"},
			v6:     []string{"-p udp --dport 161 -j DROP"},
		},
		{
			name: "mixed sources split by family, v6 written canonically",
			inputs: map[string]config.SettingInput{"ssh": {Enabled: true, Sources: []string{
				"10.0.0.0/8", "fd00::/8", "192.168.1.0/24", "2001:0DB8::/32",
			}}},
			v4: []string{
				"-s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT",
				"-s 192.168.1.0/24 -p tcp --dport 22 -j ACCEPT",
				"-p tcp --dport 22 -j DROP",
			},
			v6: []string{
				"-s fd00::/8 -p tcp --dport 22 -j ACCEPT",
				"-s 2001:db8::/32 -p tcp --dport 22 -j ACCEPT",
				"-p tcp --dport 22 -j DROP",
			},
		},
		{
			name: "icmp closes with a DROP too",
			inputs: map[string]config.SettingInput{"icmp": {Enabled: true, Sources: []string{
				"0.0.0.0/0", "::/0",
			}}},
			v4: []string{"-s 0.0.0.0/0 -p icmp -j ACCEPT", "-p icmp -j DROP"},
			v6: []string{"-s ::/0 -p ipv6-icmp -j ACCEPT", "-p ipv6-icmp -j DROP"},
		},
		{
			name: "declaration order, not name order",
			inputs: map[string]config.SettingInput{
				"snmp": {Enabled: true, Sources: []string{"10.0.0.0/8"}},
				"icmp": {Enabled: true, Sources: []string{"10.0.0.0/8"}},
				"ssh":  {Enabled: true, Sources: []string{"10.0.0.0/8"}},
			},
			v4: []string{
				"-s 10.0.0.0/8 -p tcp --dport 22 -j ACCEPT", "-p tcp --dport 22 -j DROP",
				"-s 10.0.0.0/8 -p icmp -j ACCEPT", "-p icmp -j DROP",
				"-s 10.0.0.0/8 -p udp --dport 161 -j ACCEPT", "-p udp --dport 161 -j DROP",
			},
			v6: []string{"-p tcp --dport 22 -j DROP", "-p ipv6-icmp -j DROP", "-p udp --dport 161 -j DROP"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _, _ := newTest(t, fw, order)
			s := setting(true, tc.inputs)
			if got, want := c.inputPayload(c.v4, s), restoreInput(tc.v4); got != want {
				t.Errorf("v4 payload:\n%s\nwant:\n%s", got, want)
			}
			if got, want := c.inputPayload(*c.v6, s), restoreInput(tc.v6); got != want {
				t.Errorf("v6 payload:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func restoreInput(rules []string) string {
	var b strings.Builder
	b.WriteString("*filter\n:SYSTEMCORE - [0:0]\n")
	for _, r := range rules {
		b.WriteString("-A SYSTEMCORE " + r + "\n")
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

// TestApplyOpensBeforeLocking is the INV-06 sequence on a fresh host: base
// rules, chain, jump, restore — and the policies strictly last.
func TestApplyOpensBeforeLocking(t *testing.T) {
	fw, order := firewall()
	c, run, _ := newTest(t, fw, order)
	s := setting(true, map[string]config.SettingInput{"ssh": {Enabled: true, Sources: []string{"0.0.0.0/0"}}})
	if err := c.Apply(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	want := slices.Concat(freshBuild(ipt, iptR, v4BaseLines()), freshBuild(ip6t, ip6tR, v6BaseLines()))
	if got := run.Lines(); !slices.Equal(got, want) {
		t.Errorf("command sequence:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	var restores []string
	for _, call := range run.Calls() {
		if call.Name == iptR || call.Name == ip6tR {
			restores = append(restores, call.Stdin)
		}
	}
	if want := []string{c.inputPayload(c.v4, s), c.forwardPayload(c.v4, s), c.inputPayload(*c.v6, s),
		c.forwardPayload(*c.v6, s)}; !slices.Equal(restores, want) {
		t.Errorf("restore inputs %q, want %q", restores, want)
	}

	// Steady state: everything is in place, so only the chain swap and the
	// (idempotent) policies remain after the checks.
	run.Reset()
	if err := c.Apply(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	for _, line := range run.Lines() {
		if strings.Contains(line, " -I ") || strings.Contains(line, " -A ") || strings.Contains(line, " -N ") {
			t.Errorf("second apply changed INPUT again: %s", line)
		}
	}
}

func v4BaseLines() []string {
	return []string{
		"-i lo -j ACCEPT",
		"-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
	}
}

func v6BaseLines() []string {
	return append(v4BaseLines(),
		"-p ipv6-icmp --icmpv6-type 133 -j ACCEPT",
		"-p ipv6-icmp --icmpv6-type 134 -j ACCEPT",
		"-p ipv6-icmp --icmpv6-type 135 -j ACCEPT",
		"-p ipv6-icmp --icmpv6-type 136 -j ACCEPT",
		"-p ipv6-icmp --icmpv6-type 137 -j ACCEPT",
	)
}

// freshBuild is the full command sequence for one family on a host with
// nothing installed. Base rules go in reverse, each at the head of INPUT, so
// they end up in the listed order.
func freshBuild(bin, restore string, base []string) []string {
	var out []string
	for i := len(base) - 1; i >= 0; i-- {
		out = append(out, bin+" -C INPUT "+base[i], bin+" -I INPUT 1 "+base[i])
	}
	return append(out,
		bin+" -S SYSTEMCORE",
		bin+" -N SYSTEMCORE",
		bin+" -C INPUT -j SYSTEMCORE",
		bin+" -A INPUT -j SYSTEMCORE",
		restore+" --noflush --table=filter",
		bin+" -P INPUT DROP",
		bin+" -P FORWARD DROP",
		bin+" -P OUTPUT ACCEPT",
		bin+" -S SYSTEMCORE-FORWARD",
		bin+" -N SYSTEMCORE-FORWARD",
		bin+" -C FORWARD -j SYSTEMCORE-FORWARD",
		bin+" -A FORWARD -j SYSTEMCORE-FORWARD",
		restore+" --noflush --table=filter",
		// No nat rule: the nat table is only asked whether it has the
		// chains, which does not create it.
		bin+" -t nat -S SYSTEMCORE-DNAT",
		bin+" -t nat -S SYSTEMCORE-SNAT",
	)
}

// TestFailedStepNeverLocks fails each pre-policy step of the v4 build in turn.
// The v4 policy must never reach DROP, the error must surface, and v6 must
// still converge on its own.
func TestFailedStepNeverLocks(t *testing.T) {
	fw, order := firewall()
	for _, step := range []string{
		ipt + " -I INPUT 1 -i lo -j ACCEPT",
		ipt + " -N SYSTEMCORE",
		ipt + " -A INPUT -j SYSTEMCORE",
		iptR + " --noflush --table=filter",
	} {
		t.Run(step, func(t *testing.T) {
			c, run, h := newTest(t, fw, order)
			h.fail = func(call fake.Call) bool { return call.String() == step }
			err := c.Apply(context.Background(), setting(true, map[string]config.SettingInput{"ssh": {Enabled: true}}))
			if err == nil {
				t.Fatal("Apply succeeded with a failing step")
			}
			if !strings.Contains(err.Error(), "ipv4") {
				t.Errorf("error does not name the family: %v", err)
			}
			lines := run.Lines()
			if slices.Contains(lines, ipt+" -P INPUT DROP") {
				t.Errorf("v4 INPUT policy set to DROP after %q failed", step)
			}
			if !slices.Contains(lines, ip6t+" -P INPUT DROP") {
				t.Errorf("v6 did not converge after a v4 failure")
			}
			if st := c.Status(); c.MayForward4() || !c.MayForward6() || st.State != StateUnprotected || st.LastError == "" {
				t.Errorf("after a failed Apply: %+v, forward %v %v", st, c.MayForward4(), c.MayForward6())
			}
			h.fail = nil
			if err := c.Apply(context.Background(), setting(true, nil)); err != nil || !c.MayForward4() || c.Status().State != StateInPlace {
				t.Errorf("Apply %v, %+v after it succeeded", err, c.Status())
			}
		})
	}
}

// TestFlushOpensFirst is INV-07: policies to ACCEPT before anything is torn
// down, then only this package's own rules removed.
func TestFlushOpensFirst(t *testing.T) {
	fw, order := firewall()
	fw.IP6Tables, fw.IP6TablesRestore = "", ""
	c, run, h := newTest(t, fw, order)
	ctx := context.Background()
	if err := c.Apply(ctx, setting(true, nil)); err != nil {
		t.Fatal(err)
	}
	// A rule some other tool put on INPUT must survive the flush.
	foreign := []string{"-p", "tcp", "--dport", "8080", "-j", "ACCEPT"}
	h.rules[ruleKey(ipt, foreign)] = true

	run.Reset()
	if err := c.Apply(ctx, setting(false, nil)); err != nil {
		t.Fatal(err)
	}
	lines := run.Lines()
	want := []string{
		ipt + " -P INPUT ACCEPT",
		ipt + " -P FORWARD ACCEPT",
		ipt + " -P OUTPUT ACCEPT",
		ipt + " -C INPUT -j SYSTEMCORE",
		ipt + " -D INPUT -j SYSTEMCORE",
		ipt + " -C INPUT -j SYSTEMCORE",
		ipt + " -F SYSTEMCORE",
		ipt + " -X SYSTEMCORE",
		ipt + " -C FORWARD -j SYSTEMCORE-FORWARD",
		ipt + " -D FORWARD -j SYSTEMCORE-FORWARD",
		ipt + " -C FORWARD -j SYSTEMCORE-FORWARD",
		ipt + " -F SYSTEMCORE-FORWARD",
		ipt + " -X SYSTEMCORE-FORWARD",
		ipt + " -t nat -S SYSTEMCORE-DNAT",
		ipt + " -t nat -S SYSTEMCORE-SNAT",
	}
	for _, r := range v4BaseLines() {
		want = append(want, ipt+" -C INPUT "+r, ipt+" -D INPUT "+r, ipt+" -C INPUT "+r)
	}
	if !slices.Equal(lines, want) {
		t.Errorf("flush sequence:\n  %s\nwant:\n  %s", strings.Join(lines, "\n  "), strings.Join(want, "\n  "))
	}
	if len(h.rules) != 1 || !h.rules[ruleKey(ipt, foreign)] {
		t.Errorf("after flush INPUT holds %v, want only the foreign rule", h.rules)
	}
	if h.chains[ipt+" SYSTEMCORE"] {
		t.Error("SYSTEMCORE chain still exists after flush")
	}

	// If the policies cannot be opened, nothing may be removed: tearing rules
	// out from behind a DROP policy is how a host gets locked out.
	if err := c.Apply(ctx, setting(true, nil)); err != nil {
		t.Fatal(err)
	}
	run.Reset()
	h.fail = func(call fake.Call) bool { return call.String() == ipt+" -P INPUT ACCEPT" }
	if err := c.Apply(ctx, setting(false, nil)); err == nil {
		t.Fatal("flush succeeded although the policy could not be opened")
	}
	for _, line := range run.Lines() {
		if strings.Contains(line, " -D ") || strings.Contains(line, " -F ") || strings.Contains(line, " -X ") {
			t.Errorf("removed rules behind a closed policy: %s", line)
		}
	}
}

// TestIPv6Skipped: v6 is untouched when its tools are not configured, and
// dropped with a warning — not a failure — when its probe fails.
func TestIPv6Skipped(t *testing.T) {
	ctx := context.Background()
	s := setting(true, map[string]config.SettingInput{"ssh": {Enabled: true, Sources: []string{"::/0"}}})

	fw, order := firewall()
	fw.IP6Tables, fw.IP6TablesRestore = "", ""
	c, run, _ := newTest(t, fw, order)
	if c.ManagesIPv6() {
		t.Error("ManagesIPv6 with no ip6tables configured")
	}
	if err := c.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, setting(false, nil)); err != nil {
		t.Fatal(err)
	}
	assertNoV6(t, run.Lines())

	fw, order = firewall()
	c, run, h := newTest(t, fw, order)
	h.fail = func(call fake.Call) bool { return call.String() == ip6t+" -V" }
	if err := c.Probe(ctx); err != nil {
		t.Fatalf("an unusable ip6tables failed the probe: %v", err)
	}
	if c.ManagesIPv6() {
		t.Error("ManagesIPv6 after the ip6tables probe failed")
	}
	run.Reset()
	if err := c.Apply(ctx, s); err != nil {
		t.Fatal(err)
	}
	assertNoV6(t, run.Lines())

	// iptables itself not working is fatal.
	c, _, h = newTest(t, fw, order)
	h.fail = func(call fake.Call) bool { return call.String() == ipt+" -V" }
	if err := c.Probe(ctx); err == nil {
		t.Error("Probe passed with iptables unusable")
	}
}

func assertNoV6(t *testing.T, lines []string) {
	t.Helper()
	for _, line := range lines {
		if strings.HasPrefix(line, ip6t) {
			t.Errorf("v6 touched: %s", line)
		}
	}
}

// TestReconcileIsApply: startup goes through the same full build.
func TestReconcileIsApply(t *testing.T) {
	fw, order := firewall()
	a, runA, _ := newTest(t, fw, order)
	b, runB, _ := newTest(t, fw, order)
	s := setting(true, map[string]config.SettingInput{"icmp": {Enabled: true, Sources: []string{"0.0.0.0/0"}}})
	if err := a.Apply(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if err := b.Reconcile(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(runA.Lines(), runB.Lines()) {
		t.Error("Reconcile and Apply issued different commands")
	}
}

// TestNewFollowsShippedDeclarationOrder builds the controller from the shipped
// params file and checks the chain order is the file's.
func TestNewFollowsShippedDeclarationOrder(t *testing.T) {
	t.Chdir("../../..")
	if _, err := os.Stat("/usr/share/zoneinfo"); err != nil {
		t.Skip("no zoneinfo database on this host")
	}
	st, err := config.New("conf/systemcore.toml", filepath.Join(t.TempDir(), "setting.toml"))
	if err != nil {
		t.Fatal(err)
	}
	c := New(st.Params(), &fake.Runner{})
	var got []string
	for _, r := range c.rules {
		got = append(got, r.name)
	}
	if want := st.Params().InputNames(); !slices.Equal(got, want) {
		t.Errorf("rule order %v, want declaration order %v", got, want)
	}
	payload := c.inputPayload(c.v4, st.Setting())
	if !strings.Contains(payload, "-A SYSTEMCORE -s 0.0.0.0/0 -p tcp --dport 22 -j ACCEPT\n") {
		t.Errorf("shipped setting does not open ssh:\n%s", payload)
	}
}

// Probe's errors must keep the command error reachable for the caller.
func TestProbeErrorWraps(t *testing.T) {
	fw, order := firewall()
	c, _, h := newTest(t, fw, order)
	h.fail = func(call fake.Call) bool { return call.String() == ipt+" -V" }
	err := c.Probe(context.Background())
	var cerr interface{ Unwrap() error }
	if !errors.As(err, &cerr) {
		t.Errorf("probe error %v does not wrap the command error", err)
	}
}
