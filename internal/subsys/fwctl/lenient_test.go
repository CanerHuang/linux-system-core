package fwctl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
)

// refuses makes h refuse any restore with text in it, and with v4only only
// IPv4's.
func refuses(h *host, text string, v4only bool) {
	h.fail = func(c fake.Call) bool {
		if v4only && (c.Name == ip6t || c.Name == ip6tR) {
			return false
		}
		return strings.Contains(c.Stdin, text)
	}
}

// everyKind is a setting with two rules of every kind, sctp ones among them.
func everyKind() (config.FirewallParams, []string, *config.Setting) {
	fw, order := firewall()
	fw.Input["ngap"] = config.InputSpec{Protocol: "sctp", Port: 38412}
	s := setting(true, map[string]config.SettingInput{
		"ssh": {Enabled: true}, "ngap": {Enabled: true},
	})
	s.Firewall.Forward = map[string]config.SettingForward{
		"web": {Enabled: true, Protocol: "tcp", Port: 80}, "n2": {Enabled: true, Protocol: "sctp", Port: 38412},
	}
	s.Firewall.Dnat = map[string]config.SettingDnat{
		"a": {Enabled: true, Protocol: "tcp", Port: 8080, To: "192.168.10.20"},
		"b": {Enabled: true, Protocol: "udp", Port: 9090, To: "192.168.10.21"},
	}
	s.Firewall.Snat = map[string]config.SettingSnat{
		"lan": {Enabled: true, Out: "mgmt"}, "lab": {Enabled: true, Out: "wan2"},
	}
	return fw, append(order, "ngap"), s
}

func names(skipped []Skipped) []string {
	var out []string
	for _, sk := range skipped {
		out = append(out, sk.Kind+"."+sk.Name+" "+sk.Family)
	}
	return out
}

// TestLenientLeavesOutWhatIsRefused: with a rule the host refuses, the rest
// goes in, the policies are DROP all the same, and the status says which rule
// is missing and why, in each family on its own. Nothing is left behind of
// how that was found.
func TestLenientLeavesOutWhatIsRefused(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		refused string
		want    []string
		// gone and kept are what the rule's chain must not and must hold.
		chain, gone, kept string
	}{
		{" -p sctp --dport 38412 -j DROP", []string{"input.ngap ipv4"}, "SYSTEMCORE", "sctp", "--dport 22 -j ACCEPT"},
		{"-p sctp --dport 38412 -m comment", []string{"forward.n2 ipv4"}, "SYSTEMCORE-FORWARD", "n2", "comment web"},
		{"--to-destination 192.168.10.20", []string{"dnat.a ipv4"}, "", "", ""},
		{"-m addrtype --dst-type LOCAL", []string{"dnat.a ipv4", "dnat.b ipv4"}, "", "", ""},
		{"-o wan2 -m comment --comment lab -j MASQ", []string{"snat.lab ipv4"}, "", "", ""},
	} {
		fw, order, s := everyKind()
		c, _, h := newTest(t, fw, order)
		// Only the IPv4 side refuses.
		refuses(h, tc.refused, true)
		err := c.Reconcile(ctx, s)
		if err == nil || !strings.Contains(err.Error(), "ipv4: firewall."+strings.Fields(tc.want[0])[0]+" is not installed: simulated") {
			t.Errorf("%s: %v", tc.refused, err)
		}
		st := c.Status()
		if got := names(st.Skipped); !slices.Equal(got, tc.want) || st.State != StatePartial {
			t.Errorf("%s: skipped %q, state %v", tc.refused, got, st.State)
		}
		if !c.MayForward4() || !c.MayForward6() {
			t.Errorf("%s: a rule left out keeps forwarding off", tc.refused)
		}
		if tc.chain != "" {
			if in := h.chain(ipt, tc.chain); strings.Contains(in, tc.gone) || !strings.Contains(in, tc.kept) {
				t.Errorf("%s: %s holds\n%s", tc.refused, tc.chain, in)
			}
		}
		if h.policies[ipt+" INPUT"] != "DROP" || h.policies[ipt+" FORWARD"] != "DROP" {
			t.Errorf("%s: policies %v", tc.refused, h.policies)
		}
		for name := range h.chains {
			if strings.HasSuffix(name, "SYSTEMCORE-TRY") {
				t.Errorf("%s: left %s behind", tc.refused, name)
			}
		}
		// IPv6 has them all.
		if v6 := h.chain(ip6t, "SYSTEMCORE"); !strings.Contains(v6, "-p sctp --dport 38412 -j ACCEPT") {
			t.Errorf("%s: IPv6 lost a rule:\n%s", tc.refused, v6)
		}
	}
}

// TestLenientOneFamily: what only IPv6 refuses, IPv4 keeps.
func TestLenientOneFamily(t *testing.T) {
	fw, order, s := everyKind()
	c, _, h := newTest(t, fw, order)
	h.fail = func(call fake.Call) bool { return call.Name == ip6tR && strings.Contains(call.Stdin, "sctp") }
	if err := c.Reconcile(context.Background(), s); err == nil {
		t.Error("the converge counts as done")
	}
	if got := names(c.Status().Skipped); !slices.Equal(got, []string{"input.ngap ipv6", "forward.n2 ipv6"}) {
		t.Errorf("skipped %q", got)
	}
	if !strings.Contains(h.chain(ipt, "SYSTEMCORE"), "-p sctp --dport 38412 -j ACCEPT") ||
		strings.Contains(h.chain(ip6t, "SYSTEMCORE"), "sctp") {
		t.Error("the rule is not in the family that takes it alone")
	}
}

// TestStrictRefusesAndNamesTheRule: a change from the API that puts in a rule
// the host refuses fails as a whole, names the rule and the family, and does
// not touch the chains in use; the filter from before is still in place.
func TestStrictRefusesAndNamesTheRule(t *testing.T) {
	ctx := context.Background()
	fw, order, s := everyKind()
	c, _, h := newTest(t, fw, order)
	old := setting(true, map[string]config.SettingInput{"ssh": {Enabled: true}})
	if err := c.Apply(ctx, old); err != nil {
		t.Fatal(err)
	}
	before := h.chain(ipt, "SYSTEMCORE")
	for i, tc := range []struct{ refused, want string }{
		{"-p sctp", "ipv4: rebuild SYSTEMCORE chain: firewall.input.ngap is refused: simulated (the setting has sctp rules, which need the kernel module xt_sctp)"},
		{"comment --comment a -j DNAT", "ipv4: rebuild SYSTEMCORE-DNAT and SYSTEMCORE-SNAT chains: firewall.dnat.a is refused: simulated"},
	} {
		refuses(h, tc.refused, true)
		err := c.Apply(ctx, s)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.refused, err)
		}
		if st := c.Status(); !c.MayForward4() || st.State != StateInPlace || st.LastError == "" {
			t.Errorf("%s: after the refusal: %+v", tc.refused, st)
		}
		if got := h.chain(ipt, "SYSTEMCORE"); i == 0 && got != before {
			t.Errorf("a refused change changed SYSTEMCORE:\n%s\nwas:\n%s", got, before)
		}
	}
	// Putting the host back on a setting with a rule it refuses is lenient.
	h.fail = nil
	if err := c.Apply(ctx, old); err != nil {
		t.Fatal(err)
	}
	refuses(h, "-p sctp", true)
	if err := c.Apply(platform.Restoring(ctx), s); err == nil || c.Status().State != StatePartial {
		t.Errorf("putting back: %v, %+v", err, c.Status())
	}
	h.fail = nil
	if err := c.Apply(ctx, old); err != nil || c.Status().State != StateInPlace || len(c.Status().Skipped) != 0 {
		t.Errorf("a change that goes in clears the status: %v %+v", err, c.Status())
	}
}

// TestBasicStepsLeavePolicies: when what there is no rule to leave out of
// fails, a lenient apply leaves the policies as they are and says the host is
// not protected; forwarding may not go on.
func TestBasicStepsLeavePolicies(t *testing.T) {
	ctx := context.Background()
	fw, order, s := everyKind()
	for _, step := range []string{
		ipt + " -I INPUT 1 -i lo -j ACCEPT",
		ipt + " -N SYSTEMCORE",
		ipt + " -A INPUT -j SYSTEMCORE",
		ipt + " -P INPUT DROP",
		ipt + " -P FORWARD DROP",
		ipt + " -N SYSTEMCORE-FORWARD",
	} {
		c, run, h := newTest(t, fw, order)
		h.fail = func(call fake.Call) bool { return call.String() == step }
		if err := c.Reconcile(ctx, s); err == nil || !strings.HasPrefix(err.Error(), "ipv4: ") {
			t.Errorf("%s: %v", step, err)
		}
		if st := c.Status(); st.State != StateUnprotected || st.LastError == "" || c.MayForward4() || !c.MayForward6() {
			t.Errorf("%s: %+v, forward %v %v", step, st, c.MayForward4(), c.MayForward6())
		}
		// IPv6 went through, and IPv4's later steps did not.
		if !slices.Contains(run.Lines(), ip6t+" -P INPUT DROP") {
			t.Errorf("%s: IPv6 was held up", step)
		}
		if step == ipt+" -N SYSTEMCORE" && slices.Contains(run.Lines(), ipt+" -P INPUT DROP") {
			t.Errorf("%s: the policy was set", step)
		}
		h.fail = nil
		if err := c.Reconcile(ctx, s); err != nil || c.Status().State != StateInPlace {
			t.Errorf("%s: fixed: %v %+v", step, err, c.Status())
		}
	}

	// A host that refuses even an empty chain: nothing to leave out of.
	c, _, h := newTest(t, fw, order)
	h.fail = func(call fake.Call) bool { return call.Name == iptR }
	err := c.Reconcile(ctx, s)
	if err == nil || strings.Contains(err.Error(), "ngap") || c.Status().State != StateUnprotected || h.policies[ipt+" INPUT"] != "" {
		t.Errorf("no restore works: %v, %+v, policies %v", err, c.Status(), h.policies)
	}
}

// TestNatOnlyLeavesOutItsRules: nat protects nothing, so in a lenient apply
// its table not working leaves its rules out and the filter in place; a
// strict one is refused.
func TestNatOnlyLeavesOutItsRules(t *testing.T) {
	ctx := context.Background()
	fw, order, s := everyKind()
	c, _, h := newTest(t, fw, order)
	fail := func(call fake.Call) bool {
		return call.Name == ipt && strings.HasPrefix(strings.Join(call.Args, " "), "-t nat -N")
	}
	h.fail = fail
	if err := c.Reconcile(ctx, s); err == nil {
		t.Error("the converge counts as done")
	}
	if got, want := names(c.Status().Skipped), []string{"dnat.a ipv4", "dnat.b ipv4", "snat.lab ipv4", "snat.lan ipv4"}; !slices.Equal(got, want) {
		t.Errorf("skipped %q, want %q", got, want)
	}
	if st := c.Status(); st.State != StatePartial || !c.MayForward4() || !strings.Contains(st.Skipped[0].Reason, "create chain SYSTEMCORE-DNAT") {
		t.Errorf("%+v", st)
	}
	// Strict: what was left out before stays left out, and a new rule does
	// not go in.
	if err := c.Apply(ctx, s); err != nil || c.Status().State != StatePartial {
		t.Errorf("strict, nothing new: %v, %+v", err, c.Status())
	}
	s.Firewall.Dnat["c"] = config.SettingDnat{Enabled: true, Protocol: "tcp", Port: 7070, To: "192.168.10.22"}
	if err := c.Apply(ctx, s); err == nil ||
		!strings.Contains(err.Error(), "rebuild SYSTEMCORE-DNAT and SYSTEMCORE-SNAT chains: firewall.dnat.c is refused: create chain SYSTEMCORE-DNAT") ||
		strings.Contains(err.Error(), "dnat.a") {
		t.Errorf("strict, a new one: %v", err)
	}
}

// TestRefreshIsLenientAndTriesAgain: Refresh leaves out what the host refuses
// and applies again every time until nothing is left out.
func TestRefreshIsLenientAndTriesAgain(t *testing.T) {
	ctx := context.Background()
	fw, order, s := everyKind()
	c, run, h := newTest(t, fw, order)
	if err := c.Apply(ctx, s); err != nil {
		t.Fatal(err)
	}
	refuses(h, "-p sctp", false)
	s.Network.Interface = map[string]config.SettingInterface{"br0": {Kind: config.KindBridge}}
	for range 2 {
		run.Reset()
		if err := c.Refresh(ctx, s); err == nil || c.Status().State != StatePartial || len(run.Lines()) == 0 {
			t.Errorf("while refused: %v, %+v, ran %d", err, c.Status(), len(run.Lines()))
		}
		if !strings.Contains(h.chain(ipt, "SYSTEMCORE-FORWARD"), "-i br0 -o br0 -j ACCEPT") {
			t.Error("the bridge's line did not follow")
		}
	}
	h.fail = nil
	if err := c.Refresh(ctx, s); err != nil || c.Status().State != StateInPlace {
		t.Errorf("fixed: %v %+v", err, c.Status())
	}
	run.Reset()
	if err := c.Refresh(ctx, s); err != nil || len(run.Lines()) != 0 {
		t.Errorf("nothing to do: %v, ran %q", err, run.Lines())
	}
}

// TestDeadlineIsNotDiagnosed: a restore that ran out of time says nothing
// about the rules: they are not tried one by one.
func TestDeadlineIsNotDiagnosed(t *testing.T) {
	fw, order, s := everyKind()
	c, run, h := newTest(t, fw, order)
	h.fail = func(call fake.Call) bool { return false }
	run.Handle = func(call fake.Call) ([]byte, error) {
		if call.Name == iptR {
			return nil, fmt.Errorf("%w (killed)", context.DeadlineExceeded)
		}
		return h.handle(call)
	}
	if err := c.Reconcile(context.Background(), s); err == nil || !strings.Contains(err.Error(), "killed") {
		t.Errorf("%v", err)
	}
	for _, line := range run.Lines() {
		if strings.Contains(line, "SYSTEMCORE-TRY") {
			t.Errorf("tried rules: %s", line)
		}
	}
}

// TestFlushState: off when the setting is off; when the policies could not be
// opened, the filter is still there, and the error says so.
func TestFlushState(t *testing.T) {
	ctx := context.Background()
	fw, order, _ := everyKind()
	c, _, h := newTest(t, fw, order)
	if err := c.Apply(ctx, setting(true, map[string]config.SettingInput{"ssh": {Enabled: true}})); err != nil {
		t.Fatal(err)
	}
	h.fail = func(call fake.Call) bool { return call.String() == ipt+" -P INPUT ACCEPT" }
	if err := c.Apply(ctx, setting(false, nil)); err == nil || c.Status().LastError == "" || !c.MayForward4() {
		t.Errorf("not opened: %v %+v %v", err, c.Status(), c.MayForward4())
	}
	h.fail = nil
	if err := c.Apply(ctx, setting(false, nil)); err != nil || c.Status().State != StateOff || c.Status().LastError != "" || c.MayForward4() {
		t.Errorf("off: %v %+v", err, c.Status())
	}
}

// TestKeepsWhatTheHostHas: a daemon that starts on a host whose filter is in
// place, and cannot apply, finds it there rather than reporting none.
func TestKeepsWhatTheHostHas(t *testing.T) {
	ctx := context.Background()
	fw, order, s := everyKind()
	a, _, h := newTest(t, fw, order)
	if err := a.Apply(ctx, s); err != nil {
		t.Fatal(err)
	}
	run := &fake.Runner{Handle: h.handle}
	c := newController(fw, order, run)
	h.fail = func(call fake.Call) bool { return call.Name == iptR || call.Name == ip6tR }
	if err := c.Reconcile(ctx, s); err == nil || !c.MayForward4() || c.Status().State != StateInPlace || c.Status().LastError == "" {
		t.Errorf("%v, %+v, forward %v", err, c.Status(), c.MayForward4())
	}
	// Someone opened the policy: it is not in place.
	h.policies[ipt+" INPUT"] = "ACCEPT"
	if err := c.Reconcile(ctx, s); err == nil || c.MayForward4() || c.Status().State != StateUnprotected {
		t.Errorf("opened policy: %v, %+v", err, c.Status())
	}
}

// TestProbeChecksRestore: a host whose iptables-restore does not run is
// refused; one whose ip6tables-restore does not is not firewalled for IPv6.
func TestProbeChecksRestore(t *testing.T) {
	fw, order := firewall()
	c, _, h := newTest(t, fw, order)
	h.fail = func(call fake.Call) bool { return call.String() == iptR+" -V" }
	if err := c.Probe(context.Background()); err == nil || !strings.Contains(err.Error(), `firewall.iptables_restore "`+iptR+`"`) {
		t.Errorf("iptables-restore: %v", err)
	}
	c, _, h = newTest(t, fw, order)
	h.fail = func(call fake.Call) bool { return call.String() == ip6tR+" -V" }
	if err := c.Probe(context.Background()); err != nil || c.ManagesIPv6() {
		t.Errorf("ip6tables-restore: %v, manages %v", err, c.ManagesIPv6())
	}
}

// TestRealLenient runs the real tools in a namespace of their own with an
// iptables-restore that refuses sctp: the rest is in, the policies are DROP,
// and no chain of the search is left.
func TestRealLenient(t *testing.T) {
	inNetns(t, func() {
		dir := t.TempDir()
		for _, tool := range []struct{ name, real string }{{"iptables-restore", iptR}, {"ip6tables-restore", ip6tR}} {
			script := "#!/bin/sh\nin=$(cat)\ncase \"$in\" in *sctp*) echo \"no such module\" >&2; exit 1;; esac\nprintf '%s\\n' \"$in\" | exec " + tool.real + " \"$@\"\n"
			if err := os.WriteFile(filepath.Join(dir, tool.name), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		fw, order, s := everyKind()
		fw.IPTablesRestore, fw.IP6TablesRestore = filepath.Join(dir, "iptables-restore"), filepath.Join(dir, "ip6tables-restore")
		c := newController(fw, order, platform.ExecRunner{Timeout: 10 * time.Second})
		c.net = netParams()
		s.Firewall.Snat["lab"] = config.SettingSnat{Enabled: true, Out: "mgmt"}
		if err := c.Reconcile(context.Background(), s); err == nil {
			t.Fatal("the converge counts as done")
		}
		st := c.Status()
		want := []string{"input.ngap ipv4", "forward.n2 ipv4", "input.ngap ipv6", "forward.n2 ipv6"}
		if got := names(st.Skipped); !slices.Equal(got, want) || st.State != StatePartial {
			t.Errorf("skipped %q, state %v: %s", got, st.State, st.LastError)
		}
		for _, bin := range []string{"iptables-save", "ip6tables-save"} {
			out := save(t, bin)
			if !strings.Contains(out, ":INPUT DROP") || !strings.Contains(out, ":FORWARD DROP") ||
				!strings.Contains(out, "-A SYSTEMCORE -p tcp -m tcp --dport 22 -j ACCEPT") ||
				strings.Contains(out, "sctp") || strings.Contains(out, "TRY") {
				t.Errorf("%s:\n%s", bin, out)
			}
		}
		// A change that leaves the sctp rules alone goes in, one that brings
		// another does not, and one that turns one of them off does.
		ctx := context.Background()
		s.Firewall.Forward["web"] = config.SettingForward{Enabled: true, Protocol: "tcp", Port: 81}
		if err := c.Apply(ctx, s); err != nil {
			t.Errorf("another rule changed: %v", err)
		}
		if out := save(t, "iptables-save"); !strings.Contains(out, "--dport 81 -m comment --comment web") {
			t.Errorf("another rule's change is not in:\n%s", out)
		}
		s.Firewall.Forward["n3"] = config.SettingForward{Enabled: true, Protocol: "sctp", Port: 5000}
		if err := c.Apply(ctx, s); err == nil || !strings.Contains(err.Error(), "firewall.forward.n3 is refused") {
			t.Errorf("another sctp rule: %v", err)
		}
		delete(s.Firewall.Forward, "n3")
		s.Firewall.Input["ngap"] = config.SettingInput{}
		if err := c.Apply(ctx, s); err != nil || !slices.Equal(names(c.Status().Skipped), []string{"forward.n2 ipv4", "forward.n2 ipv6"}) {
			t.Errorf("one turned off: %v, %q", err, names(c.Status().Skipped))
		}

		// A restore that installs nothing: the filter that is there stays.
		script := "#!/bin/sh\nin=$(cat)\ncase \"$in\" in *\"-A \"*) echo broken >&2; exit 1;; esac\nprintf '%s\\n' \"$in\" | exec " + iptR + " \"$@\"\n"
		if err := os.WriteFile(filepath.Join(dir, "iptables-restore"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		before := save(t, "iptables-save")
		if err := c.Reconcile(ctx, s); err == nil || !strings.Contains(err.Error(), "iptables-restore installs no rule at all") {
			t.Errorf("a restore that installs nothing: %v", err)
		}
		if got := save(t, "iptables-save"); c.Status().State != StatePartial || withoutCounters(got) != withoutCounters(before) {
			t.Errorf("the filter changed, state %v:\n%s\nwas:\n%s", c.Status().State, got, before)
		}
		if err := c.Apply(ctx, setting(false, nil)); err != nil {
			t.Errorf("off: %v", err)
		}
	})
}

// withoutCounters is iptables-save's output without what changes by itself.
func withoutCounters(save string) string {
	var out []string
	for _, line := range strings.Split(save, "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.Index(line, " ["); strings.HasPrefix(line, ":") && i > 0 {
			line = line[:i]
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// refusing makes h refuse every restore any of the texts is in, in the
// families named.
func refusing(h *host, v4, v6 bool, texts ...string) {
	h.fail = func(c fake.Call) bool {
		if c.Name == iptR && !v4 || c.Name == ip6tR && !v6 {
			return false
		}
		if c.Name != iptR && c.Name != ip6tR {
			return false
		}
		return slices.ContainsFunc(texts, func(x string) bool { return strings.Contains(c.Stdin, x) })
	}
}

// startedWithBad starts a daemon on a host that refuses the sctp rules of the
// setting in both families, and returns it.
func startedWithBad(t *testing.T) (*Controller, *fake.Runner, *host, *config.Setting) {
	t.Helper()
	fw, order, s := everyKind()
	c, run, h := newTest(t, fw, order)
	refusing(h, true, true, "-p sctp")
	if err := c.Reconcile(context.Background(), s); err == nil || c.Status().State != StatePartial {
		t.Fatalf("%v, %+v", err, c.Status())
	}
	return c, run, h, s
}

// TestChangesGoAroundWhatWasLeftOut: with two rules the host refuses left out,
// each can be turned off or deleted on its own, other rules can be changed,
// and the same setting can be applied again; the rules that stay refused stay
// left out, and the change succeeds.
func TestChangesGoAroundWhatWasLeftOut(t *testing.T) {
	ctx := context.Background()
	bad := []string{"input.ngap ipv4", "forward.n2 ipv4", "input.ngap ipv6", "forward.n2 ipv6"}
	for _, tc := range []struct {
		name string
		edit func(s *config.Setting)
		want []string
	}{
		{"the same setting again", func(*config.Setting) {}, bad},
		{"another rule added", func(s *config.Setting) {
			s.Firewall.Forward["web2"] = config.SettingForward{Enabled: true, Protocol: "tcp", Port: 8080}
		}, bad},
		{"another rule changed", func(s *config.Setting) {
			s.Firewall.Input["ssh"] = config.SettingInput{Enabled: true, Sources: []string{"192.0.2.0/24"}}
		}, bad},
		{"the input one turned off", func(s *config.Setting) { s.Firewall.Input["ngap"] = config.SettingInput{} },
			[]string{"forward.n2 ipv4", "forward.n2 ipv6"}},
		{"the forward one deleted", func(s *config.Setting) { delete(s.Firewall.Forward, "n2") },
			[]string{"input.ngap ipv4", "input.ngap ipv6"}},
	} {
		c, _, h, s := startedWithBad(t)
		tc.edit(s)
		err := c.Apply(ctx, s)
		if got := names(c.Status().Skipped); err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, skipped %q, want %q", tc.name, err, got, tc.want)
		}
		if st := c.Status(); st.State != StatePartial || st.LastError == "" {
			t.Errorf("%s: %+v", tc.name, st)
		}
		if tc.name == "another rule changed" && !strings.Contains(h.chain(ipt, "SYSTEMCORE"), "-s 192.0.2.0/24 -p tcp --dport 22 -j ACCEPT") {
			t.Errorf("%s: not in the chain", tc.name)
		}
	}

	// Both gone, one after the other: nothing is left out.
	c, _, _, s := startedWithBad(t)
	delete(s.Firewall.Forward, "n2")
	if err := c.Apply(ctx, s); err != nil {
		t.Fatal(err)
	}
	s.Firewall.Input["ngap"] = config.SettingInput{}
	if err := c.Apply(ctx, s); err != nil || c.Status().State != StateInPlace || c.Status().LastError != "" {
		t.Errorf("both gone: %v, %+v", err, c.Status())
	}
	// The same once the host takes them.
	c, _, h, s := startedWithBad(t)
	h.fail = nil
	if err := c.Apply(ctx, s); err != nil || c.Status().State != StateInPlace || len(c.Status().Skipped) != 0 {
		t.Errorf("the host takes them: %v, %+v", err, c.Status())
	}
}

// TestChangesThatBringTheirOwnFailureAreRefused: a rule refused that was not
// left out before, as it is now — new, changed, or in place until then —
// refuses the change, and the error names those and not the ones that were.
func TestChangesThatBringTheirOwnFailureAreRefused(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		edit func(s *config.Setting)
		want string
	}{
		{"a new rule", func(s *config.Setting) {
			s.Firewall.Forward["n3"] = config.SettingForward{Enabled: true, Protocol: "sctp", Port: 4000}
		}, "firewall.forward.n3 is refused"},
		{"a rule changed and still refused", func(s *config.Setting) {
			s.Firewall.Forward["n2"] = config.SettingForward{Enabled: true, Protocol: "sctp", Port: 38413}
		}, "firewall.forward.n2 is refused"},
		{"a rule changed in its sources alone", func(s *config.Setting) {
			s.Firewall.Input["ngap"] = config.SettingInput{Enabled: true, Sources: []string{"192.0.2.0/24"}}
		}, "firewall.input.ngap is refused"},
	} {
		c, _, h, s := startedWithBad(t)
		before := h.chain(ipt, "SYSTEMCORE")
		tc.edit(s)
		err := c.Apply(ctx, s)
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "is not installed") {
			t.Errorf("%s: %v", tc.name, err)
		}
		// Only the new ones are named: ngap is as it was in the first two.
		if tc.name != "a rule changed in its sources alone" && strings.Contains(err.Error(), "input.ngap") {
			t.Errorf("%s: names the rule that was left out: %v", tc.name, err)
		}
		if got := h.chain(ipt, "SYSTEMCORE"); tc.name == "a rule changed in its sources alone" && got != before {
			t.Errorf("%s: the chain changed", tc.name)
		}
	}

	// A rule that was in place: the host no longer takes it.
	fw, order, s := everyKind()
	c, _, h := newTest(t, fw, order)
	s.Firewall.Input["ngap"] = config.SettingInput{}
	s.Firewall.Forward = nil
	if err := c.Reconcile(ctx, s); err != nil {
		t.Fatal(err)
	}
	refusing(h, true, true, "--dport 22 ")
	if err := c.Apply(ctx, s); err == nil || !strings.Contains(err.Error(), "firewall.input.ssh is refused") {
		t.Errorf("in place until now: %v", err)
	}

	// Left out of IPv4, refused in IPv6 now.
	fw, order, s = everyKind()
	c, _, h = newTest(t, fw, order)
	refusing(h, true, false, "-p sctp")
	if err := c.Reconcile(ctx, s); err == nil {
		t.Fatal("not left out")
	}
	refusing(h, true, true, "-p sctp")
	if err := c.Apply(ctx, s); err == nil || !strings.Contains(err.Error(), "ipv6: rebuild SYSTEMCORE chain: firewall.input.ngap is refused") ||
		strings.Contains(err.Error(), "ipv4") {
		t.Errorf("refused in IPv6 now: %v", err)
	}

	// Off and on again: nothing was left out before.
	c, _, _, s = startedWithBad(t)
	if err := c.Apply(ctx, setting(false, nil)); err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(ctx, s); err == nil || !strings.Contains(err.Error(), "firewall.input.ngap is refused") {
		t.Errorf("on again: %v", err)
	}
}

// TestStepsDoneKeepWhatTheyLeftOut: a step that fails after rules were left
// out does not lose them: the state is partial, and both the rules and the
// step's error are said. What a step did not get to keeps what was known.
func TestStepsDoneKeepWhatTheyLeftOut(t *testing.T) {
	ctx := context.Background()
	fw, order, s := everyKind()
	c, _, h := newTest(t, fw, order)
	// The sctp input rule, and the static lines of the forward chain.
	refusing(h, true, false, "-p sctp --dport 38412 -j DROP", "--ctstate DNAT")
	err := c.Reconcile(ctx, s)
	if err == nil || !strings.Contains(err.Error(), "ipv4: firewall.input.ngap is not installed") ||
		!strings.Contains(err.Error(), "ipv4: rebuild SYSTEMCORE-FORWARD chain") {
		t.Errorf("%v", err)
	}
	st := c.Status()
	if got := names(st.Skipped); !slices.Contains(got, "input.ngap ipv4") || st.State != StatePartial || !c.MayForward4() {
		t.Errorf("skipped %q, %+v", got, st)
	}
	if !strings.Contains(st.LastError, "rebuild SYSTEMCORE-FORWARD chain") {
		t.Errorf("the step's error is lost: %q", st.LastError)
	}

	// The forward chain's own, from before, stays while its step is not
	// reached.
	c, _, h, s = startedWithBad(t)
	before := names(c.Status().Skipped)
	h.fail = func(call fake.Call) bool {
		return call.String() == ipt+" -I INPUT 1 -i lo -j ACCEPT" || strings.Contains(call.Stdin, "-p sctp")
	}
	delete(h.chains, ipt+" filter SYSTEMCORE")
	h.rules = map[string]bool{}
	if err := c.Reconcile(ctx, s); err == nil {
		t.Error("no error")
	}
	if got := names(c.Status().Skipped); !slices.Equal(got, before) {
		t.Errorf("skipped %q, want %q", got, before)
	}
}

// TestNoRuleAtAllIsTheTool: when not even a plain rule goes in, no rule of the
// setting is blamed and the chains in use stay; a host that has a filter
// keeps it, one that has none is not protected. Strict and lenient alike.
func TestNoRuleAtAllIsTheTool(t *testing.T) {
	ctx := context.Background()
	fw, order, s := everyKind()
	for _, apply := range []struct {
		name string
		do   func(*Controller) error
	}{
		{"lenient", func(c *Controller) error { return c.Reconcile(ctx, s) }},
		{"strict", func(c *Controller) error { return c.Apply(ctx, s) }},
		{"refresh", func(c *Controller) error { return c.Refresh(ctx, s) }},
	} {
		// The host has a filter already.
		c, run, h := newTest(t, fw, order)
		if err := c.Apply(ctx, setting(true, map[string]config.SettingInput{"ssh": {Enabled: true}})); err != nil {
			t.Fatal(err)
		}
		before := h.chain(ipt, "SYSTEMCORE")
		refusing(h, true, true, "-A ")
		run.Reset()
		err := apply.do(c)
		if err == nil || !strings.Contains(err.Error(), "iptables-restore installs no rule at all, not even a plain one: simulated") ||
			strings.Contains(err.Error(), "firewall.input") {
			t.Errorf("%s: %v", apply.name, err)
		}
		if got := h.chain(ipt, "SYSTEMCORE"); got != before {
			t.Errorf("%s: the chain in use became %q", apply.name, got)
		}
		if st := c.Status(); st.State != StateInPlace || st.LastError == "" || !c.MayForward4() || len(st.Skipped) != 0 {
			t.Errorf("%s: %+v", apply.name, st)
		}
		for name := range h.chains {
			if strings.HasSuffix(name, tryChain) {
				t.Errorf("%s: left %s behind", apply.name, name)
			}
		}

		// A clean host.
		c, _, h = newTest(t, fw, order)
		refusing(h, true, true, "-A ")
		if err := apply.do(c); err == nil {
			t.Errorf("%s, clean: no error", apply.name)
		}
		if st := c.Status(); st.State != StateUnprotected || c.MayForward4() || h.policies[ipt+" INPUT"] != "" {
			t.Errorf("%s, clean: %+v, policies %v", apply.name, st, h.policies)
		}
	}

	// A plain rule goes in, and every rule of the setting is refused: all are
	// left out, and the policies are set.
	c, _, h := newTest(t, fw, order)
	refusing(h, true, true, "--dport", "-p icmp", "comment")
	if err := c.Reconcile(ctx, s); err == nil {
		t.Error("the converge counts as done")
	}
	if st := c.Status(); st.State != StatePartial || h.policies[ipt+" INPUT"] != "DROP" || strings.Contains(h.chain(ipt, "SYSTEMCORE"), "--dport") {
		t.Errorf("every rule refused: %+v, policies %v", st, h.policies)
	}
}

// TestHostThatCannotBeAskedIsNotKnown: a daemon that has just started and gets
// no answer from iptables says it cannot tell, and not that there is no
// filter; one that has seen the filter keeps what it knew.
func TestHostThatCannotBeAskedIsNotKnown(t *testing.T) {
	ctx := context.Background()
	fw, order, s := everyKind()
	a, _, h := newTest(t, fw, order)
	if err := a.Apply(ctx, s); err != nil {
		t.Fatal(err)
	}
	dead := func(call fake.Call) bool { return call.Name == ipt }
	h.fail = dead
	run := &fake.Runner{Handle: h.handle}
	c := newController(fw, order, run)
	if err := c.Reconcile(ctx, s); err == nil {
		t.Error("no error")
	}
	if st := c.Status(); st.State != StateUnknown || st.LastError == "" || c.MayForward4() || !c.MayForward6() {
		t.Errorf("nothing known before: %+v, forward %v", st, c.MayForward4())
	}

	// The same daemon, once it has seen the filter, keeps it.
	if err := a.Reconcile(ctx, s); err == nil {
		t.Error("no error")
	}
	if st := a.Status(); st.State != StateInPlace || st.LastError == "" || !a.MayForward4() {
		t.Errorf("known before: %+v", st)
	}

	// One that answers again, and has no filter.
	h.fail = func(call fake.Call) bool { return call.Name == ipt && call.Args[0] != "-S" }
	h.policies[ipt+" INPUT"] = "ACCEPT"
	if err := c.Reconcile(ctx, s); err == nil || c.Status().State != StateUnprotected {
		t.Errorf("answers, no filter: %v, %+v", err, c.Status())
	}
}

// TestRefreshTellsRulesFromFailure: only rules left out is an error of a type
// of its own; with a step failing too it is not.
func TestRefreshTellsRulesFromFailure(t *testing.T) {
	ctx := context.Background()
	c, _, h, s := startedWithBad(t)
	var only *SkippedError
	if err := c.Refresh(ctx, s); !errors.As(err, &only) || err != error(only) || len(only.Rules) != 4 {
		t.Errorf("only rules left out: %v", err)
	}
	refusing(h, true, true, "-p sctp", "--ctstate DNAT")
	err := c.Refresh(ctx, s)
	if _, is := err.(*SkippedError); is || err == nil || !errors.As(err, &only) {
		t.Errorf("a step failing too: %v", err)
	}
}
