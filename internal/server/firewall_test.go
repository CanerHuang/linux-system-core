package server

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	api "systemcore/pkg/api/v1"
)

// restored returns the iptables-restore input last sent for the chain.
func (h *harness) restored(chain string) string {
	out := ""
	for _, c := range h.run.Calls() {
		if strings.HasSuffix(c.Name, "iptables-restore") && strings.Contains(c.Stdin, ":"+chain+" ") {
			out = c.Stdin
		}
	}
	return out
}

func TestFirewallRuleSetInterfacesAndPorts(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	st, err := h.api.FirewallRuleSet(ctx, &api.FirewallRuleSetRequest{Name: "ssh", Enabled: true, Interfaces: []string{"mgmt"}})
	if err != nil {
		t.Fatal(err)
	}
	if r := st.GetRules()[1]; r.GetName() != "ssh" || len(r.GetInterfaces()) != 1 || r.GetPort() != 22 || len(r.GetSources()) != 0 {
		t.Errorf("ssh = %v", r)
	}
	if got := h.restored("SYSTEMCORE"); !strings.Contains(got, "-A SYSTEMCORE -i eth0 -p tcp --dport 22 -j ACCEPT\n") {
		t.Errorf("restore:\n%s", got)
	}
	if _, err := h.api.FirewallRuleSet(ctx, &api.FirewallRuleSetRequest{Name: "ssh", Enabled: true, Port: 22}); err != nil {
		t.Errorf("a fixed rule given its own port: %v", err)
	}
	for _, tc := range []struct {
		req  *api.FirewallRuleSetRequest
		want string
	}{
		{&api.FirewallRuleSetRequest{Name: "ssh", Enabled: true, Port: 2222}, "the params file fixes this rule's port at 22"},
		{&api.FirewallRuleSetRequest{Name: "icmp", Enabled: true, Port: 1}, "icmp takes no port"},
		{&api.FirewallRuleSetRequest{Name: "ssh", Enabled: true, Interfaces: []string{"eth0"}}, "there is no interface by that name"},
		{&api.FirewallRuleSetRequest{Name: "ssh", Enabled: true, Port: 70000}, "a port is 1..65535"},
	} {
		_, err := h.api.FirewallRuleSet(ctx, tc.req)
		if code(err) != codes.InvalidArgument || !strings.Contains(status.Convert(err).Message(), tc.want) {
			t.Errorf("%v: %v, want InvalidArgument with %q", tc.req, err, tc.want)
		}
	}

	// A ranged rule takes the port picked.
	h.store.Params().Firewall.Input["app"] = config.InputSpec{Protocol: "tcp", Ports: []any{"8000-8999"}, Control: true}
	st, err = h.api.FirewallRuleSet(ctx, &api.FirewallRuleSetRequest{Name: "app", Enabled: true, Port: 8080, PortEnd: 8081})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range st.GetRules() {
		if r.GetName() == "app" && (r.GetPort() != 8080 || r.GetPortEnd() != 8081 || len(r.GetAllowedPorts()) != 1) {
			t.Errorf("app = %v", r)
		}
	}
	if _, err := h.api.FirewallRuleSet(ctx, &api.FirewallRuleSetRequest{Name: "app", Enabled: true, Port: 9000}); code(err) != codes.InvalidArgument {
		t.Errorf("a port outside the range: %v", err)
	}
}

func TestFirewallRuleKinds(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	st, err := h.api.FirewallForwardSet(ctx, &api.FirewallForward{Name: "lan-out", Enabled: true, OutInterface: "mgmt",
		Sources: []string{"192.168.10.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(st.GetForwards()) != 1 || st.GetForwardLimit().GetMax() != 32 || !st.GetForwardLimit().GetControl() {
		t.Errorf("state %v", st)
	}
	if got := h.restored("SYSTEMCORE-FORWARD"); !strings.Contains(got, "-s 192.168.10.0/24 -o eth0 -m comment --comment lan-out -j ACCEPT") {
		t.Errorf("forward restore:\n%s", got)
	}
	if _, err := h.api.FirewallDnatSet(ctx, &api.FirewallDnat{Name: "web", Enabled: true, Protocol: "tcp", Port: 8080,
		To: "192.168.10.20", ToPort: 80}); err != nil {
		t.Fatal(err)
	}
	st, err = h.api.FirewallSnatSet(ctx, &api.FirewallSnat{Name: "lan", Enabled: true, OutInterface: "mgmt"})
	if err != nil {
		t.Fatal(err)
	}
	if len(st.GetDnats()) != 1 || len(st.GetSnats()) != 1 || st.GetSnatLimit().GetMax() != 8 {
		t.Errorf("state %v", st)
	}
	if got := h.restored("SYSTEMCORE-DNAT"); !strings.Contains(got, "--dport 8080 -m comment --comment web -j DNAT --to-destination 192.168.10.20:80") ||
		!strings.Contains(got, "-o eth0 -m comment --comment lan -j MASQUERADE") {
		t.Errorf("nat restore:\n%s", got)
	}

	for _, tc := range []struct {
		name string
		err  error
		code codes.Code
		want string
	}{
		{"delete what is not there", second(h.api.FirewallDnatDelete(ctx, &api.FirewallRuleRef{Name: "nope"})),
			codes.NotFound, "firewall.dnat.nope not found"},
		{"the daemon's port", second(h.api.FirewallDnatSet(ctx, &api.FirewallDnat{Name: "x", Enabled: true, Protocol: "tcp",
			Port: 30051, To: "192.168.10.20"})), codes.InvalidArgument, "the port the daemon serves gRPC on"},
		{"an interface with no entry", second(h.api.FirewallSnatSet(ctx, &api.FirewallSnat{Name: "x", OutInterface: "eth9"})),
			codes.InvalidArgument, `"eth9" is neither an alternative name`},
		{"a port past 65535", second(h.api.FirewallForwardSet(ctx, &api.FirewallForward{Name: "x", Protocol: "tcp", Port: 70000})),
			codes.InvalidArgument, "70000 is not a port"},
	} {
		if code(tc.err) != tc.code || !strings.Contains(status.Convert(tc.err).Message(), tc.want) {
			t.Errorf("%s: %v, want %v with %q", tc.name, tc.err, tc.code, tc.want)
		}
	}

	// iptables failing: Internal, and the setting as it was.
	h.fail("iptables-restore --noflush", errors.New("restore failed"))
	if _, err := h.api.FirewallForwardDelete(ctx, &api.FirewallRuleRef{Name: "lan-out"}); code(err) != codes.Internal {
		t.Errorf("iptables failing: %v", err)
	}
	if _, ok := h.store.Setting().Firewall.Forward["lan-out"]; !ok {
		t.Error("the rule went though iptables failed")
	}
	st, err = h.api.FirewallForwardDelete(ctx, &api.FirewallRuleRef{Name: "lan-out"})
	if err != nil || len(st.GetForwards()) != 0 {
		t.Errorf("delete: %v, %v", err, st.GetForwards())
	}

	// control = false on a kind refuses its Set and Delete, max 0 every rule.
	off := false
	h.store.Params().Firewall.Snat.Control = &off
	if _, err := h.api.FirewallSnatDelete(ctx, &api.FirewallRuleRef{Name: "lan"}); code(err) != codes.PermissionDenied {
		t.Errorf("snat with control off: %v", err)
	}
	h.store.Params().Firewall.Forward.Max = 0
	if _, err := h.api.FirewallForwardSet(ctx, &api.FirewallForward{Name: "x"}); code(err) != codes.InvalidArgument {
		t.Errorf("forward with max 0: %v", err)
	}
}

// TestDeleteInterfaceWithFirewallRules: an interface an input rule is
// limited to cannot go; the forward, dnat and snat rules on one go with it,
// and the firewall follows.
func TestDeleteInterfaceWithFirewallRules(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	if _, err := h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "v10", Kind: config.KindVlan, Parent: "eth2", VlanId: 10}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.api.FirewallRuleSet(ctx, &api.FirewallRuleSetRequest{Name: "ssh", Enabled: true, Interfaces: []string{"mgmt", "v10"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.api.FirewallForwardSet(ctx, &api.FirewallForward{Name: "out", Enabled: true, InInterface: "v10", OutInterface: "mgmt"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.api.FirewallSnatSet(ctx, &api.FirewallSnat{Name: "lan", Enabled: true, OutInterface: "v10"}); err != nil {
		t.Fatal(err)
	}
	_, err := h.api.NetworkInterfaceDelete(ctx, &api.NetworkInterfaceRef{Name: "v10"})
	if code(err) != codes.FailedPrecondition || !strings.Contains(status.Convert(err).Message(), "firewall.input.ssh") {
		t.Fatalf("delete while ssh names it: %v", err)
	}
	if _, err := h.api.FirewallRuleSet(ctx, &api.FirewallRuleSetRequest{Name: "ssh", Enabled: true, Interfaces: []string{"mgmt"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.api.NetworkInterfaceDelete(ctx, &api.NetworkInterfaceRef{Name: "v10"}); err != nil {
		t.Fatal(err)
	}
	fw := h.store.Setting().Firewall
	if len(fw.Forward) != 0 || len(fw.Snat) != 0 {
		t.Errorf("rules on the deleted interface stayed: %+v %+v", fw.Forward, fw.Snat)
	}
	if got := h.restored("SYSTEMCORE-FORWARD"); strings.Contains(got, "v10") {
		t.Errorf("the firewall did not follow:\n%s", got)
	}
	// The last nat rule gone, the nat chains come down.
	torn := false
	for _, c := range h.run.Calls() {
		torn = torn || strings.HasSuffix(c.Name, "/iptables") && strings.Join(c.Args, " ") == "-t nat -X SYSTEMCORE-SNAT"
	}
	if !torn {
		t.Error("the nat chains stayed after the last nat rule went")
	}
}

// TestFirewallActualState: the API says what the filter on the host is, not
// only what the setting asks for, and lists what the host refused. Startup
// and a put-back leave such a rule out; a change from the API is refused and
// names it.
func TestFirewallActualState(t *testing.T) {
	ctx := context.Background()
	h := networkHarness(t)
	state := func() *api.FirewallState {
		t.Helper()
		st, err := h.api.FirewallGet(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		sys, err := h.api.SystemStateGet(ctx, nil)
		if err != nil || sys.GetFirewall().GetState() != st.GetState() {
			t.Errorf("SystemStateGet has %q, FirewallGet %q (%v)", sys.GetFirewall().GetState(), st.GetState(), err)
		}
		return st
	}
	if st := state(); st.GetState() != "" {
		t.Errorf("before anything was applied: %q", st.GetState())
	}

	// The host refuses ssh's rule: it is left out, the rest goes in.
	h.refuse = "--dport 22 "
	if err := h.api.d.Engine.Startup(ctx, h.store.Setting()); err == nil || !strings.Contains(err.Error(), "firewall.input.ssh is not installed") {
		t.Errorf("startup: %v", err)
	}
	st := state()
	if st.GetState() != "partial" || len(st.GetSkipped()) != 2 || !strings.Contains(st.GetLastError(), "ipv6: firewall.input.ssh") {
		t.Errorf("at startup: %v", st)
	}
	if sk := st.GetSkipped(); len(sk) == 2 && (sk[0].GetKind() != "input" || sk[0].GetName() != "ssh" || sk[0].GetFamily() != "ipv4" ||
		sk[1].GetFamily() != "ipv6" || sk[0].GetReason() != "no chain/target/match by that name") {
		t.Errorf("skipped %v", sk)
	}
	if got := h.restored("SYSTEMCORE"); strings.Contains(got, "--dport 22 ") || !strings.Contains(got, "--dport 161 ") {
		t.Errorf("the chain:\n%s", got)
	}

	// A change of another rule goes in: the one left out before is the same
	// still. It does not touch the converge state; what is left out is listed.
	h.api.Converged(true)
	if _, err := h.api.FirewallRuleSet(ctx, &api.FirewallRuleSetRequest{Name: "snmp", Enabled: true, Sources: []string{"192.0.2.0/24"}}); err != nil {
		t.Errorf("a change of another rule: %v", err)
	}
	if st := state(); st.GetState() != "partial" || len(st.GetSkipped()) != 2 || h.converge(t) != serving {
		t.Errorf("after a change of another rule: %v, converge %v", st, h.converge(t))
	}

	// A rule of one's own that the host refuses is refused, and named alone.
	h.refuse = "--dport"
	_, err := h.api.FirewallRuleSet(ctx, &api.FirewallRuleSetRequest{Name: "snmp", Enabled: true, Sources: []string{"198.51.100.0/24"}})
	if msg := status.Convert(err).Message(); code(err) != codes.Internal || !strings.Contains(msg, "firewall.input.snmp is refused: no chain/target/match by that name") ||
		strings.Contains(msg, "input.ssh") {
		t.Errorf("a rule that is refused anew: %v", err)
	}
	h.refuse = "--dport 22 "
	if st := state(); st.GetState() != "partial" || h.converge(t) != notServing {
		t.Errorf("after the put-back: %v, converge %v", st.GetState(), h.converge(t))
	}
	if err := h.api.d.Firewall.Reconcile(ctx, h.store.Setting()); err == nil {
		t.Error("the rule went in")
	}

	// Importing the same setting goes in too, but the box is not on all of
	// it: the converge state says so.
	blob, err := h.api.ConfigExport(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.api.Converged(true)
	if _, err := h.api.ConfigImport(ctx, blob); err != nil || h.converge(t) != notServing {
		t.Errorf("importing the same setting: %v, converge %v", err, h.converge(t))
	}

	// A network change follows leniently.
	if _, err := h.api.NetworkSet(ctx, &api.NetworkSetRequest{Name: "mgmt", Ips: []string{"10.0.0.1/24"}}); err != nil {
		t.Errorf("a network change: %v", err)
	}
	if st := state(); st.GetState() != "partial" {
		t.Errorf("after a network change: %q", st.GetState())
	}

	// Turning the rule off goes in, and the filter is whole again; an import
	// then puts the converge state right.
	if _, err := h.api.FirewallRuleSet(ctx, &api.FirewallRuleSetRequest{Name: "ssh"}); err != nil {
		t.Fatal(err)
	}
	if st := state(); st.GetState() != "in_place" || len(st.GetSkipped()) != 0 || st.GetLastError() != "" {
		t.Errorf("with the rule off: %v", st)
	}
	if blob, err = h.api.ConfigExport(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := h.api.ConfigImport(ctx, blob); err != nil || h.converge(t) != serving {
		t.Errorf("importing it whole: %v, converge %v", err, h.converge(t))
	}

	// Off, and then nothing that goes in.
	if _, err := h.api.FirewallSet(ctx, &api.FirewallSetRequest{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if st := state(); st.GetState() != "off" || st.GetEnabled() {
		t.Errorf("off: %v", st)
	}
	h.failAll = map[string]error{"iptables-restore --noflush": errors.New("restore failed"), "ip6tables-restore --noflush": errors.New("restore failed")}
	if _, err := h.api.FirewallSet(ctx, &api.FirewallSetRequest{Enabled: true}); code(err) != codes.Internal {
		t.Errorf("on with no working restore: %v", err)
	}
	h.refuse = ""
	if err := h.api.d.Engine.Startup(ctx, h.store.Setting()); err != nil {
		t.Errorf("startup with the firewall off: %v", err)
	}
	if err := h.api.d.Firewall.Reconcile(ctx, setOn(h)); err == nil {
		t.Error("the filter went in with no working restore")
	}
	if st := state(); st.GetState() != "unprotected" || !strings.Contains(st.GetLastError(), "restore failed") {
		t.Errorf("nothing goes in: %v", st)
	}
}

// setOn is the setting with the firewall on.
func setOn(h *harness) *config.Setting {
	s := h.store.Setting().Clone()
	s.Firewall.Enabled = true
	return s
}

// TestForwardingFollowsThePutBack: a change refused over a rule the host does
// not take does not turn forwarding off: the filter of before is in place.
func TestForwardingFollowsThePutBack(t *testing.T) {
	ctx := context.Background()
	h := networkHarness(t)
	if err := h.api.d.Engine.Startup(ctx, h.store.Setting()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.api.NetworkInterfaceKernelSet(ctx, &api.NetworkInterfaceKernelSetRequest{Name: "mgmt", IpForward: proto1(1)}); err != nil {
		t.Fatal(err)
	}
	if got := h.nl.Conf(platform.IPv4Forwarding, "eth0"); got != 1 {
		t.Fatalf("forwarding %d", got)
	}
	h.refuse = "192.0.2.0/24"
	if _, err := h.api.FirewallForwardSet(ctx, &api.FirewallForward{Name: "x", Enabled: true, Sources: []string{"192.0.2.0/24"}}); code(err) != codes.Internal {
		t.Errorf("a rule the host does not take: %v", err)
	}
	if !h.api.d.Firewall.MayForward4() {
		t.Error("the filter of before is not in place")
	}
	if got := h.nl.Conf(platform.IPv4Forwarding, "eth0"); got != 1 {
		t.Errorf("forwarding %d after a refused change", got)
	}
}

func proto1(v uint32) *uint32 { return &v }

// TestRulesAreTurnedOffOneByOne: with two rules the host refuses left out at
// startup, each can be turned off or deleted over the API, in any order.
func TestRulesAreTurnedOffOneByOne(t *testing.T) {
	ctx := context.Background()
	h := networkHarness(t)
	if _, err := h.api.FirewallForwardSet(ctx, &api.FirewallForward{Name: "f2", Enabled: true, Protocol: "sctp", Port: 4000}); err != nil {
		t.Fatal(err)
	}
	// Both refuse together: ssh's port and the forward rule's.
	h.refuse = "--dport 22 "
	h.refuseAlso = "--dport 4000 "
	if err := h.api.d.Engine.Startup(ctx, h.store.Setting()); err == nil {
		t.Fatal("nothing was left out")
	}
	if st, _ := h.api.FirewallGet(ctx, nil); len(st.GetSkipped()) != 4 {
		t.Fatalf("skipped %v", st.GetSkipped())
	}
	if _, err := h.api.FirewallForwardDelete(ctx, &api.FirewallRuleRef{Name: "f2"}); err != nil {
		t.Errorf("deleting f2: %v", err)
	}
	if st, _ := h.api.FirewallGet(ctx, nil); st.GetState() != "partial" || len(st.GetSkipped()) != 2 {
		t.Errorf("after f2: %v", st.GetSkipped())
	}
	if _, err := h.api.FirewallRuleSet(ctx, &api.FirewallRuleSetRequest{Name: "ssh"}); err != nil {
		t.Errorf("turning ssh off: %v", err)
	}
	if st, _ := h.api.FirewallGet(ctx, nil); st.GetState() != "in_place" || len(st.GetSkipped()) != 0 {
		t.Errorf("after both: %v", st)
	}
}

// TestNetworkChangeLogSaysWhetherTheFirewallFollowed: with only rules left
// out, the log says the firewall followed and which; a filter that could not
// follow is another line.
func TestNetworkChangeLogSaysWhetherTheFirewallFollowed(t *testing.T) {
	ctx := context.Background()
	h := networkHarness(t)
	if err := h.api.d.Engine.Startup(ctx, h.store.Setting()); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	saved := log.Logger
	log.Logger = zerolog.New(&out)
	defer func() { log.Logger = saved }()
	const followed, not = "the firewall followed the network change", "the firewall could not follow the network change"

	h.refuse = "--dport 22 "
	if _, err := h.api.NetworkSet(ctx, &api.NetworkSetRequest{Name: "mgmt", Ips: []string{"10.0.0.9/24"}}); err != nil {
		t.Fatal(err)
	}
	// Nothing about the rules changed, so the filter is not applied again: it
	// is when a bridge comes.
	if _, err := h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "br7", Kind: config.KindBridge}); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); !strings.Contains(got, followed) || !strings.Contains(got, "firewall.input.ssh is not installed") || strings.Contains(got, not) {
		t.Errorf("rules left out:\n%s", got)
	}
	out.Reset()
	h.refuse = ""
	h.failAll = map[string]error{"iptables-restore --noflush": errors.New("restore failed"), "ip6tables-restore --noflush": errors.New("restore failed")}
	if _, err := h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "br8", Kind: config.KindBridge}); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); !strings.Contains(got, not) || strings.Contains(got, followed) {
		t.Errorf("not followed:\n%s", got)
	}
}
