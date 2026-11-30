package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"systemcore/internal/config"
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
