package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	api "systemcore/pkg/api/v1"
)

// networkHarness is the API with room for four VLANs and two bridges, and
// two NICs without alternative names next to mgmt's eth0.
func networkHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, nil)
	p := h.store.Params()
	p.Network.Vlan = config.KindLimit{Max: 4}
	p.Network.Bridge = config.KindLimit{Max: 2}
	h.nl.AddLink("eth2")
	h.nl.AddLink("eth3")
	return h
}

func byName(st *api.NetworkState) map[string]*api.NetworkInterface {
	out := map[string]*api.NetworkInterface{}
	for _, ifc := range st.GetInterfaces() {
		out[ifc.GetName()] = ifc
	}
	return out
}

func TestNetworkGetListsAndLimits(t *testing.T) {
	h := networkHarness(t)
	off := false
	h.store.Params().Network.Bridge.Control = &off
	st, err := h.api.NetworkGet(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ifcs := byName(st)
	// The alternative name is known by itself alone.
	if mgmt := ifcs["mgmt"]; mgmt.GetDevice() != "" || !mgmt.GetManaged() || mgmt.GetDeviceKind() != "physical" {
		t.Errorf("mgmt = %v, want no device, managed", mgmt)
	}
	if _, ok := ifcs["eth0"]; ok {
		t.Error("the device behind mgmt is listed under its own name")
	}
	if eth2 := ifcs["eth2"]; eth2.GetDevice() != "eth2" || eth2.GetManaged() {
		t.Errorf("eth2 = %v, want listed by its device, not managed", eth2)
	}
	lim := st.GetLimits()
	if lim.GetVlan().GetMax() != 4 || !lim.GetVlan().GetControl() || lim.GetBridge().GetMax() != 2 || lim.GetBridge().GetControl() {
		t.Errorf("limits = %v", lim)
	}
}

func TestVlanLifecycle(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	st, err := h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{
		Name: "v100", Kind: config.KindVlan, Parent: "mgmt", VlanId: 100, Ips: []string{"10.100.0.1/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if v := byName(st)["v100"]; v.GetKind() != config.KindVlan || v.GetParent() != "mgmt" || v.GetVlanId() != 100 ||
		!slices.Equal(v.GetIps(), []string{"10.100.0.1/24"}) || v.GetDevice() != "v100" {
		t.Errorf("v100 = %v", v)
	}
	if l, err := h.nl.LinkByName("v100"); err != nil || l.Kind != "vlan" || !l.AdminUp() {
		t.Errorf("device v100 = %+v, %v", l, err)
	}

	// A route on it goes with it.
	if _, err := h.api.RouteSet(ctx, &api.RouteSetRequest{Routes: []*api.Route{
		{Destination: "10.200.0.0/16", Gateway: "10.100.0.254", Interface: "v100"},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.api.NetworkInterfaceDelete(ctx, &api.NetworkInterfaceRef{Name: "v100"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.nl.LinkByName("v100"); err == nil {
		t.Error("the deleted vlan's device is still there")
	}
	if routes := h.store.Setting().Route; len(routes) != 0 {
		t.Errorf("routes after the delete = %v", routes)
	}
}

func TestNetworkInterfaceRefusals(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	if _, err := h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{
		Name: "br0", Kind: config.KindBridge, Ports: []string{"eth2"},
	}); err != nil {
		t.Fatal(err)
	}
	// eth2 gets an entry of its own, and as a port it may have no address.
	if _, err := h.api.NetworkSet(ctx, &api.NetworkSetRequest{Name: "eth2"}); err != nil {
		t.Fatal(err)
	}

	// secret is what the answer must not give away: mgmt's device, or, for
	// a request naming that device, which alternative name it is behind.
	for _, tc := range []struct {
		name   string
		err    error
		code   codes.Code
		want   string
		secret string
	}{
		{"delete an alternative name", second(h.api.NetworkInterfaceDelete(ctx, &api.NetworkInterfaceRef{Name: "mgmt"})),
			codes.InvalidArgument, "alternative name", ""},
		{"delete the device behind one", second(h.api.NetworkInterfaceDelete(ctx, &api.NetworkInterfaceRef{Name: "eth0"})),
			codes.NotFound, "", "mgmt"},
		{"delete what is not there", second(h.api.NetworkInterfaceDelete(ctx, &api.NetworkInterfaceRef{Name: "v7"})),
			codes.NotFound, "", ""},
		{"delete a port", second(h.api.NetworkInterfaceDelete(ctx, &api.NetworkInterfaceRef{Name: "eth2"})),
			codes.FailedPrecondition, "network.interface.eth2 is used by br0", ""},
		{"an address on a port", second(h.api.NetworkSet(ctx, &api.NetworkSetRequest{Name: "eth2", Ips: []string{"10.2.0.1/24"}})),
			codes.InvalidArgument, "is a port of br0", ""},
		{"a kind that is neither", second(h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "b0", Kind: "bond"})),
			codes.InvalidArgument, `kind "bond"`, ""},
		{"set an alternative name", second(h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "mgmt", Kind: config.KindBridge})),
			codes.InvalidArgument, "is a physical NIC", ""},
		{"set a device of its own", second(h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "eth2", Kind: config.KindBridge})),
			codes.InvalidArgument, "is a device of its own", ""},
		{"a vlan on the device behind mgmt", second(h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "v1", Kind: config.KindVlan, Parent: "eth0", VlanId: 1})),
			codes.InvalidArgument, "there is no interface by that name", "mgmt"},
		{"a vlan on a parent that is not there", second(h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "v1", Kind: config.KindVlan, Parent: "eth9", VlanId: 1})),
			codes.FailedPrecondition, "its parent eth9", ""},
		{"a vlan above its parent", second(h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "v1", Kind: config.KindVlan, Parent: "mgmt", VlanId: 1, Mtu: 9000})),
			codes.FailedPrecondition, "larger than the mtu of its parent mgmt", ""},
	} {
		if code(tc.err) != tc.code || !strings.Contains(status.Convert(tc.err).Message(), tc.want) {
			t.Errorf("%s: %v, want %v containing %q", tc.name, tc.err, tc.code, tc.want)
		}
		secret := tc.secret
		if secret == "" {
			secret = "eth0"
		}
		if strings.Contains(status.Convert(tc.err).Message(), secret) {
			t.Errorf("%s: %v gives away %q", tc.name, tc.err, secret)
		}
	}
	// The vlans refused at apply were put back: neither the setting nor the
	// host keeps them.
	if _, ok := h.store.Setting().Network.Interface["v1"]; ok {
		t.Error("a refused vlan is in the setting")
	}
	if _, err := h.nl.LinkByName("v1"); err == nil {
		t.Error("a refused vlan's device is still there")
	}
}

func TestKindControlAndMax(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	if _, err := h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "v100", Kind: config.KindVlan, Parent: "mgmt", VlanId: 100}); err != nil {
		t.Fatal(err)
	}
	p := h.store.Params()
	off := false
	p.Network.Vlan.Control = &off
	if _, err := h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "v101", Kind: config.KindVlan, Parent: "mgmt", VlanId: 101}); code(err) != codes.PermissionDenied {
		t.Errorf("set with vlan control off: %v", err)
	}
	if _, err := h.api.NetworkInterfaceDelete(ctx, &api.NetworkInterfaceRef{Name: "v100"}); code(err) != codes.PermissionDenied {
		t.Errorf("delete with vlan control off: %v", err)
	}
	// Turning the vlan into a bridge needs both kinds open.
	if _, err := h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "v100", Kind: config.KindBridge}); code(err) != codes.PermissionDenied {
		t.Errorf("vlan to bridge with vlan control off: %v", err)
	}
	// Addresses are still the operator's to change.
	if _, err := h.api.NetworkSet(ctx, &api.NetworkSetRequest{Name: "v100", Ips: []string{"10.100.0.1/24"}}); err != nil {
		t.Errorf("NetworkSet on a vlan with vlan control off: %v", err)
	}
	p.Network.Bridge.Max = 0
	if _, err := h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "br0", Kind: config.KindBridge}); code(err) != codes.InvalidArgument {
		t.Errorf("a bridge with bridge max 0: %v", err)
	}
}

// TestManagingAndLettingGo: NetworkSet on a listed NIC starts managing it,
// NetworkInterfaceDelete stops, taking its addresses back.
func TestManagingAndLettingGo(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	st, err := h.api.NetworkSet(ctx, &api.NetworkSetRequest{Name: "eth3", Ips: []string{"10.3.0.1/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if eth3 := byName(st)["eth3"]; !eth3.GetManaged() || !eth3.GetAdminUp() {
		t.Errorf("eth3 after NetworkSet = %v, want managed and up", eth3)
	}
	if !slices.Contains(h.nl.Calls(), "addr add eth3 10.3.0.1/24") {
		t.Errorf("calls %q", h.nl.Calls())
	}
	h.nl.ResetCalls()
	st, err = h.api.NetworkInterfaceDelete(ctx, &api.NetworkInterfaceRef{Name: "eth3"})
	if err != nil {
		t.Fatal(err)
	}
	if eth3 := byName(st)["eth3"]; eth3.GetManaged() {
		t.Errorf("eth3 after the delete = %v, want listed and not managed", eth3)
	}
	if calls := h.nl.Calls(); !slices.Contains(calls, "addr del eth3 10.3.0.1/24") {
		t.Errorf("calls %q, want the address taken back", calls)
	}
}

// TestRefusedNetworkSetKeepsTheDevicesAddress reproduces lab round 1, problem
// 1 through the API: a NetworkSet refused for the device's kind leaves the
// address the device had.
func TestRefusedNetworkSetKeepsTheDevicesAddress(t *testing.T) {
	h := networkHarness(t)
	h.store.Params().Network.Discover.Kinds = []string{"physical"}
	vq9 := h.nl.AddVirtualLink("vq9", "veth")
	h.nl.Seed([]platform.Addr{{LinkIndex: vq9.Index, Prefix: netip.MustParsePrefix("10.15.99.1/24"), Flags: unix.IFA_F_PERMANENT}}, nil)
	_, err := h.api.NetworkSet(context.Background(), &api.NetworkSetRequest{Name: "vq9", Ips: []string{"10.15.99.1/24"}})
	if code(err) != codes.FailedPrecondition {
		t.Fatalf("NetworkSet on an unlisted kind = %v, want FailedPrecondition", err)
	}
	if addrs, _ := h.nl.AddrList(vq9.Index); len(addrs) != 1 {
		t.Errorf("vq9 addresses after the refusal = %v, want its own kept", addrs)
	}
}

// TestDeleteOfAParentWithoutEntry reproduces lab round 1, problem 3: a NIC
// managed only as a VLAN's parent is in use, not missing.
func TestDeleteOfAParentWithoutEntry(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	if _, err := h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "v1", Kind: config.KindVlan, Parent: "eth3", VlanId: 1}); err != nil {
		t.Fatal(err)
	}
	_, err := h.api.NetworkInterfaceDelete(ctx, &api.NetworkInterfaceRef{Name: "eth3"})
	if code(err) != codes.FailedPrecondition || !strings.Contains(status.Convert(err).Message(), "used by v1") {
		t.Errorf("delete of v1's parent = %v, want FailedPrecondition naming v1", err)
	}
	// eth2 is on the host but has no entry: the answer does not say it does
	// not exist.
	_, err = h.api.NetworkInterfaceDelete(ctx, &api.NetworkInterfaceRef{Name: "eth2"})
	if code(err) != codes.NotFound || strings.Contains(status.Convert(err).Message(), "does not exist") {
		t.Errorf("delete of a listed NIC without an entry = %v", err)
	}
}

// TestMTURefusalIsFailedPrecondition reproduces lab round 1, problem 4: a
// virtio NIC refuses 9000 with EINVAL.
func TestMTURefusalIsFailedPrecondition(t *testing.T) {
	h := networkHarness(t)
	h.nl.Fail = map[string]error{"link mtu": fmt.Errorf("set link 3 mtu 9000: %w", unix.EINVAL)}
	_, err := h.api.NetworkSet(context.Background(), &api.NetworkSetRequest{Name: "eth2", Mtu: 9000})
	if code(err) != codes.FailedPrecondition || !strings.Contains(status.Convert(err).Message(), "does not accept this mtu") {
		t.Errorf("NetworkSet mtu 9000 = %v, want FailedPrecondition", err)
	}
}

// TestPutBackIsLenient reproduces the put-back ERROR of lab round 1: the old
// setting names a NIC that is not there, so the strict change fails on it,
// and putting the old setting back must not count that as failing again.
func TestPutBackIsLenient(t *testing.T) {
	h := networkHarness(t)
	if err := h.store.Update(func(s *config.Setting) error {
		s.Network.Interface["eth9"] = config.SettingInterface{IPs: []string{"10.9.0.1/24"}}
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	saved := log.Logger
	log.Logger = zerolog.New(&out)
	defer func() { log.Logger = saved }()

	_, err := h.api.NetworkSet(context.Background(), &api.NetworkSetRequest{Name: "eth2", Ips: []string{"10.2.0.1/24"}})
	if code(err) != codes.FailedPrecondition {
		t.Fatalf("NetworkSet with eth9 missing = %v, want FailedPrecondition", err)
	}
	if strings.Contains(out.String(), "could not put the host back") || !strings.Contains(out.String(), "host put back") {
		t.Errorf("log:\n%s\nwant the host put back without an error", out.String())
	}
}

func TestRouteSetMetrics(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	if _, err := h.api.NetworkSet(ctx, &api.NetworkSetRequest{Name: "eth2", Ips: []string{"192.168.2.10/24"}}); err != nil {
		t.Fatal(err)
	}
	main := &api.Route{Destination: "0.0.0.0/0", Gateway: "192.168.1.1", Interface: "mgmt", Metric: 10}
	backup := &api.Route{Destination: "0.0.0.0/0", Gateway: "192.168.2.1", Interface: "eth2", Metric: 20}
	got, err := h.api.RouteSet(ctx, &api.RouteSetRequest{Routes: []*api.Route{main, backup}})
	if err != nil {
		t.Fatal(err)
	}
	if rs := got.GetRoutes(); len(rs) != 2 || rs[0].GetMetric() != 10 || rs[1].GetMetric() != 20 {
		t.Errorf("routes = %v", rs)
	}
	backup.Metric = 0
	if _, err := h.api.RouteSet(ctx, &api.RouteSetRequest{Routes: []*api.Route{main, backup}}); code(err) != codes.InvalidArgument ||
		!strings.Contains(status.Convert(err).Message(), "each of them needs a metric") {
		t.Errorf("two default routes, one without a metric: %v", err)
	}
}

func TestEnableAndDisable(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	// A listed device nothing manages is taken on to be kept down.
	st, err := h.api.NetworkInterfaceDisable(ctx, &api.NetworkInterfaceRef{Name: "eth2"})
	if err != nil {
		t.Fatal(err)
	}
	if eth2 := byName(st)["eth2"]; !eth2.GetManaged() || eth2.GetEnabled() || eth2.GetAdminUp() {
		t.Errorf("eth2 after Disable = %v", eth2)
	}
	if st, err = h.api.NetworkInterfaceEnable(ctx, &api.NetworkInterfaceRef{Name: "eth2"}); err != nil {
		t.Fatal(err)
	}
	if eth2 := byName(st)["eth2"]; !eth2.GetEnabled() || !eth2.GetAdminUp() {
		t.Errorf("eth2 after Enable = %v", eth2)
	}
	// Enabling what has no entry changes nothing.
	before, _ := h.store.Export()
	if _, err := h.api.NetworkInterfaceEnable(ctx, &api.NetworkInterfaceRef{Name: "eth3"}); err != nil {
		t.Fatal(err)
	}
	if after, _ := h.store.Export(); !bytes.Equal(before, after) {
		t.Error("enabling an interface with no entry wrote one")
	}

	// A disabled vlan stays disabled when NetworkInterfaceSet replaces it,
	// and the vlan's control does not keep it from being disabled.
	if _, err := h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "v1", Kind: config.KindVlan, Parent: "mgmt", VlanId: 1}); err != nil {
		t.Fatal(err)
	}
	off := false
	h.store.Params().Network.Vlan.Control = &off
	if _, err := h.api.NetworkInterfaceDisable(ctx, &api.NetworkInterfaceRef{Name: "v1"}); err != nil {
		t.Errorf("disable a vlan with vlan control off: %v", err)
	}
	h.store.Params().Network.Vlan.Control = nil
	st, err = h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "v1", Kind: config.KindVlan, Parent: "mgmt", VlanId: 1, Ips: []string{"10.1.0.1/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if v1 := byName(st)["v1"]; v1.GetEnabled() {
		t.Error("replacing a disabled vlan enabled it")
	}

	// An alternative name with control = false is not the API's to switch.
	h.store.Params().Network.Physical["mgmt"] = config.PhysicalSpec{Device: "eth0", Control: &off}
	if _, err := h.api.NetworkInterfaceDisable(ctx, &api.NetworkInterfaceRef{Name: "mgmt"}); code(err) != codes.PermissionDenied {
		t.Errorf("disable mgmt with control off: %v", err)
	}
	if _, err := h.api.NetworkInterfaceDisable(ctx, &api.NetworkInterfaceRef{Name: "eth0"}); code(err) != codes.NotFound {
		t.Errorf("disable the device behind mgmt: %v", err)
	}
}

// TestNotFoundSaysTheSameForAll (lab round 2, topic 17 lab): a name nothing
// goes by, a device with no entry, and the device behind an alternative name
// get one answer from every network RPC. A name that is neither in the
// setting nor on the host is not found, not an interface that is not
// present.
func TestNotFoundSaysTheSameForAll(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"eth0", second(h.api.NetworkSet(ctx, &api.NetworkSetRequest{Name: "eth0"}))},
		{"eth0", second(h.api.NetworkInterfaceDisable(ctx, &api.NetworkInterfaceRef{Name: "eth0"}))},
		{"eth0", second(h.api.NetworkInterfaceDelete(ctx, &api.NetworkInterfaceRef{Name: "eth0"}))},
		{"eth9", second(h.api.NetworkInterfaceDelete(ctx, &api.NetworkInterfaceRef{Name: "eth9"}))},
		{"eth2", second(h.api.NetworkInterfaceDelete(ctx, &api.NetworkInterfaceRef{Name: "eth2"}))},
		{"eth0", second(h.api.NetworkInterfaceEnable(ctx, &api.NetworkInterfaceRef{Name: "eth0"}))},
		{"eth9", second(h.api.NetworkSet(ctx, &api.NetworkSetRequest{Name: "eth9", Ips: []string{"10.9.0.1/24"}}))},
		{"eth9", second(h.api.NetworkInterfaceDisable(ctx, &api.NetworkInterfaceRef{Name: "eth9"}))},
		{"eth9", second(h.api.NetworkInterfaceEnable(ctx, &api.NetworkInterfaceRef{Name: "eth9"}))},
	} {
		want := "network.interface." + tc.name + " not found"
		if code(tc.err) != codes.NotFound || status.Convert(tc.err).Message() != want {
			t.Errorf("%s: %v, want NotFound %q", tc.name, tc.err, want)
		}
	}
}

// TestAddressRefusalIsFailedPrecondition (lab round 2): an interface whose
// IPv6 is turned off refuses a v6 address with EACCES.
func TestAddressRefusalIsFailedPrecondition(t *testing.T) {
	h := networkHarness(t)
	h.nl.Fail = map[string]error{"addr add": fmt.Errorf("add address: %w", unix.EACCES)}
	_, err := h.api.NetworkSet(context.Background(), &api.NetworkSetRequest{Name: "eth2", Ips: []string{"2001:db8:2::1/64"}})
	if code(err) != codes.FailedPrecondition || !strings.Contains(status.Convert(err).Message(), "network.interface.eth2: the kernel refused to add 2001:db8:2::1/64") {
		t.Errorf("NetworkSet = %v, want FailedPrecondition naming eth2 and the address", err)
	}
}

// TestDisableWithIPv6 (topic 17 lab): disabling an interface with an IPv6
// address used to fail and be put back, because setting the link down had
// already taken the address the converge then removed. Enabling it again
// brings both addresses back.
func TestDisableWithIPv6(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	ips := []string{"10.17.9.1/24", "fd17:9::1/64"}
	if _, err := h.api.NetworkSet(ctx, &api.NetworkSetRequest{Name: "eth2", Ips: ips}); err != nil {
		t.Fatal(err)
	}
	eth2, _ := h.nl.LinkByName("eth2")
	if _, err := h.api.NetworkInterfaceDisable(ctx, &api.NetworkInterfaceRef{Name: "eth2"}); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if addrs, _ := h.nl.AddrList(eth2.Index); len(addrs) != 0 {
		t.Errorf("addresses on the disabled interface: %v", addrs)
	}
	if l, _ := h.nl.LinkByName("eth2"); l.AdminUp() {
		t.Error("eth2 is up after disable")
	}
	st, err := h.api.NetworkInterfaceEnable(ctx, &api.NetworkInterfaceRef{Name: "eth2"})
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	addrs, _ := h.nl.AddrList(eth2.Index)
	if len(addrs) != 2 || !byName(st)["eth2"].GetAdminUp() {
		t.Errorf("after enable: up %v, addresses %v", byName(st)["eth2"].GetAdminUp(), addrs)
	}
}

func u32(v uint32) *uint32 { return &v }

// TestKernelSet: the three are replaced as a set — one left out goes back to
// not touched, while the kernel keeps its value — and NetworkInterface tells
// a value of 0 from none. ip_forward = 1 reaches the kernel too.
func TestKernelSet(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	st, err := h.api.NetworkInterfaceKernelSet(ctx, &api.NetworkInterfaceKernelSetRequest{
		Name: "mgmt", IpForward: u32(1), AcceptRa: u32(0)})
	if err != nil {
		t.Fatal(err)
	}
	mgmt := byName(st)["mgmt"]
	if mgmt.IpForward == nil || mgmt.GetIpForward() != 1 || mgmt.AcceptRa == nil || mgmt.GetAcceptRa() != 0 || mgmt.DisableIpv6 != nil {
		t.Errorf("mgmt = %v", mgmt)
	}
	if h.nl.Conf(platform.IPv4Forwarding, "eth0") != 1 || h.nl.Conf(platform.IPv6AcceptRA, "eth0") != 0 {
		t.Errorf("kernel: forwarding %d, accept_ra %d", h.nl.Conf(platform.IPv4Forwarding, "eth0"), h.nl.Conf(platform.IPv6AcceptRA, "eth0"))
	}
	if ips := byName(st)["mgmt"].GetIps(); len(ips) == 0 {
		t.Error("setting the parameters lost mgmt's addresses")
	}

	st, err = h.api.NetworkInterfaceKernelSet(ctx, &api.NetworkInterfaceKernelSetRequest{Name: "mgmt", DisableIpv6: u32(0)})
	if err != nil {
		t.Fatal(err)
	}
	mgmt = byName(st)["mgmt"]
	if mgmt.IpForward != nil || mgmt.AcceptRa != nil || mgmt.DisableIpv6 == nil {
		t.Errorf("after replacing the set: %v", mgmt)
	}
	if h.nl.Conf(platform.IPv4Forwarding, "eth0") != 1 {
		t.Error("a parameter left out was changed in the kernel")
	}

	// The other network RPCs keep them.
	if _, err := h.api.NetworkSet(ctx, &api.NetworkSetRequest{Name: "mgmt", Ips: byName(st)["mgmt"].GetIps()}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "v9", Kind: config.KindVlan, Parent: "eth2", VlanId: 9}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.api.NetworkInterfaceKernelSet(ctx, &api.NetworkInterfaceKernelSetRequest{Name: "v9", AcceptRa: u32(2)}); err != nil {
		t.Fatal(err)
	}
	st, err = h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "v9", Kind: config.KindVlan, Parent: "eth2", VlanId: 9, Mtu: 1400})
	if err != nil {
		t.Fatal(err)
	}
	if byName(st)["mgmt"].DisableIpv6 == nil || byName(st)["v9"].GetAcceptRa() != 2 {
		t.Errorf("lost by NetworkSet / NetworkInterfaceSet: mgmt %v, v9 %v", byName(st)["mgmt"], byName(st)["v9"])
	}
}

// TestKernelSetRefusals: who may, what is valid, and what the kernel takes.
func TestKernelSetRefusals(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	off := false
	h.store.Params().Network.Physical["mgmt"] = config.PhysicalSpec{Device: "eth0", Control: &off}
	h.store.Params().Network.Vlan.Control = &off
	if _, err := h.api.NetworkInterfaceKernelSet(ctx, &api.NetworkInterfaceKernelSetRequest{Name: "mgmt", IpForward: u32(1)}); code(err) != codes.PermissionDenied {
		t.Errorf("mgmt with control off: %v", err)
	}
	for _, name := range []string{"eth0", "eth9"} {
		_, err := h.api.NetworkInterfaceKernelSet(ctx, &api.NetworkInterfaceKernelSetRequest{Name: name, IpForward: u32(1)})
		if code(err) != codes.NotFound || status.Convert(err).Message() != "network.interface."+name+" not found" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := h.api.NetworkInterfaceKernelSet(ctx, &api.NetworkInterfaceKernelSetRequest{Name: "eth2", AcceptRa: u32(3)}); code(err) != codes.InvalidArgument {
		t.Errorf("accept_ra 3: %v", err)
	}
	if _, err := h.api.NetworkSet(ctx, &api.NetworkSetRequest{Name: "eth3", Ips: []string{"fd03::1/64"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.api.NetworkInterfaceKernelSet(ctx, &api.NetworkInterfaceKernelSetRequest{Name: "eth3", DisableIpv6: u32(1)}); code(err) != codes.InvalidArgument ||
		!strings.Contains(status.Convert(err).Message(), "disable_ipv6 = 1 turns IPv6 off") {
		t.Errorf("disable_ipv6 with an IPv6 address: %v", err)
	}

	// The kernel refusing one fails the change, and what it wrote is put
	// back.
	h.nl.Fail = map[string]error{"sysctl ipv6/conf/eth3/accept_ra": unix.EPERM}
	_, err := h.api.NetworkInterfaceKernelSet(ctx, &api.NetworkInterfaceKernelSetRequest{Name: "eth3", IpForward: u32(0), AcceptRa: u32(2)})
	if code(err) != codes.FailedPrecondition || !strings.Contains(status.Convert(err).Message(), "network.interface.eth3.accept_ra: the kernel refused 2") {
		t.Errorf("refused: %v", err)
	}
	h.nl.Fail = nil
	if ifc := h.store.Setting().Network.Interface["eth3"]; ifc.IPForward != nil || ifc.AcceptRA != nil {
		t.Errorf("setting after the refusal: %+v", ifc)
	}

	// [network.vlan]'s control does not stop it on a VLAN.
	h.store.Params().Network.Vlan.Control = nil
	if _, err := h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "v9", Kind: config.KindVlan, Parent: "eth2", VlanId: 9}); err != nil {
		t.Fatal(err)
	}
	h.store.Params().Network.Vlan.Control = &off
	if _, err := h.api.NetworkInterfaceKernelSet(ctx, &api.NetworkInterfaceKernelSetRequest{Name: "v9", IpForward: u32(1)}); err != nil {
		t.Errorf("a vlan with [network.vlan] control off: %v", err)
	}
}

// TestKernelSetStartsManaging: setting a parameter on a listed device takes
// it under management; asking for nothing leaves it alone.
func TestKernelSetStartsManaging(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	st, err := h.api.NetworkInterfaceKernelSet(ctx, &api.NetworkInterfaceKernelSetRequest{Name: "eth2"})
	if err != nil || byName(st)["eth2"].GetManaged() {
		t.Errorf("nothing asked: %v, %v", err, byName(st)["eth2"])
	}
	st, err = h.api.NetworkInterfaceKernelSet(ctx, &api.NetworkInterfaceKernelSetRequest{Name: "eth2", DisableIpv6: u32(1)})
	if err != nil || !byName(st)["eth2"].GetManaged() || h.nl.Conf(platform.IPv6Disable, "eth2") != 1 {
		t.Errorf("disable_ipv6: %v, %v, kernel %d", err, byName(st)["eth2"], h.nl.Conf(platform.IPv6Disable, "eth2"))
	}
}

// TestForwardingWaitsForTheFirewallOverGRPC: after a failed firewall update,
// a change asking for ip_forward = 1 is taken into the setting but does not
// turn forwarding on; the firewall change that succeeds turns it on.
func TestForwardingWaitsForTheFirewallOverGRPC(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	if !h.store.Setting().Firewall.Enabled {
		t.Fatal("the test needs the default setting's firewall enabled")
	}
	h.fail("iptables-restore --noflush", errors.New("restore failed"))
	if err := h.api.d.Firewall.Apply(ctx, h.store.Setting()); err == nil {
		t.Fatal("the firewall update did not fail")
	}
	// The network change tries the firewall again, which fails again: the
	// change goes ahead, forwarding stays off.
	h.fail("iptables-restore --noflush", errors.New("restore failed"))
	st, err := h.api.NetworkInterfaceKernelSet(ctx, &api.NetworkInterfaceKernelSetRequest{Name: "eth2", IpForward: u32(1)})
	if err != nil {
		t.Fatal(err)
	}
	if byName(st)["eth2"].GetIpForward() != 1 || h.nl.Conf(platform.IPv4Forwarding, "eth2") != 0 {
		t.Errorf("setting %v, kernel %d; want 1 in the setting and forwarding still off",
			byName(st)["eth2"], h.nl.Conf(platform.IPv4Forwarding, "eth2"))
	}
	if _, err := h.api.FirewallSet(ctx, &api.FirewallSetRequest{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if h.nl.Conf(platform.IPv4Forwarding, "eth2") != 1 {
		t.Error("forwarding not on after the firewall update succeeded")
	}
}
