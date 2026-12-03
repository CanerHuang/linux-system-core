package server

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	api "systemcore/pkg/api/v1"
)

func gigabitNIC(h *harness, device string) {
	modes := platform.MaskOf(platform.LinkMode{Speed: 100, Duplex: platform.DuplexFull},
		platform.LinkMode{Speed: 1000, Duplex: platform.DuplexFull})
	h.nl.SetLinkSettingsOf(device, platform.LinkSettings{Autoneg: true, Speed: 1000, Duplex: platform.DuplexFull,
		Supported: modes, Advertising: modes})
}

func ptr[T any](v T) *T { return &v }

// TestNetworkInterfaceLinkSet: the setting and the NIC's actual values in
// NetworkGet, each refusal with its code, and a refused set put back.
func TestNetworkInterfaceLinkSet(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	gigabitNIC(h, "eth2")
	st, err := h.api.NetworkInterfaceLinkSet(ctx, &api.NetworkInterfaceLinkSetRequest{Name: "eth2", Autoneg: ptr(false), Speed: ptr(uint32(100)), Duplex: ptr("full")})
	if err != nil {
		t.Fatal(err)
	}
	eth2 := byName(st)["eth2"]
	if !eth2.GetManaged() || eth2.Autoneg == nil || eth2.GetAutoneg() || eth2.GetSpeed() != 100 || eth2.GetDuplex() != "full" ||
		eth2.GetLinkSpeedMbps() != 100 || eth2.GetLinkDuplex() != "full" || !slices.Equal(eth2.GetLinkModes(), []string{"100/full", "1000/full"}) {
		t.Errorf("eth2 = %v", eth2)
	}
	if mgmt := byName(st)["mgmt"]; mgmt.Autoneg != nil || mgmt.Speed != nil || mgmt.Duplex != nil {
		t.Errorf("mgmt has a link setting: %v", mgmt)
	}

	// Nothing given: back to leaving the link alone, which stays as it is.
	st, err = h.api.NetworkInterfaceLinkSet(ctx, &api.NetworkInterfaceLinkSetRequest{Name: "eth2"})
	if err != nil {
		t.Fatal(err)
	}
	if eth2 := byName(st)["eth2"]; eth2.Autoneg != nil || eth2.GetLinkSpeedMbps() != 100 {
		t.Errorf("left alone: %v", eth2)
	}
	// On a listed device nothing manages, nothing given does nothing.
	if _, err := h.api.NetworkInterfaceLinkSet(ctx, &api.NetworkInterfaceLinkSetRequest{Name: "eth3"}); err != nil {
		t.Fatal(err)
	}
	if _, managed := h.store.Setting().Network.Interface["eth3"]; managed {
		t.Error("eth3 is managed")
	}

	if _, err := h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "v9", Kind: config.KindVlan, Parent: "mgmt", VlanId: 9}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		req  *api.NetworkInterfaceLinkSetRequest
		code codes.Code
		want string
	}{
		{"speed without autoneg", &api.NetworkInterfaceLinkSetRequest{Name: "eth2", Speed: ptr(uint32(100)), Duplex: ptr("full")},
			codes.InvalidArgument, "speed and duplex need autoneg"},
		{"speed without duplex", &api.NetworkInterfaceLinkSetRequest{Name: "eth2", Autoneg: ptr(true), Speed: ptr(uint32(100))},
			codes.InvalidArgument, "speed and duplex go together"},
		{"speed 0", &api.NetworkInterfaceLinkSetRequest{Name: "eth2", Autoneg: ptr(false), Speed: ptr(uint32(0)), Duplex: ptr("full")},
			codes.InvalidArgument, "speed 0 must be"},
		{"duplex", &api.NetworkInterfaceLinkSetRequest{Name: "eth2", Autoneg: ptr(false), Speed: ptr(uint32(100)), Duplex: ptr("auto")},
			codes.InvalidArgument, `duplex "auto"`},
		{"a vlan", &api.NetworkInterfaceLinkSetRequest{Name: "v9", Autoneg: ptr(true)},
			codes.InvalidArgument, "a vlan has none"},
		{"no link settings", &api.NetworkInterfaceLinkSetRequest{Name: "eth3", Autoneg: ptr(true)},
			codes.FailedPrecondition, "its driver has no link settings"},
		{"no such mode", &api.NetworkInterfaceLinkSetRequest{Name: "eth2", Autoneg: ptr(true), Speed: ptr(uint32(10)), Duplex: ptr("half")},
			codes.FailedPrecondition, "cannot be set to autoneg 10/half"},
		{"no such mode, forced", &api.NetworkInterfaceLinkSetRequest{Name: "eth2", Autoneg: ptr(false), Speed: ptr(uint32(10)), Duplex: ptr("full")},
			codes.FailedPrecondition, "cannot be set to 10/full forced"},
		{"no such interface", &api.NetworkInterfaceLinkSetRequest{Name: "eth9", Autoneg: ptr(true)}, codes.NotFound, ""},
	} {
		if _, err := h.api.NetworkInterfaceLinkSet(ctx, tc.req); status.Code(err) != tc.code || !strings.Contains(status.Convert(err).Message(), tc.want) {
			t.Errorf("%s: %v, want %v with %q", tc.name, err, tc.code, tc.want)
		}
	}
	if ifc := h.store.Setting().Network.Interface["eth2"]; ifc.Autoneg != nil {
		t.Errorf("a refused change stayed: %+v", ifc)
	}
	if _, managed := h.store.Setting().Network.Interface["eth3"]; managed {
		t.Error("a refused change left eth3 managed")
	}
}

// TestNetworkInterfaceLinkSetRefusedPutBack: a driver that turns
// autonegotiation off on its way to refusing, on a NIC without a link
// setting: FailedPrecondition, the setting as it was, and the NIC too.
func TestNetworkInterfaceLinkSetRefusedPutBack(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	gigabitNIC(h, "eth2")
	before, err := h.nl.LinkSettings("eth2")
	if err != nil {
		t.Fatal(err)
	}
	_, managed := h.store.Setting().Network.Interface["eth2"]
	h.nl.Refuses("eth2", true, func(ls platform.LinkSettings) bool { return !ls.Autoneg && ls.Speed == 100 })
	_, err = h.api.NetworkInterfaceLinkSet(ctx, &api.NetworkInterfaceLinkSetRequest{Name: "eth2", Autoneg: ptr(false), Speed: ptr(uint32(100)), Duplex: ptr("full")})
	if msg := status.Convert(err).Message(); status.Code(err) != codes.FailedPrecondition ||
		!strings.Contains(msg, "the driver refused 100/full forced") || strings.Contains(msg, "not back") {
		t.Errorf("refused: %v", err)
	}
	if ifc, ok := h.store.Setting().Network.Interface["eth2"]; ok != managed || ifc.Autoneg != nil {
		t.Errorf("the setting changed: %+v", ifc)
	}
	after, err := h.nl.LinkSettings("eth2")
	if err != nil || !after.Autoneg || !slices.Equal(after.Advertising.Modes(), before.Advertising.Modes()) {
		t.Errorf("the NIC is %v, was %v (%v)", after, before, err)
	}
}

func TestNetworkInterfaceLinkSetControl(t *testing.T) {
	h := newHarness(t, func(params string) string {
		return strings.Replace(params, "[network.physical.mgmt]\ndevice  = \"eth0\"\ncontrol = true", "[network.physical.mgmt]\ndevice  = \"eth0\"\ncontrol = false", 1)
	})
	_, err := h.api.NetworkInterfaceLinkSet(context.Background(), &api.NetworkInterfaceLinkSetRequest{Name: "mgmt", Autoneg: ptr(true)})
	if status.Code(err) != codes.PermissionDenied {
		t.Errorf("control = false: %v", err)
	}
}

// TestMonitorOnlyDevices: a device [monitor] extra_interfaces lists is in
// the samples only; NetworkGet does not have it, and the setting RPCs refuse
// it as they refuse any name hide keeps out, with nothing taken on.
func TestMonitorOnlyDevices(t *testing.T) {
	h := newHarness(t, func(params string) string {
		params = strings.Replace(params, "[network.discover]\nkinds = []\nhide  = []", "[network.discover]\nkinds = []\nhide  = [\"ogstun*\"]", 1)
		return strings.Replace(params, "extra_interfaces       = []", "extra_interfaces = [\"ogstun*\", \"eth*\"]", 1)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.nl.AddVirtualLink("ogstun0", "tun")
	st, err := h.api.NetworkGet(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, listed := byName(st)["ogstun0"]; listed {
		t.Error("NetworkGet has ogstun0")
	}
	for name, err := range map[string]error{
		"NetworkSet":              second(h.api.NetworkSet(ctx, &api.NetworkSetRequest{Name: "ogstun0"})),
		"NetworkInterfaceLinkSet": second(h.api.NetworkInterfaceLinkSet(ctx, &api.NetworkInterfaceLinkSetRequest{Name: "ogstun0", Autoneg: ptr(true)})),
		"NetworkInterfaceDisable": second(h.api.NetworkInterfaceDisable(ctx, &api.NetworkInterfaceRef{Name: "ogstun0"})),
	} {
		if status.Code(err) != codes.InvalidArgument || !strings.Contains(status.Convert(err).Message(), "hidden by [network.discover].hide") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, managed := h.store.Setting().Network.Interface["ogstun0"]; managed {
		t.Error("ogstun0 was taken on")
	}
	go h.api.d.Sampler.Run(ctx)
	var r *api.ResourceSnapshot
	for range 200 {
		if r, err = h.api.MonitorResource(ctx, &emptypb.Empty{}); err == nil {
			break
		}
		select {
		case <-ctx.Done():
		default:
		}
		sleepShort()
	}
	if r == nil {
		t.Fatal("no sample")
	}
	var names []string
	for _, u := range r.GetInterfaces() {
		names = append(names, u.GetName())
		if u.GetName() == "ogstun0" && (!u.GetMonitorOnly() || u.GetDeviceKind() != "tun" || !u.GetCarrier()) {
			t.Errorf("ogstun0 %v", u)
		}
		if u.GetName() == "mgmt" && (u.GetMonitorOnly() || u.GetDeviceKind() != "physical") {
			t.Errorf("mgmt %v", u)
		}
	}
	if names[len(names)-1] != "ogstun0" || slices.Contains(names, "eth0") {
		t.Errorf("interfaces %v", names)
	}
}

func sleepShort() { <-time.After(20 * time.Millisecond) }

// TestNetworkStateStreamPushesLinkSpeed: the speed a NIC's link runs at
// changing is pushed.
func TestNetworkStateStreamPushesLinkSpeed(t *testing.T) {
	h := newHarness(t, nil)
	gigabitNIC(h, "eth0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.api.WatchNetwork(ctx)
	rec := &streamRecorder[api.NetworkState]{ctx: ctx, sent: make(chan *api.NetworkState, 8)}
	go h.api.NetworkStateStream(&emptypb.Empty{}, rec)
	next := func() *api.NetworkInterface {
		t.Helper()
		select {
		case m := <-rec.sent:
			return m.GetInterfaces()[0]
		case <-time.After(5 * time.Second):
			t.Fatal("nothing pushed")
			return nil
		}
	}
	if first := next(); first.GetLinkSpeedMbps() != 1000 {
		t.Errorf("first %v", first)
	}
	ls, _ := h.nl.LinkSettings("eth0")
	ls.Speed = 100
	h.nl.SetLinkSettingsOf("eth0", ls)
	eth0, _ := h.nl.LinkByName("eth0")
	h.nl.SetLink(eth0) // the kernel's event when the link comes back at another speed
	if got := next(); got.GetLinkSpeedMbps() != 100 {
		t.Errorf("after the speed changed %v", got)
	}
}
