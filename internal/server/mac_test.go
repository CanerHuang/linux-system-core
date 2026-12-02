package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"systemcore/internal/config"
	api "systemcore/pkg/api/v1"
)

// randomMAC reports a mac as the store makes them: unicast and locally
// administered, lowercase.
func randomMAC(mac string) bool {
	_, err := config.ParseMAC(mac)
	return err == nil && mac == strings.ToLower(mac) && strings.ContainsRune("26ae", rune(mac[1]))
}

// TestBridgeMACOverGRPC: a new bridge gets a random mac, one left out keeps
// it, one given goes onto the bridge as it is; every refusal has its code.
func TestBridgeMACOverGRPC(t *testing.T) {
	h := networkHarness(t)
	ctx := context.Background()
	set := func(req *api.NetworkInterfaceSetRequest) (*api.NetworkInterface, error) {
		st, err := h.api.NetworkInterfaceSet(ctx, req)
		return byName(st)[req.GetName()], err
	}
	setting := func(name string) string { return h.store.Setting().Network.Interface[name].MAC }

	br, err := set(&api.NetworkInterfaceSetRequest{Name: "br0", Kind: config.KindBridge, Ports: []string{"eth2"}})
	if err != nil {
		t.Fatal(err)
	}
	first := setting("br0")
	if !randomMAC(first) || br.GetMac() != first {
		t.Fatalf("new bridge: setting %q, state %q", first, br.GetMac())
	}
	dev, _ := h.nl.LinkByName("br0")
	if br, err = set(&api.NetworkInterfaceSetRequest{Name: "br0", Kind: config.KindBridge, Ports: []string{"eth2"},
		Ips: []string{"192.168.10.1/24"}}); err != nil || setting("br0") != first || br.GetMac() != first {
		t.Errorf("left out: %v, setting %q, state %q, want %q", err, setting("br0"), br.GetMac(), first)
	}
	if br, err = set(&api.NetworkInterfaceSetRequest{Name: "br0", Kind: config.KindBridge, Ports: []string{"eth2"},
		Ips: []string{"192.168.10.1/24"}, Mac: "02:AA:00:00:00:01"}); err != nil || setting("br0") != "02:aa:00:00:00:01" ||
		br.GetMac() != "02:aa:00:00:00:01" {
		t.Errorf("given: %v, setting %q, state %q", err, setting("br0"), br.GetMac())
	}
	if now, _ := h.nl.LinkByName("br0"); now.Index != dev.Index {
		t.Error("a new mac made the bridge again")
	}

	off := false
	for _, tc := range []struct {
		name string
		req  *api.NetworkInterfaceSetRequest
		code codes.Code
		want string
	}{
		{"writing", &api.NetworkInterfaceSetRequest{Name: "br1", Kind: config.KindBridge, Mac: "02-00-00-00-00-01"},
			codes.InvalidArgument, "network.interface.br1.mac: \"02-00-00-00-00-01\" is not a mac"},
		{"multicast", &api.NetworkInterfaceSetRequest{Name: "br1", Kind: config.KindBridge, Mac: "01:00:5e:00:00:01"},
			codes.InvalidArgument, "is a multicast address"},
		{"zeros", &api.NetworkInterfaceSetRequest{Name: "br1", Kind: config.KindBridge, Mac: "00:00:00:00:00:00"},
			codes.InvalidArgument, "is all zeros"},
		{"shared", &api.NetworkInterfaceSetRequest{Name: "br1", Kind: config.KindBridge, Mac: "02:aa:00:00:00:01"},
			codes.InvalidArgument, `network.interface.br0.mac "02:aa:00:00:00:01" and network.interface.br1.mac "02:aa:00:00:00:01" are the same address`},
		// The bridge changed sorts first: both are named all the same.
		{"shared, the other way", &api.NetworkInterfaceSetRequest{Name: "a0", Kind: config.KindBridge, Mac: "02:aa:00:00:00:01"},
			codes.InvalidArgument, `network.interface.a0.mac "02:aa:00:00:00:01" and network.interface.br0.mac "02:aa:00:00:00:01" are the same address`},
		{"vlan", &api.NetworkInterfaceSetRequest{Name: "v1", Kind: config.KindVlan, Parent: "mgmt", VlanId: 1, Mac: "02:00:00:00:00:07"},
			codes.InvalidArgument, "network.interface.v1.mac: only a bridge has a mac"},
	} {
		if _, err := set(tc.req); status.Code(err) != tc.code || !strings.Contains(status.Convert(err).Message(), tc.want) {
			t.Errorf("%s: %v, want %v with %q", tc.name, err, tc.code, tc.want)
		}
	}

	h.nl.Fail = map[string]error{"link mac": unix.EADDRNOTAVAIL}
	if _, err := set(&api.NetworkInterfaceSetRequest{Name: "br0", Kind: config.KindBridge, Ports: []string{"eth2"},
		Ips: []string{"192.168.10.1/24"}, Mac: "02:aa:00:00:00:02"}); status.Code(err) != codes.FailedPrecondition ||
		setting("br0") != "02:aa:00:00:00:01" {
		t.Errorf("refused by the kernel: %v, setting %q", err, setting("br0"))
	}
	h.nl.Fail = nil

	// Deleted and set again, or a vlan of that name before: a new one.
	if _, err := h.api.NetworkInterfaceDelete(ctx, &api.NetworkInterfaceRef{Name: "br0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := set(&api.NetworkInterfaceSetRequest{Name: "br0", Kind: config.KindBridge}); err != nil ||
		setting("br0") == "02:aa:00:00:00:01" || !randomMAC(setting("br0")) {
		t.Errorf("set again: %v, %q", err, setting("br0"))
	}
	if _, err := set(&api.NetworkInterfaceSetRequest{Name: "v2", Kind: config.KindVlan, Parent: "mgmt", VlanId: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := set(&api.NetworkInterfaceSetRequest{Name: "v2", Kind: config.KindBridge}); err != nil || !randomMAC(setting("v2")) {
		t.Errorf("a vlan made a bridge: %v, %q", err, setting("v2"))
	}

	h.store.Params().Network.Bridge.Control = &off
	if _, err := set(&api.NetworkInterfaceSetRequest{Name: "br0", Kind: config.KindBridge, Mac: "02:aa:00:00:00:03"}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("control = false: %v", err)
	}
}

// TestNetworkStateStreamPushesMACChanges: a mac that changes on the host is
// pushed like any other change.
func TestNetworkStateStreamPushesMACChanges(t *testing.T) {
	h := newHarness(t, nil)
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
	eth0, _ := h.nl.LinkByName("eth0")
	if first := next(); first.GetMac() != eth0.MAC || first.GetMac() == "" {
		t.Errorf("initial mac %q, want %q", first.GetMac(), eth0.MAC)
	}
	eth0.MAC = "02:00:00:00:00:42"
	h.nl.SetLink(eth0)
	if got := next(); got.GetMac() != "02:00:00:00:00:42" {
		t.Errorf("after a new mac %q", got.GetMac())
	}
}
