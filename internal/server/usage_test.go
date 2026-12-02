package server

import (
	"context"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/emptypb"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	api "systemcore/pkg/api/v1"
)

// TestMonitorResourceHasInterfaces: the samples list NetworkGet's interfaces
// by its names and in its order, with the kernel's counters, and follow a
// change to the setting.
func TestMonitorResourceHasInterfaces(t *testing.T) {
	h := networkHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.nl.SetStats("eth0", platform.LinkStats{RxBytes: 1500, TxBytes: 700, RxPackets: 3, TxPackets: 2, TxErrors: 1})
	go h.api.d.Sampler.Run(ctx)

	// sample waits for a sample taken after since.
	sample := func(since time.Time) *api.ResourceSnapshot {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if r, err := h.api.MonitorResource(ctx, &emptypb.Empty{}); err == nil && r.GetAt().AsTime().After(since) {
				return r
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("no sample")
		return nil
	}
	names := func() []string {
		st, err := h.api.NetworkGet(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, ifc := range st.GetInterfaces() {
			out = append(out, ifc.GetName())
		}
		return out
	}
	usageNames := func(r *api.ResourceSnapshot) []string {
		var out []string
		for _, u := range r.GetInterfaces() {
			out = append(out, u.GetName())
		}
		return out
	}

	r := sample(time.Time{})
	if got, want := usageNames(r), names(); !slices.Equal(got, want) {
		t.Errorf("interfaces %v, NetworkGet's %v", got, want)
	}
	if mgmt := r.GetInterfaces()[0]; mgmt.GetName() != "mgmt" || mgmt.GetRxBytes() != 1500 || mgmt.GetTxErrors() != 1 ||
		mgmt.GetRxBytesPerSec() != 0 {
		t.Errorf("mgmt %v", mgmt)
	}

	changed := time.Now()
	if _, err := h.api.NetworkInterfaceSet(ctx, &api.NetworkInterfaceSetRequest{Name: "br0", Kind: config.KindBridge}); err != nil {
		t.Fatal(err)
	}
	r = sample(changed)
	if got, want := usageNames(r), names(); !slices.Equal(got, want) || !slices.Contains(got, "br0") {
		t.Errorf("after a bridge was added: %v, NetworkGet's %v", got, want)
	}
	// Right after a sample, 4000 bytes more: the next one has them over
	// about a second.
	h.nl.SetStats("eth0", platform.LinkStats{RxBytes: 1500 + 4000, TxBytes: 700, RxPackets: 3, TxPackets: 2})
	r = sample(r.GetAt().AsTime())
	i := slices.IndexFunc(r.GetInterfaces(), func(u *api.InterfaceUsage) bool { return u.GetName() == "mgmt" })
	if rate := r.GetInterfaces()[i].GetRxBytesPerSec(); rate < 2000 || rate > 8000 {
		t.Errorf("mgmt rx rate %v: %v", rate, r.GetInterfaces())
	}
}
