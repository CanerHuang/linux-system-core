package daemon

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
	"systemcore/internal/subsys/netctl"
)

func TestCameBack(t *testing.T) {
	up := platform.Link{Index: 3, Flags: unix.IFF_UP | unix.IFF_LOWER_UP}
	noCarrier := platform.Link{Index: 3, Flags: unix.IFF_UP}
	down := platform.Link{Index: 3, Flags: unix.IFF_LOWER_UP}
	replaced := platform.Link{Index: 7, Flags: unix.IFF_UP | unix.IFF_LOWER_UP}
	replacedDown := platform.Link{Index: 9}

	seen := map[string]linkSeen{}
	steps := []struct {
		what string
		ev   netctl.LinkEvent
		want bool
	}{
		{"first sight counts as appearing", netctl.LinkEvent{Managed: true, Name: "lan", Present: true, Link: up}, true},
		{"nothing changed", netctl.LinkEvent{Managed: true, Name: "lan", Present: true, Link: up}, false},
		{"carrier lost", netctl.LinkEvent{Managed: true, Name: "lan", Present: true, Link: noCarrier}, false},
		{"carrier back", netctl.LinkEvent{Managed: true, Name: "lan", Present: true, Link: up}, false},
		// lan is disabled in these: someone setting it down is no news.
		{"admin down", netctl.LinkEvent{Managed: true, Name: "lan", Present: true, Link: down}, false},
		{"admin up", netctl.LinkEvent{Managed: true, Name: "lan", Present: true, Link: up}, true},
		// Enabled, it is pulled back up.
		{"admin down while enabled", netctl.LinkEvent{Managed: true, Enabled: true, Name: "lan", Present: true, Link: down}, true},
		{"admin up again", netctl.LinkEvent{Managed: true, Enabled: true, Name: "lan", Present: true, Link: up}, true},
		{"new ifindex without a deletion seen", netctl.LinkEvent{Managed: true, Name: "lan", Present: true, Link: replaced}, true},
		{"gone", netctl.LinkEvent{Managed: true, Name: "lan"}, false},
		{"back, still down", netctl.LinkEvent{Managed: true, Name: "lan", Present: true, Link: replacedDown}, true},
		{"another alias is tracked on its own", netctl.LinkEvent{Managed: true, Name: "mgmt"}, false},
		{"a vlan appears", netctl.LinkEvent{Managed: true, Name: "v1", Kind: config.KindVlan, Present: true, Link: up}, true},
		// One this daemon creates is created again when it goes.
		{"the vlan is deleted", netctl.LinkEvent{Managed: true, Name: "v1", Kind: config.KindVlan}, true},
		{"and stays gone", netctl.LinkEvent{Managed: true, Name: "v1", Kind: config.KindVlan}, false},
	}
	for _, st := range steps {
		if got := cameBack(seen, st.ev); got != st.want {
			t.Errorf("%s: cameBack = %v, want %v", st.what, got, st.want)
		}
	}
}

// fakeStore hands out one setting and records each Hold.
type fakeStore struct {
	s *config.Setting

	mu    sync.Mutex
	holds int
	done  chan struct{}
}

func (f *fakeStore) Hold(fn func(*config.Setting) error) error {
	err := fn(f.s)
	f.mu.Lock()
	f.holds++
	f.mu.Unlock()
	f.done <- struct{}{}
	return err
}

func TestRelinkPutsBackWhatTheKernelTook(t *testing.T) {
	p := &config.Params{Network: config.NetworkParams{Physical: map[string]config.PhysicalSpec{
		"lan": {Device: "eth1"},
	}}}
	s := &config.Setting{
		Network: config.SettingNetwork{Interface: map[string]config.SettingInterface{
			"lan": {IPs: []string{"192.168.1.1/24", "2001:db8::1/64"}},
		}},
		Route: []config.SettingRoute{{Destination: "10.0.0.0/8", Gateway: "192.168.1.254", Interface: "lan"}},
	}
	nl := &fake.Linker{}
	eth1 := nl.AddLink("eth1")
	eth1.Flags |= unix.IFF_UP
	nl.SetLink(eth1)
	nl.Seed([]platform.Addr{
		{LinkIndex: eth1.Index, Prefix: netip.MustParsePrefix("192.168.1.1/24"), Flags: unix.IFA_F_PERMANENT},
		{LinkIndex: eth1.Index, Prefix: netip.MustParsePrefix("2001:db8::1/64"), Flags: unix.IFA_F_PERMANENT},
	}, []platform.Route{{LinkIndex: eth1.Index, Dst: netip.MustParsePrefix("10.0.0.0/8"),
		Gateway: netip.MustParseAddr("192.168.1.254"), Protocol: unix.RTPROT_BOOT}})
	net := netctl.New(p, nl, platform.Systemctl{Path: "systemctl", Run: &fake.Runner{}})
	store := &fakeStore{s: s, done: make(chan struct{}, 8)}

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { relink(ctx, store, net); close(stopped) }()

	converged := func() bool {
		t.Helper()
		select {
		case <-store.done:
			return true
		case <-time.After(3 * netctl.Settle):
			return false
		}
	}
	// Startup: the interface counts as appearing, and with nothing missing
	// the converge changes nothing.
	if !converged() {
		t.Fatal("no converge after the watch started")
	}
	if got := nl.Calls(); len(got) != 0 {
		t.Errorf("startup converge changed an interface that was already right: %q", got)
	}

	// A pulled cable is not acted on.
	noCarrier := eth1
	noCarrier.Flags &^= unix.IFF_LOWER_UP
	nl.SetLink(noCarrier)
	nl.SetLink(eth1)
	if converged() {
		t.Error("a carrier flap was converged")
	}

	// Down and up again inside one settle window: the kernel dropped the
	// route and the v6 address, and both are put back.
	down := eth1
	down.Flags &^= unix.IFF_UP
	nl.SetLink(down)
	nl.SetLink(eth1)
	if !converged() {
		t.Fatal("no converge after admin down and up")
	}
	want := []string{
		"addr add eth1 2001:db8::1/64",
		"route add 10.0.0.0/8 via 192.168.1.254 dev eth1",
	}
	if got := nl.Calls(); !slices.Equal(got, want) {
		t.Errorf("calls:\n got %q\nwant %q", got, want)
	}

	// The device goes away and a new one takes its name: it is brought up
	// and given everything.
	nl.ResetCalls()
	nl.RemoveLink("eth1")
	nl.AddLink("eth1")
	if !converged() {
		t.Fatal("no converge after the device reappeared")
	}
	want = []string{
		"link up eth1",
		"addr add eth1 192.168.1.1/24",
		"addr add eth1 2001:db8::1/64",
		"route add 10.0.0.0/8 via 192.168.1.254 dev eth1",
	}
	if got := nl.Calls(); !slices.Equal(got, want) {
		t.Errorf("calls:\n got %q\nwant %q", got, want)
	}

	cancel()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("relink did not return after cancel")
	}
	if store.holds != 3 {
		t.Errorf("converged %d times, want 3", store.holds)
	}
}
