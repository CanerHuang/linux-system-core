package netctl

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
)

func params() *config.Params {
	off := false
	return &config.Params{Network: config.NetworkParams{
		Physical: map[string]config.PhysicalSpec{
			"mgmt": {Device: "eth0", Control: &off},
			"lan":  {Device: "eth1"},
		},
		Takeover: shippedTakeover(),
	}}
}

// shippedTakeover is the [network.takeover] the params file ships with. Params
// built in code take it over in name order, hence the prefixes.
func shippedTakeover() map[string]config.TakeoverSpec {
	return map[string]config.TakeoverSpec{
		"a-networkmanager":   {Unit: "NetworkManager.service", Action: config.TakeoverDisable, Stop: true},
		"b-network-manager":  {Unit: "network-manager.service", Action: config.TakeoverDisable, Stop: true},
		"c-ifupdown":         {Unit: "networking.service", Action: config.TakeoverDisable},
		"d-networkd":         {Unit: "systemd-networkd.service", Action: config.TakeoverMask, Stop: true},
		"e-ifupdown-hotplug": {Unit: "ifup@.service", Action: config.TakeoverMask},
	}
}

func setting(ips map[string][]string, routes ...config.SettingRoute) *config.Setting {
	s := &config.Setting{Network: config.SettingNetwork{Interface: map[string]config.SettingInterface{}}, Route: routes}
	for alias, list := range ips {
		s.Network.Interface[alias] = config.SettingInterface{IPs: list}
	}
	return s
}

func newController(t *testing.T) (*Controller, *fake.Linker, *fake.Runner) {
	t.Helper()
	nl := &fake.Linker{}
	nl.AddLink("eth0")
	nl.AddLink("eth1")
	run := &fake.Runner{}
	return New(params(), nl, platform.Systemctl{Path: "systemctl", Run: run}), nl, run
}

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestConvergeInterfacesDiffsAddresses(t *testing.T) {
	c, nl, _ := newController(t)
	eth0, _ := nl.LinkByName("eth0")
	nl.Seed([]platform.Addr{
		{LinkIndex: eth0.Index, Prefix: pfx("192.168.1.150/24"), Flags: unix.IFA_F_PERMANENT},
		{LinkIndex: eth0.Index, Prefix: pfx("10.0.0.5/8"), Flags: unix.IFA_F_PERMANENT},
		// The kernel's own v6 addresses are not ours to remove.
		{LinkIndex: eth0.Index, Prefix: pfx("fe80::1/64"), Scope: unix.RT_SCOPE_LINK, Flags: unix.IFA_F_PERMANENT},
		{LinkIndex: eth0.Index, Prefix: pfx("2001:db8::abcd/64")}, // autoconfigured, not permanent
	}, nil)

	s := setting(map[string][]string{
		// Host bits are part of the address (INV-11).
		"mgmt": {"192.168.1.150/24", "192.168.80.135/24"},
		"lan":  {"2001:db8:1::1/64"},
	})
	if err := c.ConvergeInterfaces(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"link up eth1",
		"addr add eth1 2001:db8:1::1/64",
		"link up eth0",
		"addr del eth0 10.0.0.5/8",
		"addr add eth0 192.168.80.135/24",
	}
	if got := nl.Calls(); !slices.Equal(got, want) {
		t.Errorf("calls:\n got %q\nwant %q", got, want)
	}

	// A second run finds nothing to do.
	nl.ResetCalls()
	if err := c.ConvergeInterfaces(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if got := nl.Calls(); len(got) != 0 {
		t.Errorf("second converge changed things: %q", got)
	}
}

func TestMTUZeroIsLeftAlone(t *testing.T) {
	c, nl, _ := newController(t)
	s := setting(map[string][]string{"mgmt": nil, "lan": nil})
	if err := c.ConvergeInterfaces(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	for _, call := range nl.Calls() {
		if call[:8] == "link mtu" {
			t.Errorf("mtu 0 touched the link: %s", call)
		}
	}

	nl.ResetCalls()
	lan := s.Network.Interface["lan"]
	lan.MTU = 9000
	s.Network.Interface["lan"] = lan
	if err := c.ConvergeInterfaces(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if got := nl.Calls(); !slices.Equal(got, []string{"link mtu eth1 9000"}) {
		t.Errorf("calls = %q, want only the mtu change", got)
	}
}

// TestRemovesBeforeAdding: renumbering within a subnet must not let the old
// primary take the new secondary down with it.
func TestRemovesBeforeAdding(t *testing.T) {
	c, nl, _ := newController(t)
	eth0, _ := nl.LinkByName("eth0")
	nl.Seed([]platform.Addr{{LinkIndex: eth0.Index, Prefix: pfx("10.0.1.41/24"), Flags: unix.IFA_F_PERMANENT}}, nil)
	if err := c.ConvergeInterfaces(context.Background(), setting(map[string][]string{"mgmt": {"10.0.1.42/24"}})); err != nil {
		t.Fatal(err)
	}
	calls := nl.Calls()
	del := slices.Index(calls, "addr del eth0 10.0.1.41/24")
	add := slices.Index(calls, "addr add eth0 10.0.1.42/24")
	if del < 0 || add < 0 || del > add {
		t.Errorf("calls = %q, want the delete before the add", calls)
	}
}

func TestMissingDeviceIsReported(t *testing.T) {
	nl := &fake.Linker{}
	nl.AddLink("eth0") // eth1 is gone
	c := New(params(), nl, platform.Systemctl{Path: "systemctl", Run: &fake.Runner{}})
	err := c.ConvergeInterfaces(context.Background(), setting(map[string][]string{"mgmt": {"10.0.0.1/24"}}))
	if !errors.Is(err, ErrNotPresent) || strings.Contains(err.Error(), "eth1") {
		t.Errorf("err = %v, want ErrNotPresent naming lan and not its device", err)
	}
	// The interface that does exist was still converged.
	if !slices.Contains(nl.Calls(), "addr add eth0 10.0.0.1/24") {
		t.Errorf("eth0 was skipped: %q", nl.Calls())
	}
}

func TestConvergeRoutes(t *testing.T) {
	c, nl, _ := newController(t)
	eth0, _ := nl.LinkByName("eth0")
	nl.AddLink("docker0")
	other, _ := nl.LinkByName("docker0")
	nl.Seed(nil, []platform.Route{
		// Connected route: the kernel's (INV-12).
		{LinkIndex: eth0.Index, Dst: pfx("192.168.1.0/24"), Protocol: unix.RTPROT_KERNEL},
		// Stale static route on a managed NIC: removed.
		{LinkIndex: eth0.Index, Dst: pfx("172.16.0.0/12"), Gateway: netip.MustParseAddr("192.168.1.254"), Protocol: unix.RTPROT_BOOT},
		// Learned from an RA: the kernel's.
		{LinkIndex: eth0.Index, Dst: pfx("::/0"), Gateway: netip.MustParseAddr("fe80::1"), Protocol: unix.RTPROT_RA},
		// Not a declared device: not ours.
		{LinkIndex: other.Index, Dst: pfx("10.88.0.0/16"), Gateway: netip.MustParseAddr("10.88.0.1"), Protocol: unix.RTPROT_BOOT},
	})
	s := setting(nil,
		config.SettingRoute{Destination: "0.0.0.0/0", Gateway: "192.168.1.1", Interface: "mgmt"},
		config.SettingRoute{Destination: "10.20.30.0/24", Gateway: "192.168.1.2", Interface: "mgmt"},
	)
	if err := c.ConvergeRoutes(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	// Missing routes go in before extra ones come out.
	want := []string{
		"route add 0.0.0.0/0 via 192.168.1.1 dev eth0",
		"route add 10.20.30.0/24 via 192.168.1.2 dev eth0",
		"route del 172.16.0.0/12 via 192.168.1.254 dev eth0",
	}
	if got := nl.Calls(); !slices.Equal(got, want) {
		t.Errorf("calls:\n got %q\nwant %q", got, want)
	}
	nl.ResetCalls()
	if err := c.ConvergeRoutes(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if got := nl.Calls(); len(got) != 0 {
		t.Errorf("second converge changed things: %q", got)
	}
}

// TestOneBadRouteDoesNotBlockTheRest: the default route going in is what keeps
// the box reachable.
func TestOneBadRouteDoesNotBlockTheRest(t *testing.T) {
	c, nl, _ := newController(t)
	unreachable := errors.New("network is unreachable")
	nl.Fail = map[string]error{"route add": unreachable}
	s := setting(nil,
		config.SettingRoute{Destination: "10.20.30.0/24", Gateway: "172.31.0.1", Interface: "mgmt"},
		config.SettingRoute{Destination: "0.0.0.0/0", Gateway: "192.168.1.1", Interface: "mgmt"},
	)
	err := c.ConvergeRoutes(context.Background(), s)
	if !errors.Is(err, unreachable) {
		t.Fatalf("err = %v", err)
	}
	if got := nl.Calls(); len(got) != 2 {
		t.Errorf("calls = %q, want both routes attempted", got)
	}
}

func TestPruneUnreachableRoutes(t *testing.T) {
	s := setting(map[string][]string{"mgmt": {"10.0.1.42/24"}, "lan": {"192.168.5.1/24"}},
		config.SettingRoute{Destination: "0.0.0.0/0", Gateway: "192.168.1.1", Interface: "mgmt"},
		config.SettingRoute{Destination: "10.9.0.0/16", Gateway: "10.0.1.1", Interface: "mgmt"},
		config.SettingRoute{Destination: "172.16.0.0/12", Gateway: "192.168.1.1", Interface: "lan"},
	)
	dropped := PruneUnreachableRoutes(s, "mgmt")
	if len(dropped) != 1 || dropped[0].Gateway != "192.168.1.1" || dropped[0].Interface != "mgmt" {
		t.Errorf("dropped = %+v, want only the mgmt route via 192.168.1.1", dropped)
	}
	// Routes on other interfaces are not judged against mgmt's prefixes.
	if len(s.Route) != 2 || s.Route[1].Interface != "lan" {
		t.Errorf("kept = %+v", s.Route)
	}
}

func TestTakeOver(t *testing.T) {
	c, _, run := newController(t)
	run.Handle = func(call fake.Call) ([]byte, error) {
		unit := call.Args[len(call.Args)-1]
		switch call.Args[0] {
		case "show":
			switch unit {
			case "network-manager.service":
				return []byte("not-found\n"), nil
			case "ifup@eth0.service":
				return []byte("masked\n"), nil
			case "ifup@eth1.service":
				// The template's package need not be installed for the
				// instance to be masked.
				return []byte("not-found\n"), nil
			}
			return []byte("loaded\n"), nil
		case "is-enabled":
			return []byte("enabled\n"), nil
		case "is-active":
			return []byte("active\n"), nil
		}
		return nil, nil
	}
	var out bytes.Buffer
	saved := log.Logger
	log.Logger = zerolog.New(&out)
	defer func() { log.Logger = saved }()
	if err := c.TakeOver(context.Background()); err != nil {
		t.Fatal(err)
	}
	// An entry skipped for its unit not being installed says so, at debug.
	if !strings.Contains(out.String(), `"level":"debug","takeover":"b-network-manager","unit":"network-manager.service"`) {
		t.Errorf("no debug line for the unit that is not installed:\n%s", out.String())
	}
	want := []string{
		"systemctl show --property=LoadState --value NetworkManager.service",
		"systemctl is-enabled NetworkManager.service",
		"systemctl is-active NetworkManager.service",
		"systemctl stop NetworkManager.service",
		"systemctl disable NetworkManager.service",
		"systemctl show --property=LoadState --value network-manager.service",
		// ifupdown's unit is disabled but never stopped: stopping it would
		// ifdown every interface on the box.
		"systemctl show --property=LoadState --value networking.service",
		"systemctl is-enabled networking.service",
		"systemctl disable networking.service",
		// networkd is masked before it is stopped, so nothing can start it
		// again in between.
		"systemctl show --property=LoadState --value systemd-networkd.service",
		"systemctl is-active systemd-networkd.service",
		"systemctl mask systemd-networkd.service",
		"systemctl stop systemd-networkd.service",
		// Hotplug instances are masked, never stopped; eth0's already is.
		"systemctl show --property=LoadState --value ifup@eth1.service",
		"systemctl mask ifup@eth1.service",
		"systemctl show --property=LoadState --value ifup@eth0.service",
	}
	if got := run.Lines(); !slices.Equal(got, want) {
		t.Errorf("calls:\n got %q\nwant %q", got, want)
	}
}

// TestTakeOverMasksIdleNetworkd covers a box where networkd is installed but
// neither enabled nor running: it is still masked, because wait-online and
// its socket can start it later. Once masked, a restart leaves it alone.
func TestTakeOverMasksIdleNetworkd(t *testing.T) {
	c, _, run := newController(t)
	networkd := "loaded\n"
	run.Handle = func(call fake.Call) ([]byte, error) {
		unit := call.Args[len(call.Args)-1]
		switch call.Args[0] {
		case "show":
			switch unit {
			case "systemd-networkd.service":
				return []byte(networkd), nil
			case "ifup@eth0.service", "ifup@eth1.service":
				return []byte("masked\n"), nil
			}
			return []byte("not-found\n"), nil
		case "is-active":
			return []byte("inactive\n"), fake.ExitError("systemctl", call.Args, 3, "")
		}
		return nil, nil
	}
	if err := c.TakeOver(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := run.Lines(); !slices.Contains(got, "systemctl mask systemd-networkd.service") ||
		slices.Contains(got, "systemctl stop systemd-networkd.service") {
		t.Errorf("idle networkd: calls %q, want a mask and no stop", got)
	}

	networkd = "masked\n"
	run.Reset()
	if err := c.TakeOver(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, line := range run.Lines() {
		if strings.HasPrefix(line, "systemctl mask") || strings.HasPrefix(line, "systemctl stop") {
			t.Errorf("second takeover changed something: %q", line)
		}
	}
}

// TestTakeOverStopsAMaskedNetworkManager: a masked unit cannot start, so it is
// not disabled and is-enabled, which has no answer IsEnabled accepts for it,
// is not asked. One masked while it was running is still stopped.
func TestTakeOverStopsAMaskedNetworkManager(t *testing.T) {
	c, _, run := newController(t)
	run.Handle = func(call fake.Call) ([]byte, error) {
		unit := call.Args[len(call.Args)-1]
		switch call.Args[0] {
		case "show":
			switch unit {
			case "NetworkManager.service", "ifup@eth0.service", "ifup@eth1.service":
				return []byte("masked\n"), nil
			}
			return []byte("not-found\n"), nil
		case "is-enabled":
			return []byte("masked\n"), fake.ExitError("systemctl", call.Args, 1, "")
		case "is-active":
			return []byte("active\n"), nil
		}
		return nil, nil
	}
	if err := c.TakeOver(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"systemctl show --property=LoadState --value NetworkManager.service",
		"systemctl is-active NetworkManager.service",
		"systemctl stop NetworkManager.service",
		"systemctl show --property=LoadState --value network-manager.service",
		"systemctl show --property=LoadState --value networking.service",
		"systemctl show --property=LoadState --value systemd-networkd.service",
		"systemctl show --property=LoadState --value ifup@eth1.service",
		"systemctl show --property=LoadState --value ifup@eth0.service",
	}
	if got := run.Lines(); !slices.Equal(got, want) {
		t.Errorf("calls:\n got %q\nwant %q", got, want)
	}
}

func TestIfupUnitEscapesLikeSystemd(t *testing.T) {
	// What `systemd-escape --template ifup@.service <dev>` prints.
	for dev, want := range map[string]string{
		"enp6s18":  "ifup@enp6s18.service",
		"eth0.100": "ifup@eth0.100.service",
		"eth-0":    `ifup@eth\x2d0.service`,
		"wl+x":     `ifup@wl\x2bx.service`,
		".x":       `ifup@\x2ex.service`,
	} {
		if got := instanceUnit("ifup@.service", dev); got != want {
			t.Errorf("instanceUnit(ifup@.service, %q) = %q, want %q", dev, got, want)
		}
	}
}

func TestTakeOverRefusesMissingDevice(t *testing.T) {
	nl := &fake.Linker{}
	nl.AddLink("eth0")
	run := &fake.Runner{}
	c := New(params(), nl, platform.Systemctl{Path: "systemctl", Run: run})
	if err := c.TakeOver(context.Background()); !errors.Is(err, platform.ErrLinkNotFound) {
		t.Errorf("err = %v, want ErrLinkNotFound", err)
	}
	if len(run.Calls()) != 0 {
		t.Errorf("touched units before checking devices: %q", run.Lines())
	}
}

func TestState(t *testing.T) {
	nl := &fake.Linker{}
	eth0 := nl.AddLink("eth0")
	eth0.Flags |= unix.IFF_UP
	eth0.OperState = 6 // IF_OPER_UP
	nl.SetLink(eth0)
	c := New(params(), nl, platform.Systemctl{})
	got := c.State(setting(map[string][]string{"mgmt": {"10.0.0.1/24"}}))
	if len(got) != 2 || got[0].Name != "lan" || got[1].Name != "mgmt" {
		t.Fatalf("state = %+v", got)
	}
	lan, mgmt := got[0], got[1]
	if lan.Present || lan.OperStatus != "notpresent" || lan.AdminUp || lan.Carrier {
		t.Errorf("missing eth1 = %+v", lan)
	}
	if !mgmt.Present || !mgmt.AdminUp || !mgmt.Carrier || mgmt.OperStatus != "up" || mgmt.MTU != 1500 ||
		!slices.Equal(mgmt.IPs, []string{"10.0.0.1/24"}) || mgmt.Control {
		t.Errorf("eth0 = %+v", mgmt)
	}
}

func TestWatchReportsDeclaredDevices(t *testing.T) {
	nl := &fake.Linker{}
	nl.AddLink("eth0")
	nl.AddLink("eth1")
	p := params()
	p.Network.Discover.Kinds = []string{"physical"}
	c := New(p, nl, platform.Systemctl{Path: "systemctl", Run: &fake.Runner{}})
	other := nl.AddVirtualLink("docker0", "bridge")
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan LinkEvent, 8)
	done := make(chan error)
	go func() { done <- c.Watch(ctx, func(ev LinkEvent) { got <- ev }) }()

	next := func() LinkEvent {
		t.Helper()
		select {
		case ev := <-got:
			return ev
		case <-time.After(time.Second):
			t.Fatal("no event")
			return LinkEvent{}
		}
	}
	// The stream starts with every declared device re-read.
	eth0, _ := nl.LinkByName("eth0")
	eth1, _ := nl.LinkByName("eth1")
	if ev := next(); ev.Name != "lan" || !ev.Present || ev.Link.Index != eth1.Index {
		t.Errorf("first event = %+v, want lan present", ev)
	}
	if ev := next(); ev.Name != "mgmt" || !ev.Present || ev.Link.Index != eth0.Index {
		t.Errorf("second event = %+v, want mgmt present", ev)
	}

	nl.SetLink(other) // a bridge nobody declared, of a kind not listed
	eth1.Flags &^= unix.IFF_LOWER_UP
	nl.SetLink(eth1)
	if ev := next(); ev.Name != "lan" || !ev.Present || ev.Link.Carrier() {
		t.Errorf("after carrier loss = %+v", ev)
	}
	nl.RemoveLink("eth1")
	if ev := next(); ev.Name != "lan" || ev.Present {
		t.Errorf("after removal = %+v, want lan not present", ev)
	}
	back := nl.AddLink("eth1")
	if ev := next(); ev.Name != "lan" || !ev.Present || ev.Link.Index != back.Index || back.Index == eth1.Index {
		t.Errorf("after re-adding = %+v (old index %d)", ev, eth1.Index)
	}
	// A NIC nobody has configured is reported under its own name, as not
	// managed, so the list can show it.
	nl.AddLink("eth9")
	if ev := next(); ev.Name != "eth9" || ev.Managed || !ev.Present {
		t.Errorf("a new NIC = %+v, want eth9 present and not managed", ev)
	}

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("Watch returned %v", err)
	}
	select {
	case ev := <-got:
		t.Errorf("unexpected event %+v", ev)
	default:
	}
}

func TestConvergeLinksTouchesOnlyThoseInterfaces(t *testing.T) {
	c, nl, _ := newController(t)
	eth0, _ := nl.LinkByName("eth0")
	stale := platform.Route{LinkIndex: eth0.Index, Dst: pfx("172.16.0.0/12"),
		Gateway: netip.MustParseAddr("10.0.0.254"), Protocol: unix.RTPROT_BOOT}
	nl.Seed(nil, []platform.Route{stale})
	s := setting(map[string][]string{"mgmt": {"10.0.0.1/24"}, "lan": {"192.168.1.1/24"}},
		config.SettingRoute{Destination: "10.9.0.0/16", Gateway: "10.0.0.254", Interface: "mgmt"},
		config.SettingRoute{Destination: "0.0.0.0/0", Gateway: "192.168.1.254", Interface: "lan"},
	)
	if err := c.ConvergeLinks(context.Background(), s, []string{"lan"}); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"link up eth1",
		"addr add eth1 192.168.1.1/24",
		"route add 0.0.0.0/0 via 192.168.1.254 dev eth1",
	}
	if got := nl.Calls(); !slices.Equal(got, want) {
		t.Errorf("calls:\n got %q\nwant %q", got, want)
	}

	// A device that is gone is skipped until it comes back; the next one is
	// still done.
	nl.RemoveLink("eth1")
	nl.ResetCalls()
	if err := c.ConvergeLinks(context.Background(), s, []string{"lan", "mgmt"}); err != nil {
		t.Errorf("err = %v, want lan skipped", err)
	}
	want = []string{
		"link up eth0",
		"addr add eth0 10.0.0.1/24",
		"route add 10.9.0.0/16 via 10.0.0.254 dev eth0",
		"route del 172.16.0.0/12 via 10.0.0.254 dev eth0",
	}
	if got := nl.Calls(); !slices.Equal(got, want) {
		t.Errorf("calls:\n got %q\nwant %q", got, want)
	}
}

// TestTakeOverFollowsTheList: only what [network.takeover] names is touched,
// and nothing at all when it is empty.
func TestTakeOverFollowsTheList(t *testing.T) {
	for _, tc := range []struct {
		name     string
		takeover map[string]config.TakeoverSpec
		want     []string
	}{
		{"one unit", map[string]config.TakeoverSpec{
			"networkd": {Unit: "systemd-networkd.service", Action: config.TakeoverMask},
		}, []string{
			"systemctl show --property=LoadState --value systemd-networkd.service",
			"systemctl mask systemd-networkd.service",
		}},
		{"nothing", nil, nil},
		// There is nothing to disable in an instance that is not installed.
		{"a template to disable", map[string]config.TakeoverSpec{
			"dhcp": {Unit: "dhcpcd@.service", Action: config.TakeoverDisable},
		}, []string{
			"systemctl show --property=LoadState --value dhcpcd@eth1.service",
			"systemctl show --property=LoadState --value dhcpcd@eth0.service",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nl := &fake.Linker{}
			nl.AddLink("eth0")
			nl.AddLink("eth1")
			run := &fake.Runner{Handle: func(call fake.Call) ([]byte, error) {
				if strings.Contains(call.Args[len(call.Args)-1], "@") {
					return []byte("not-found\n"), nil
				}
				return []byte("loaded\n"), nil
			}}
			p := params()
			p.Network.Takeover = tc.takeover
			c := New(p, nl, platform.Systemctl{Path: "systemctl", Run: run})
			if err := c.TakeOver(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := run.Lines(); !slices.Equal(got, tc.want) {
				t.Errorf("calls:\n got %q\nwant %q", got, tc.want)
			}
		})
	}
}
