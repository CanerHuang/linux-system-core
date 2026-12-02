package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"systemcore/internal/config"
	"systemcore/internal/monitor"
	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
	"systemcore/internal/reconcile"
	"systemcore/internal/resetctl"
	"systemcore/internal/subsys/dnsctl"
	"systemcore/internal/subsys/fwctl"
	"systemcore/internal/subsys/hostctl"
	"systemcore/internal/subsys/netctl"
	"systemcore/internal/subsys/svcctl"
	"systemcore/internal/subsys/tzctl"
	api "systemcore/pkg/api/v1"
)

// harness is an API over the shipped systemcore.toml, with every /etc path
// moved into a temp dir and every command and netlink call faked. Nothing a
// test does reaches the machine running it.
type harness struct {
	api   *API
	store *config.Store
	run   *fake.Runner
	nl    *fake.Linker
	etc   string

	mu       sync.Mutex
	failNext map[string]error // "<tool> <first arg>" → error, once
	failAll  map[string]error // the same, every time
	refuse   string           // a restore whose input has this is refused
	// refuseAlso is another text of the same kind.
	refuseAlso string
	stopped    map[string]bool   // units a test stopped; everything else is active
	load       map[string]string // LoadState of a unit a test changed; everything else is loaded
	power      []string
}

func newHarness(t *testing.T, edit func(params string) string) *harness {
	t.Helper()
	t.Chdir("../..")
	if _, err := os.Stat("/usr/share/zoneinfo/Asia/Taipei"); err != nil {
		t.Skip("no zoneinfo database on this host")
	}
	dir := t.TempDir()
	etc := filepath.Join(dir, "etc")
	// The directories the packages and systemd itself would have made: svcctl
	// writes a service's config but never creates where it goes.
	for _, sub := range []string{"snmp", "systemd"} {
		if err := os.MkdirAll(filepath.Join(etc, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile("conf/systemcore.toml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(raw), `"/etc/`, `"`+etc+`/`)
	if edit != nil {
		text = edit(text)
	}
	paramsPath := filepath.Join(dir, "systemcore.toml")
	if err := os.WriteFile(paramsPath, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := config.New(paramsPath, filepath.Join(dir, "setting.toml"))
	if err != nil {
		t.Fatal(err)
	}
	p := store.Params()

	h := &harness{store: store, etc: etc, failNext: map[string]error{}, stopped: map[string]bool{},
		load: map[string]string{}}
	h.run = &fake.Runner{Handle: h.answer}
	h.nl = &fake.Linker{}
	eth0 := h.nl.AddLink("eth0")
	eth0.Flags |= unix.IFF_UP
	h.nl.SetLink(eth0)

	sc := platform.Systemctl{Path: p.Paths.Systemctl, Run: h.run}
	sampler := monitor.NewSampler(p, sc)
	net := netctl.New(p, h.nl, sc)
	sampler.Interfaces = func() []netctl.Counters { return net.Counters(store.Setting()) }
	fw := fwctl.New(p, h.run)
	net.ForwardAfter(fw.MayForward4, fw.MayForward6)
	services := svcctl.New(p, sc)
	services.OnResult = sampler.SetApplyResult
	engine := reconcile.New(
		reconcile.Step{Name: "netctl.interfaces", Apply: net.ConvergeInterfaces, Reconcile: net.ConvergeInterfaces, Fatal: true},
		reconcile.Step{Name: "netctl.routes", Apply: net.ConvergeRoutes, Reconcile: net.ConvergeRoutes},
		reconcile.StepOf("fwctl", fw, false),
		reconcile.Step{Name: "netctl.forwarding", Apply: net.ConvergeForwarding, Reconcile: net.ConvergeForwarding},
	)
	h.api = NewAPI(Deps{
		Store:     store,
		Engine:    engine,
		Net:       net,
		Firewall:  fw,
		DNS:       dnsctl.New(p, sc),
		Host:      hostctl.New(p),
		TZ:        tzctl.New(p),
		Services:  services,
		Reset:     resetctl.New(p, sc, func() {}),
		Sampler:   sampler,
		Systemctl: sc,
		Power: func(action string) {
			h.mu.Lock()
			h.power = append(h.power, action)
			h.mu.Unlock()
		},
	})
	return h
}

// answer plays a host where every unit exists and runs until a test stops
// it, and every command succeeds unless failNext says otherwise.
func (h *harness) answer(c fake.Call) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.refuse != "" && strings.Contains(c.Stdin, h.refuse) || h.refuseAlso != "" && strings.Contains(c.Stdin, h.refuseAlso) {
		return nil, fake.ExitError(c.Name, c.Args, 1, "no chain/target/match by that name")
	}
	key := ""
	if len(c.Args) > 0 {
		key = filepath.Base(c.Name) + " " + c.Args[0]
	}
	if err, fail := h.failNext[key]; fail {
		delete(h.failNext, key)
		return nil, err
	}
	if err, fail := h.failAll[key]; fail {
		return nil, err
	}
	unit := c.Args[len(c.Args)-1]
	switch {
	case len(c.Args) > 0 && (c.Args[0] == "start" || c.Args[0] == "restart"):
		delete(h.stopped, unit)
	case len(c.Args) > 0 && c.Args[0] == "stop":
		h.stopped[unit] = true
	case len(c.Args) > 0 && c.Args[0] == "is-active":
		if h.stopped[unit] {
			return []byte("inactive\n"), fake.ExitError(c.Name, c.Args, 3, "")
		}
		return []byte("active\n"), nil
	case len(c.Args) > 0 && c.Args[0] == "is-enabled":
		return []byte("enabled\n"), nil
	case len(c.Args) > 1 && c.Args[0] == "show" && c.Args[1] == "--property=Id":
		return []byte(unit + "\n"), nil
	case len(c.Args) > 0 && c.Args[0] == "show":
		if state, ok := h.load[unit]; ok {
			return []byte(state + "\n"), nil
		}
		return []byte("loaded\n"), nil
	}
	return nil, nil
}

func (h *harness) fail(cmd string, err error) {
	h.mu.Lock()
	h.failNext[cmd] = err
	h.mu.Unlock()
}

func code(err error) codes.Code { return status.Code(err) }

func TestUnknownNamesAreNotFound(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	for name, err := range map[string]error{
		// eth0 is mgmt's device: it answers to mgmt only, and is told apart
		// from a name nothing goes by in no way.
		"NetworkSet":       second(h.api.NetworkSet(ctx, &api.NetworkSetRequest{Name: "eth0"})),
		"FirewallRuleSet":  second(h.api.FirewallRuleSet(ctx, &api.FirewallRuleSetRequest{Name: "telnet"})),
		"ServiceStart":     second(h.api.ServiceStart(ctx, &api.ServiceRef{Name: "httpd"})),
		"ServiceConfigGet": second(h.api.ServiceConfigGet(ctx, &api.ServiceRef{Name: "httpd"})),
		"ResetRun":         second(h.api.ResetRun(ctx, &api.ResetRef{Name: "nuke"})),
	} {
		if code(err) != codes.NotFound {
			t.Errorf("%s: %v, want NotFound", name, err)
		}
	}
}

func second[T any](_ T, err error) error { return err }

// TestControlFalseIsPermissionDenied: the guard runs before anything is
// touched (INV-09).
func TestControlFalseIsPermissionDenied(t *testing.T) {
	h := newHarness(t, func(params string) string {
		params = strings.Replace(params, "device  = \"eth0\"\ncontrol = true", "device  = \"eth0\"\ncontrol = false", 1)
		params = strings.Replace(params, "port     = 22\ncontrol  = true", "port     = 22\ncontrol  = false", 1)
		return strings.Replace(params, "[firewall]\ncontrol           = true", "[firewall]\ncontrol           = false", 1)
	})
	ctx := context.Background()
	for name, err := range map[string]error{
		"NetworkSet":      second(h.api.NetworkSet(ctx, &api.NetworkSetRequest{Name: "mgmt", Ips: []string{"10.0.0.1/24"}})),
		"FirewallRuleSet": second(h.api.FirewallRuleSet(ctx, &api.FirewallRuleSetRequest{Name: "ssh"})),
		"FirewallSet":     second(h.api.FirewallSet(ctx, &api.FirewallSetRequest{})),
	} {
		if code(err) != codes.PermissionDenied {
			t.Errorf("%s: %v, want PermissionDenied", name, err)
		}
	}
	if calls := h.nl.Calls(); len(calls) != 0 {
		t.Errorf("a denied request touched the network: %q", calls)
	}
}

func TestInvalidIsInvalidArgumentAndChangesNothing(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	before, _ := h.store.Export()
	_, err := h.api.DNSSet(ctx, &api.DNSState{Nameservers: []string{"not-an-ip"}})
	if code(err) != codes.InvalidArgument {
		t.Errorf("DNSSet: %v, want InvalidArgument", err)
	}
	_, err = h.api.ServiceConfigSet(ctx, &api.ServiceConfigSetRequest{Name: "snmp", Vars: map[string]string{"community": "has space"}})
	if code(err) != codes.InvalidArgument {
		t.Errorf("ServiceConfigSet: %v, want InvalidArgument", err)
	}
	_, err = h.api.ConfigValidate(ctx, &api.ConfigBlob{Content: []byte("[dns]\nnameservers = 3\n")})
	if code(err) != codes.InvalidArgument {
		t.Errorf("ConfigValidate: %v, want InvalidArgument", err)
	}
	after, _ := h.store.Export()
	if string(before) != string(after) {
		t.Error("a rejected change rewrote the setting file")
	}
	if _, err := os.Stat(filepath.Join(h.etc, "resolv.conf")); err == nil {
		t.Error("a rejected DNSSet wrote resolv.conf")
	}
}

func TestConcurrentChangeIsAborted(t *testing.T) {
	h := newHarness(t, nil)
	release := make(chan struct{})
	held := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.store.Update(func(*config.Setting) error { return nil }, func(*config.Setting) error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	_, err := h.api.HostnameSet(context.Background(), &api.HostnameState{Hostname: "box2"})
	close(release)
	// The change holding the store finishes before the test's directory is
	// cleaned up.
	<-done
	if code(err) != codes.Aborted {
		t.Errorf("HostnameSet during another change: %v, want Aborted", err)
	}
}

// TestFailedApplyPutsTheHostBack: the store keeps the old setting, and the
// subsystem is converged to it again so the host matches the file (INV-23).
func TestFailedApplyPutsTheHostBack(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	h.fail("iptables-restore --noflush", errors.New("restore failed"))
	h.run.Reset()

	_, err := h.api.FirewallRuleSet(ctx, &api.FirewallRuleSetRequest{Name: "ssh", Enabled: true, Sources: []string{"10.0.0.0/8"}})
	if code(err) != codes.Internal {
		t.Fatalf("err = %v, want Internal", err)
	}
	if got := h.store.Setting().Firewall.Input["ssh"].Sources; !slices.Equal(got, []string{"0.0.0.0/0"}) {
		t.Errorf("setting sources = %v, want the old value", got)
	}
	var restores []string
	for _, c := range h.run.Calls() {
		// The input rules' chain; SYSTEMCORE-FORWARD follows each.
		if strings.HasSuffix(c.Name, "iptables-restore") && strings.Contains(c.Stdin, ":SYSTEMCORE - ") {
			restores = append(restores, c.Stdin)
		}
	}
	if len(restores) != 2 || !strings.Contains(restores[0], "10.0.0.0/8") || !strings.Contains(restores[1], "0.0.0.0/0") ||
		strings.Contains(restores[1], "10.0.0.0/8") {
		t.Errorf("restore payloads = %q, want the failed new one then the old one", restores)
	}
}

// TestNetworkSetDropsUnreachableRoutes: INV-10, in the same change.
func TestNetworkSetDropsUnreachableRoutes(t *testing.T) {
	h := newHarness(t, nil)
	resp, err := h.api.NetworkSet(context.Background(), &api.NetworkSetRequest{
		Name: "mgmt", Ips: []string{"10.20.0.5/24"}, Mtu: 1400,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := h.store.Setting()
	if len(s.Route) != 0 {
		t.Errorf("routes = %+v, want the default route via 192.168.1.1 dropped", s.Route)
	}
	if ifc := s.Network.Interface["mgmt"]; ifc.MTU != 1400 || !slices.Equal(ifc.IPs, []string{"10.20.0.5/24"}) {
		t.Errorf("mgmt = %+v", ifc)
	}
	want := []string{"link mtu eth0 1400", "addr add eth0 10.20.0.5/24"}
	if got := h.nl.Calls(); !slices.Equal(got, want) {
		t.Errorf("netlink calls = %q, want %q", got, want)
	}
	if got := resp.GetInterfaces()[0]; got.GetMtu() != 1400 || !got.GetAdminUp() || !got.GetCarrier() {
		t.Errorf("reply = %v, want the live mtu and link state", got)
	}

	// mtu 0 leaves the configured value alone.
	if _, err := h.api.NetworkSet(context.Background(), &api.NetworkSetRequest{Name: "mgmt", Ips: []string{"10.20.0.6/24"}}); err != nil {
		t.Fatal(err)
	}
	if mtu := h.store.Setting().Network.Interface["mgmt"].MTU; mtu != 1400 {
		t.Errorf("mtu = %d after a request with mtu 0, want 1400 kept", mtu)
	}
}

func TestServiceRestartRefusesDisabled(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	if _, err := h.api.ServiceStop(ctx, &api.ServiceRef{Name: "ssh"}); err != nil {
		t.Fatal(err)
	}
	if h.store.Setting().Service["ssh"].Enabled {
		t.Fatal("ServiceStop did not record enabled = false")
	}
	if _, err := h.api.ServiceRestart(ctx, &api.ServiceRef{Name: "ssh"}); code(err) != codes.FailedPrecondition {
		t.Errorf("restart of a disabled service: %v, want FailedPrecondition", err)
	}
	st, err := h.api.ServiceStart(ctx, &api.ServiceRef{Name: "ssh"})
	if err != nil {
		t.Fatal(err)
	}
	if !st.GetEnabled() || !st.GetActive() || st.GetUnit() != "ssh.service" {
		t.Errorf("status = %v", st)
	}
}

// TestUnusableUnitIsFailedPrecondition: a unit that is not installed or is
// masked is the host's to fix, not an internal failure, and ServiceList says
// why the service is not running in the same words as the refusal.
func TestUnusableUnitIsFailedPrecondition(t *testing.T) {
	h := newHarness(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	const unit = "systemd-timesyncd.service"
	h.mu.Lock()
	h.load[unit] = "not-found"
	h.mu.Unlock()

	// Off is what a service whose unit is not installed already is.
	if _, err := h.api.ServiceStop(ctx, &api.ServiceRef{Name: "ntp"}); err != nil {
		t.Fatalf("ServiceStop of a service whose unit is not installed: %v", err)
	}
	const msg = "service.ntp: systemd-timesyncd.service is not installed"
	_, err := h.api.ServiceStart(ctx, &api.ServiceRef{Name: "ntp"})
	// The store prefixes every failed apply with "apply: ".
	if code(err) != codes.FailedPrecondition || !strings.HasSuffix(status.Convert(err).Message(), msg) {
		t.Fatalf("ServiceStart = %v, want FailedPrecondition %q", err, msg)
	}
	if h.store.Setting().Service["ntp"].Enabled {
		t.Error("a refused ServiceStart recorded enabled = true")
	}

	// The refusal is put back by converging the old, disabled setting; that
	// must not clear the reason ServiceList gives.
	samples, unsubscribe := h.api.d.Sampler.Services.Subscribe()
	defer unsubscribe()
	wg.Go(func() { h.api.d.Sampler.Run(ctx) })
	select {
	case <-samples:
	case <-time.After(5 * time.Second):
		t.Fatal("no service health sample")
	}
	list, err := h.api.ServiceList(ctx, &emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	for _, svc := range list.GetServices() {
		if svc.GetName() == "ntp" && svc.GetLastError() != msg {
			t.Errorf("ServiceList last_error = %q, want %q", svc.GetLastError(), msg)
		}
	}

	h.mu.Lock()
	h.load[unit] = "masked"
	h.mu.Unlock()
	_, err = h.api.ServiceStart(ctx, &api.ServiceRef{Name: "ntp"})
	if code(err) != codes.FailedPrecondition || !strings.HasSuffix(status.Convert(err).Message(), "service.ntp: systemd-timesyncd.service is masked") {
		t.Errorf("ServiceStart of a masked unit = %v, want FailedPrecondition", err)
	}

	// Once the host is fixed, a start that works answers with no error,
	// although the last health sample still holds the old one.
	h.mu.Lock()
	delete(h.load, unit)
	h.mu.Unlock()
	st, err := h.api.ServiceStart(ctx, &api.ServiceRef{Name: "ntp"})
	if err != nil {
		t.Fatal(err)
	}
	if !st.GetActive() || st.GetLastError() != "" {
		t.Errorf("status after a successful start = %v, want active with no last_error", st)
	}
}

// TestUnitRefusalsMapToFailedPrecondition, also when a config import or a
// reset joins them with other steps' outcomes.
func TestUnitRefusalsMapToFailedPrecondition(t *testing.T) {
	for _, sentinel := range []error{svcctl.ErrUnitNotFound, svcctl.ErrUnitMasked, svcctl.ErrUnitAlias,
		svcctl.ErrUnitConditionFailed} {
		err := errors.Join(&reconcile.StepError{Step: "svc.ntp", Err: fmt.Errorf("service.ntp: %w", sentinel)})
		if got := code(toStatus(err)); got != codes.FailedPrecondition {
			t.Errorf("%v: %v, want FailedPrecondition", sentinel, got)
		}
	}
}

func TestServiceConfigRoundTrip(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	got, err := h.api.ServiceConfigSet(ctx, &api.ServiceConfigSetRequest{Name: "ntp", Vars: map[string]string{"server1": "time.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if got.GetVars()["server1"] != "time.example.com" || got.GetVars()["server2"] != "" {
		t.Errorf("vars = %v, want server1 set and server2 dropped", got.GetVars())
	}
	if spec := got.GetSpecs()["server1"]; spec.GetType() != "host" || spec.GetRequired() {
		t.Errorf("spec = %v", spec)
	}
	rendered, err := os.ReadFile(filepath.Join(h.etc, "systemd", "timesyncd.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rendered), "\nNTP=time.example.com\n") {
		t.Errorf("timesyncd.conf:\n%s", rendered)
	}
}

func TestPowerAnswersFirst(t *testing.T) {
	h := newHarness(t, nil)
	if _, err := h.api.SystemReboot(context.Background(), &emptypb.Empty{}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(h.power, []string{"reboot"}) {
		t.Errorf("power = %q", h.power)
	}
}

func TestMonitorResourceBeforeFirstSample(t *testing.T) {
	h := newHarness(t, nil)
	if _, err := h.api.MonitorResource(context.Background(), &emptypb.Empty{}); code(err) != codes.Unavailable {
		t.Errorf("err = %v, want Unavailable", err)
	}
	h.api.d.Sampler.Resources.Publish(monitor.ResourceSnapshot{
		Disks: []monitor.DiskUsage{{Alias: "system", Mount: "/", TotalBytes: 10}},
		At:    time.Now(),
	})
	got, err := h.api.MonitorResource(context.Background(), &emptypb.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if d := got.GetDisks()[0]; d.GetAlias() != "system" || d.GetMount() != "/" {
		t.Errorf("disk = %v, want alias and mount filled", d)
	}
}

// streamRecorder is a server stream that keeps what was sent.
type streamRecorder[T any] struct {
	grpc.ServerStream
	ctx  context.Context
	sent chan *T
}

func (s *streamRecorder[T]) Send(m *T) error             { s.sent <- m; return nil }
func (s *streamRecorder[T]) Context() context.Context    { return s.ctx }
func (s *streamRecorder[T]) SetHeader(metadata.MD) error { return nil }

func TestNetworkStateStreamPushesLinkChanges(t *testing.T) {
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
	if first := next(); !first.GetCarrier() {
		t.Errorf("initial state = %v", first)
	}
	// A flap: down and up again inside the settle window ends where it began,
	// so nothing is pushed; a change that sticks is.
	eth0, _ := h.nl.LinkByName("eth0")
	down := eth0
	down.Flags &^= unix.IFF_LOWER_UP
	h.nl.SetLink(down)
	h.nl.SetLink(eth0)
	select {
	case m := <-rec.sent:
		t.Errorf("a flap that settled where it started was pushed: %v", m)
	case <-time.After(3 * netctl.Settle):
	}
	h.nl.SetLink(down)
	if got := next(); got.GetCarrier() {
		t.Errorf("after carrier loss = %v", got)
	}
}
