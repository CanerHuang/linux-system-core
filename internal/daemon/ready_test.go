package daemon

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/reconcile"
)

// told records what the service manager was sent.
type told struct {
	mu   sync.Mutex
	sent []string
}

func (n *told) Enabled() bool { return true }

func (n *told) Ready(status string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent = append(n.sent, "READY "+status)
	return nil
}

func (n *told) Status(status string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent = append(n.sent, status)
	return nil
}

func (n *told) all() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.sent)
}

func (n *told) ready() []string {
	return slices.DeleteFunc(n.all(), func(s string) bool { return !strings.HasPrefix(s, "READY ") })
}

// run is an engine of steps by name, the ones in fail failing, that records
// into order.
func engine(order *[]string, fail map[string]bool, names ...string) *reconcile.Engine {
	var steps []reconcile.Step
	for _, name := range names {
		fn := func(context.Context, *config.Setting) error {
			*order = append(*order, name)
			if fail[name] {
				return errors.New("it broke")
			}
			return nil
		}
		steps = append(steps, reconcile.Step{Name: name, Apply: fn, Reconcile: fn, Fatal: name == "netctl.interfaces"})
	}
	return reconcile.New(steps...)
}

// TestReadyBeforeTheServices: ready goes out once, when the steps before the
// services are done, and the status says where the start is.
func TestReadyBeforeTheServices(t *testing.T) {
	n := &told{}
	r := newReadiness(n, time.Now())
	defer r.stop()
	var order []string
	e := engine(&order, nil, "netctl.interfaces", "fwctl", "tzctl", "svc.ssh", "svc.snmp")
	r.step("taking over the network")
	stop := r.follow(e)
	if err := e.Startup(context.Background(), &config.Setting{}); err != nil {
		t.Fatal(err)
	}
	stop()
	r.finished()
	want := []string{
		"starting: taking over the network",
		"starting: netctl.interfaces", "starting: fwctl", "starting: tzctl",
		"READY the network and the firewall are set up; starting the services",
		"starting: svc.ssh", "starting: svc.snmp",
		"startup converge done",
	}
	if got := n.all(); !slices.Equal(got, want) {
		t.Errorf("sent\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	// An import or a reset later, on the same engine, says nothing.
	if err := e.Full(context.Background(), &config.Setting{}); err != nil || len(n.all()) != len(want) {
		t.Errorf("after: %v, %q", err, n.all()[len(want):])
	}
}

// TestReadyWithFailures: steps that fail do not keep it from being ready, and
// are named; the services still start, and what failed stays in the status.
func TestReadyWithFailures(t *testing.T) {
	n := &told{}
	r := newReadiness(n, time.Now())
	defer r.stop()
	var order []string
	e := engine(&order, map[string]bool{"netctl.interfaces": true, "svc.snmp": true}, "netctl.interfaces", "fwctl", "svc.ssh", "svc.snmp")
	stop := r.follow(e)
	if err := e.Startup(context.Background(), &config.Setting{}); err == nil {
		t.Fatal("no error")
	}
	stop()
	r.finished()
	if got, want := n.ready(), []string{"READY the network and the firewall are set up, but netctl.interfaces failed; starting the services"}; !slices.Equal(got, want) {
		t.Errorf("ready %q, want %q", got, want)
	}
	if !slices.Contains(order, "svc.ssh") {
		t.Errorf("ran %q", order)
	}
	if all := n.all(); all[len(all)-1] != "startup converge: netctl.interfaces, svc.snmp failed" {
		t.Errorf("last status %q", all[len(all)-1])
	}
}

// TestReadyWithoutServices: with no service, ready comes with the end.
func TestReadyWithoutServices(t *testing.T) {
	n := &told{}
	r := newReadiness(n, time.Now())
	defer r.stop()
	var order []string
	e := engine(&order, nil, "netctl.interfaces")
	defer r.follow(e)()
	if err := e.Startup(context.Background(), &config.Setting{}); err != nil {
		t.Fatal(err)
	}
	if len(n.ready()) != 0 {
		t.Errorf("ready before the end: %q", n.ready())
	}
	r.finished()
	if got := n.ready(); len(got) != 1 || got[0] != "READY startup converge done" {
		t.Errorf("%q", got)
	}
}

// TestReadyDeadline: at the deadline, ready goes out though the start is not
// done, says where it is, and does not go out again.
func TestReadyDeadline(t *testing.T) {
	n := &told{}
	r := newReadiness(n, time.Now().Add(-readyDeadline+30*time.Millisecond))
	defer r.stop()
	r.step("netctl.routes")
	deadline := time.Now().Add(5 * time.Second)
	for len(n.ready()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := n.ready(); len(got) != 1 || got[0] != "READY not done 1m0s after the start, still at netctl.routes; reported ready" {
		t.Fatalf("%q", got)
	}
	r.done()
	r.finished()
	if got := n.ready(); len(got) != 1 {
		t.Errorf("ready went out again: %q", got)
	}
	if all := n.all(); all[len(all)-1] != "startup converge done" {
		t.Errorf("last status %q", all[len(all)-1])
	}
}

// TestReadyWithoutManager: started by hand, nothing is sent, and the deadline
// of a start that takes long is not reported either.
func TestReadyWithoutManager(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	r := newReadiness(platform.NewNotifier(), time.Now().Add(-readyDeadline))
	r.step("netctl.routes")
	time.Sleep(50 * time.Millisecond)
	if r.ready {
		t.Error("the deadline ran out with nobody to tell")
	}
	r.finished()
	r.stop()
}

// TestReadyStopsTheDeadline: a start that is done in time says nothing at it.
func TestReadyStopsTheDeadline(t *testing.T) {
	n := &told{}
	r := newReadiness(n, time.Now().Add(-readyDeadline+50*time.Millisecond))
	r.finished()
	time.Sleep(150 * time.Millisecond)
	if got := n.ready(); len(got) != 1 {
		t.Errorf("%q", got)
	}
}
