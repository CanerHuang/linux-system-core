package netctl

import (
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
)

// The tests in this file measure discovery against a real kernel, in a
// network namespace of their own: what NetworkGet costs as the host grows,
// and what a storm of devices coming and going costs while the watch is on.
// They need root and take a minute and a half, so they only run when asked:
//
//	SYSTEMCORE_PERF=1 go test ./internal/subsys/netctl/ -run Perf -v

// netns is a network namespace with a thread that stays in it. Netlink
// sockets keep the namespace they were opened in, so anything opened through
// do can then be used from any goroutine; a command started through do runs
// inside it.
type netns struct {
	t    *testing.T
	nl   *platform.Netlink
	jobs chan func()
	done chan struct{}
}

func newNetns(t *testing.T) *netns {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a network namespace")
	}
	if os.Getenv("SYSTEMCORE_PERF") == "" {
		t.Skip("measurement; set SYSTEMCORE_PERF=1 to run it")
	}
	return startNetns(t)
}

// startNetns starts the namespace's thread. Everything that reads or writes
// /proc/sys/net has to run on it, through do: that file system answers for
// the namespace of the thread asking.
func startNetns(t *testing.T) *netns {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a network namespace")
	}
	ns := &netns{t: t, jobs: make(chan func()), done: make(chan struct{})}
	ready := make(chan error)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread dies with this goroutine
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			ready <- err
			return
		}
		nl, err := platform.NewNetlink()
		if err != nil {
			ready <- err
			return
		}
		ns.nl = nl
		ready <- nil
		for job := range ns.jobs {
			job()
			ns.done <- struct{}{}
		}
		nl.Close()
	}()
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { close(ns.jobs) })
	return ns
}

func (ns *netns) do(job func()) { ns.jobs <- job; <-ns.done }

// ip runs `ip -batch` inside the namespace.
func (ns *netns) ip(lines ...string) {
	ns.do(func() {
		cmd := exec.Command("ip", "-batch", "-")
		cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			ns.t.Fatalf("ip -batch: %v: %s", err, out)
		}
	})
}

func dummies(prefix string, n int, verb string) []string {
	out := make([]string, n)
	for i := range out {
		if verb == "add" {
			out[i] = fmt.Sprintf("link add %s%d type dummy", prefix, i)
		} else {
			out[i] = fmt.Sprintf("link del %s%d", prefix, i)
		}
	}
	return out
}

// counted counts every netlink read, and serves a watch opened beforehand
// inside the namespace, counting the resyncs that come through it.
type counted struct {
	platform.Linker
	reads   atomic.Int64
	resyncs atomic.Int64
	events  <-chan platform.LinkEvent
}

func (c *counted) LinkByName(name string) (platform.Link, error) {
	c.reads.Add(1)
	return c.Linker.LinkByName(name)
}

func (c *counted) LinkList() ([]platform.Link, error) {
	c.reads.Add(1)
	return c.Linker.LinkList()
}

func (c *counted) AddrList(index int) ([]platform.Addr, error) {
	c.reads.Add(1)
	return c.Linker.AddrList(index)
}

func (c *counted) AddrDump() ([]platform.Addr, error) {
	c.reads.Add(1)
	return c.Linker.AddrDump()
}

func (c *counted) RouteList() ([]platform.Route, error) {
	c.reads.Add(1)
	return c.Linker.RouteList()
}

func (c *counted) WatchLinks(context.Context) (<-chan platform.LinkEvent, error) {
	out := make(chan platform.LinkEvent)
	go func() {
		defer close(out)
		for ev := range c.events {
			if ev.Resync {
				c.resyncs.Add(1)
			}
			out <- ev
		}
	}()
	return out, nil
}

// watched returns the namespace's netlink, counted, with a watch opened in
// the namespace that ends with ctx.
func (ns *netns) watched(ctx context.Context) *counted {
	nl := &counted{Linker: ns.nl}
	ns.do(func() {
		var err error
		if nl.events, err = ns.nl.WatchLinks(ctx); err != nil {
			ns.t.Fatal(err)
		}
	})
	return nl
}

// managedHost is a namespace with total dummy devices, the first managed of
// them given alternative names (a0 → d0, ...).
func managedHost(t *testing.T, total, managed int, kinds []string) (*netns, *config.Params) {
	ns := newNetns(t)
	ns.ip(dummies("d", total, "add")...)
	p := &config.Params{Network: config.NetworkParams{
		Physical: map[string]config.PhysicalSpec{},
		Discover: config.DiscoverParams{Kinds: kinds},
	}}
	for i := range managed {
		p.Network.Physical[fmt.Sprintf("a%d", i)] = config.PhysicalSpec{Device: fmt.Sprintf("d%d", i)}
	}
	return ns, p
}

func cpuTime() time.Duration {
	var ru unix.Rusage
	_ = unix.Getrusage(unix.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func TestPerfState(t *testing.T) {
	for _, total := range []int{10, 100, 1000} {
		t.Run(fmt.Sprint(total), func(t *testing.T) {
			managed := min(25, total)
			ns, p := managedHost(t, total, managed, nil)
			nl := &counted{Linker: ns.nl}
			c := New(p, nl, platform.Systemctl{Path: "systemctl", Run: &fake.Runner{}})
			s := &config.Setting{}

			// Every kind is listed, lo too.
			if got := len(c.State(s)); got != total+1 {
				t.Fatalf("State listed %d interfaces, want all %d and lo", got, total)
			}
			const rounds = 100
			nl.reads.Store(0)
			took := make([]time.Duration, rounds)
			for i := range took {
				start := time.Now()
				c.State(s)
				took[i] = time.Since(start)
			}
			slices.Sort(took)
			reads := float64(nl.reads.Load()) / rounds
			t.Logf("%4d devices, %d managed: State p50 %v, p95 %v, max %v; %.0f netlink requests per call",
				total, managed, took[rounds/2], took[rounds*95/100], took[rounds-1], reads)
			if reads != 1 {
				t.Errorf("%.1f netlink requests per State, want 1 whatever the number of interfaces", reads)
			}
			if p95 := took[rounds*95/100]; p95 > 50*time.Millisecond {
				t.Errorf("State p95 %v, want under 50ms", p95)
			}
		})
	}
}

// TestPerfCounters measures what the resource sample asks of netctl every
// cpu_sample_interval: one link dump, the counters with it.
func TestPerfCounters(t *testing.T) {
	for _, total := range []int{10, 100, 1000} {
		t.Run(fmt.Sprint(total), func(t *testing.T) {
			managed := min(25, total)
			ns, p := managedHost(t, total, managed, nil)
			nl := &counted{Linker: ns.nl}
			c := New(p, nl, platform.Systemctl{Path: "systemctl", Run: &fake.Runner{}})
			s := &config.Setting{}
			if got := len(c.Counters(s)); got != total+1 {
				t.Fatalf("Counters listed %d interfaces, want all %d and lo", got, total)
			}
			const rounds = 100
			nl.reads.Store(0)
			took := make([]time.Duration, rounds)
			cpu := cpuTime()
			for i := range took {
				start := time.Now()
				c.Counters(s)
				took[i] = time.Since(start)
			}
			cpu = cpuTime() - cpu
			slices.Sort(took)
			reads := float64(nl.reads.Load()) / rounds
			t.Logf("%4d devices, %d managed: Counters p50 %v, p95 %v, max %v, cpu %v per call; %.0f netlink requests per call",
				total, managed, took[rounds/2], took[rounds*95/100], took[rounds-1], cpu/rounds, reads)
			if reads != 1 {
				t.Errorf("%.1f netlink requests per Counters, want 1 whatever the number of interfaces", reads)
			}
			if p95 := took[rounds*95/100]; p95 > 50*time.Millisecond {
				t.Errorf("Counters p95 %v, want under 50ms", p95)
			}
		})
	}
}

// watcher runs Watch as the daemon does, with the server's push: notify
// kicks a timer that, once events have settled for Settle, re-reads State and
// pushes when it changed.
type watcher struct {
	c        *Controller
	notifies atomic.Int64 // for devices that are not managed
	managed  sync.Map     // name → last LinkEvent
	pushes   atomic.Int64
	block    func(LinkEvent) // called on every event before it is counted
}

func (w *watcher) run(ctx context.Context, t *testing.T) func() {
	kick := make(chan struct{}, 1)
	var wg sync.WaitGroup
	wg.Go(func() {
		var timer <-chan time.Time
		var prev []InterfaceState
		for {
			select {
			case <-ctx.Done():
				return
			case <-kick:
				if timer == nil {
					timer = time.After(Settle)
				}
			case <-timer:
				timer = nil
				cur := w.c.State(&config.Setting{})
				if !slices.EqualFunc(prev, cur, func(a, b InterfaceState) bool {
					return a.Name == b.Name && a.Present == b.Present && a.AdminUp == b.AdminUp
				}) {
					w.pushes.Add(1)
				}
				prev = cur
			}
		}
	})
	wg.Go(func() {
		_ = w.c.Watch(ctx, func(ev LinkEvent) {
			if w.block != nil {
				w.block(ev)
			}
			if ev.Managed {
				w.managed.Store(ev.Name, ev)
			} else {
				w.notifies.Add(1)
			}
			select {
			case kick <- struct{}{}:
			default:
			}
		})
	})
	return wg.Wait
}

// settled waits until no push has happened for a while.
func (w *watcher) settled() {
	for last := w.pushes.Load(); ; {
		time.Sleep(3 * Settle)
		if now := w.pushes.Load(); now == last {
			return
		} else {
			last = now
		}
	}
}

func TestPerfStorm(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kinds []string
	}{
		{"kinds leaves the storm out", []string{"physical"}},
		{"everything listed", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ns, p := managedHost(t, 25, 25, tc.kinds)
			ctx, cancel := context.WithCancel(context.Background())
			nl := ns.watched(ctx)
			c := New(p, nl, platform.Systemctl{Path: "systemctl", Run: &fake.Runner{}})
			w := &watcher{c: c}
			wait := w.run(ctx, t)
			defer func() { cancel(); wait() }()
			w.settled()

			// At rest, discovery costs nothing.
			nl.reads.Store(0)
			time.Sleep(time.Second)
			if n := nl.reads.Load(); n != 0 {
				t.Errorf("%d netlink requests in a second at rest, want 0", n)
			}

			pushes, notifies, reads, cpu := w.pushes.Load(), w.notifies.Load(), nl.reads.Load(), cpuTime()
			start := time.Now()
			ns.ip(append(dummies("s", 1000, "add"), dummies("s", 1000, "del")...)...)
			storm := time.Since(start)
			w.settled()
			cpu = cpuTime() - cpu
			pushes, notifies, reads = w.pushes.Load()-pushes, w.notifies.Load()-notifies, nl.reads.Load()-reads
			t.Logf("1000 devices added and deleted in %v: %d events passed on, %d pushes, %d netlink requests, %v of CPU",
				storm.Round(time.Millisecond), notifies, pushes, reads, cpu.Round(time.Millisecond))

			if tc.kinds != nil {
				if notifies != 0 || pushes != 0 || reads != 0 {
					t.Errorf("devices kinds leaves out cost %d events, %d pushes, %d requests; want none", notifies, pushes, reads)
				}
				if cpu > time.Second {
					t.Errorf("CPU %v, want under 1s", cpu)
				}
				return
			}
			limit := int64(math.Ceil((storm+Settle).Seconds()*5)) + 1
			if pushes > limit {
				t.Errorf("%d pushes for a %v storm, want at most %d", pushes, storm, limit)
			}
			if cpu > 2*time.Second {
				t.Errorf("CPU %v, want under 2s", cpu)
			}
		})
	}
}

// TestPerfOverflowResyncs: with the watch stalled through a storm, the socket
// overflows; the resync that follows re-reads every managed interface, so a
// change made during the stall is not lost.
func TestPerfOverflowResyncs(t *testing.T) {
	ns, p := managedHost(t, 25, 25, []string{"physical"})
	ctx, cancel := context.WithCancel(context.Background())
	nl := ns.watched(ctx)
	c := New(p, nl, platform.Systemctl{Path: "systemctl", Run: &fake.Runner{}})
	w := &watcher{c: c}
	stall := make(chan struct{})
	var stalled atomic.Bool
	w.block = func(ev LinkEvent) {
		if ev.Name == "a0" && ev.Present && ev.Link.AdminUp() && stalled.CompareAndSwap(false, true) {
			<-stall
		}
	}
	wait := w.run(ctx, t)
	defer func() { cancel(); wait() }()
	w.settled()

	ns.ip("link set d0 up") // the event the watch stalls on
	for !stalled.Load() {
		time.Sleep(10 * time.Millisecond)
	}
	resyncs := nl.resyncs.Load()
	ns.ip(append(dummies("s", 2000, "add"), "link set d1 up")...)
	close(stall)
	w.settled()
	ns.ip(dummies("s", 2000, "del")...)

	if nl.resyncs.Load() == resyncs {
		t.Fatal("the stalled watch never overflowed; the test proves nothing")
	}
	if ev, ok := w.managed.Load("a1"); !ok || !ev.(LinkEvent).Link.AdminUp() {
		t.Errorf("a1 after the overflow = %+v, want it seen up", ev)
	}
	t.Logf("%d resync(s) after the overflow; a1's change during the stall was seen", nl.resyncs.Load()-resyncs)
}

// TestPerfKernel measures [network.kernel] on 1000 devices: the first run
// writes every value, the second finds them in place and only reads.
func TestPerfKernel(t *testing.T) {
	ns := newNetns(t)
	lines := make([]string, 1000)
	for i := range lines {
		lines[i] = fmt.Sprintf("link add k%d type dummy", i)
	}
	ns.ip(lines...)
	p := &config.Params{Network: config.NetworkParams{Kernel: config.KernelParams{
		RPFilter: intp(2), IgnoreRoutesWithLinkdown: intp(1), KeepAddrOnDown: intp(1)}}}
	ns.do(func() {
		c := New(p, ns.nl, platform.Systemctl{Path: "systemctl", Run: &fake.Runner{}})
		for _, run := range []string{"writing", "already in place"} {
			start := time.Now()
			if err := c.ConvergeKernel(context.Background(), nil); err != nil {
				t.Fatal(err)
			}
			t.Logf("1001 devices, 4 parameters each, %s: %v", run, time.Since(start))
		}
	})
}
