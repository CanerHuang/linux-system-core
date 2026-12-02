package monitor

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
)

func TestHubPushesLatestOnSubscribe(t *testing.T) {
	h := NewHub[int]("test")
	ch, cancel := h.Subscribe()
	select {
	case v := <-ch:
		t.Fatalf("got %d before anything was published", v)
	default:
	}
	cancel()

	h.Publish(1)
	h.Publish(2)
	ch, cancel = h.Subscribe()
	defer cancel()
	if v := <-ch; v != 2 {
		t.Errorf("first value = %d, want the latest (2)", v)
	}
	h.Publish(3)
	if v := <-ch; v != 3 {
		t.Errorf("next value = %d, want 3", v)
	}
	if v, ok := h.Latest(); !ok || v != 3 {
		t.Errorf("Latest = %d, %v", v, ok)
	}
}

// TestHubNeverBlocksOnASlowSubscriber: a client that stopped reading loses its
// own updates and nothing else (INV-25).
func TestHubNeverBlocksOnASlowSubscriber(t *testing.T) {
	h := NewHub[int]("test")
	stuck, cancelStuck := h.Subscribe()
	defer cancelStuck()
	live, cancelLive := h.Subscribe()
	defer cancelLive()

	done := make(chan struct{})
	go func() {
		for i := range subscriberBuffer * 3 {
			h.Publish(i)
			<-live
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Publish blocked on a subscriber that does not read")
	}
	if n := len(stuck); n != subscriberBuffer {
		t.Errorf("stuck subscriber holds %d, want a full buffer of %d", n, subscriberBuffer)
	}
}

func TestHubUnsubscribe(t *testing.T) {
	h := NewHub[int]("test")
	ch, cancel := h.Subscribe()
	cancel()
	cancel() // twice is harmless
	h.Publish(1)
	if len(ch) != 0 {
		t.Error("an ended subscription still received updates")
	}
}

func withProc(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := procRoot
	procRoot = dir
	t.Cleanup(func() { procRoot = old })
}

func TestCPUPercent(t *testing.T) {
	withProc(t, map[string]string{"stat": "" +
		"cpu  100 0 100 700 100 0 0 0 50 0\n" +
		"cpu0 50 0 50 350 50 0 0 0 25 0\n" +
		"cpu1 50 0 50 350 50 0 0 0 25 0\n" +
		"intr 12345\n"})
	prev, err := readCPUTimes()
	if err != nil {
		t.Fatal(err)
	}
	// guest (the 9th column) is already inside user; it must not count twice.
	if prev[0].total != 1000 || prev[0].busy != 200 || len(prev) != 3 {
		t.Fatalf("times = %+v", prev)
	}
	withProc(t, map[string]string{"stat": "" +
		"cpu  250 0 150 800 100 0 0 0 50 0\n" +
		"cpu0 200 0 100 350 50 0 0 0 25 0\n" +
		"cpu1 50 0 50 450 50 0 0 0 25 0\n"})
	cur, err := readCPUTimes()
	if err != nil {
		t.Fatal(err)
	}
	if got := cpuPercent(prev[0], cur[0]); math.Abs(got-200.0/3) > 1e-9 {
		t.Errorf("avg = %v, want 66.7 (200 busy of 300)", got)
	}
	if got := cpuPercent(prev[1], cur[1]); got != 100 {
		t.Errorf("cpu0 = %v, want 100", got)
	}
	if got := cpuPercent(prev[2], cur[2]); got != 0 {
		t.Errorf("cpu1 = %v, want 0", got)
	}
	if got := cpuPercent(cur[0], prev[0]); got != 0 {
		t.Errorf("counters going backwards = %v, want 0", got)
	}
}

func TestReadMemoryUsesAvailable(t *testing.T) {
	withProc(t, map[string]string{"meminfo": "" +
		"MemTotal:        2000000 kB\n" +
		"MemFree:          100000 kB\n" +
		"MemAvailable:    1500000 kB\n" +
		"Buffers:           50000 kB\n"})
	m, err := readMemory()
	if err != nil {
		t.Fatal(err)
	}
	if m.TotalBytes != 2000000*1024 || m.AvailableBytes != 1500000*1024 || m.UsedBytes != 500000*1024 ||
		m.UsedPercent != 25 {
		t.Errorf("memory = %+v", m)
	}

	withProc(t, map[string]string{"meminfo": "MemTotal: 1000 kB\n"})
	if _, err := readMemory(); err == nil {
		t.Error("meminfo without MemAvailable was accepted")
	}
}

func TestReadUptime(t *testing.T) {
	withProc(t, map[string]string{"uptime": "12345.67 23456.78\n"})
	got, err := readUptime()
	if err != nil || got.Round(time.Millisecond) != 12345670*time.Millisecond {
		t.Errorf("uptime = %v, %v", got, err)
	}
}

func TestSampleHealth(t *testing.T) {
	t.Chdir("../..")
	if _, err := os.Stat("/usr/share/zoneinfo"); err != nil {
		t.Skip("no zoneinfo database on this host")
	}
	s, err := config.New("conf/systemcore.toml", filepath.Join(t.TempDir(), "setting.toml"))
	if err != nil {
		t.Fatal(err)
	}
	p := s.Params()
	run := &fake.Runner{Handle: func(c fake.Call) ([]byte, error) {
		switch c.Args[1] {
		case "ssh.service":
			return []byte("active\n"), nil
		case "snmpd.service":
			return []byte("failed\n"), fake.ExitError(c.Name, c.Args, 3, "")
		}
		return nil, errors.New("systemctl: bus timeout")
	}}
	sm := NewSampler(p, platform.Systemctl{Path: "systemctl", Run: run})
	sm.SetApplyResult("snmp", errors.New("new config rolled back"))

	got := sm.sampleHealth(context.Background())
	if len(got) != len(p.ServiceNames()) {
		t.Fatalf("got %d services, want one per declared service", len(got))
	}
	byName := map[string]ServiceHealth{}
	for i, h := range got {
		if h.Name != p.ServiceNames()[i] {
			t.Errorf("row %d is %s, want declaration order %v", i, h.Name, p.ServiceNames())
		}
		byName[h.Name] = h
	}
	if h := byName["ssh"]; !h.Active || h.LastError != "" {
		t.Errorf("ssh = %+v", h)
	}
	if h := byName["snmp"]; h.Active || h.LastError != "new config rolled back" {
		t.Errorf("snmp = %+v, want inactive with the apply error", h)
	}
	if h := byName["ntp"]; h.Active || h.LastError == "" {
		t.Errorf("ntp = %+v, want the failed check reported", h)
	}

	sm.SetApplyResult("snmp", nil)
	if h := sm.sampleHealth(context.Background())[1]; h.LastError != "" {
		t.Errorf("a cleared apply error is still reported: %q", h.LastError)
	}
}

// TestFirstSnapshotComesSoon: the first resource snapshot is there well
// within a second of start, whatever cpu_sample_interval is.
func TestFirstSnapshotComesSoon(t *testing.T) {
	p := &config.Params{}
	p.Monitor.CPUSampleInterval = config.NewDuration(time.Minute)
	sm := NewSampler(p, platform.Systemctl{Path: "systemctl", Run: &fake.Runner{}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := time.Now()
	done := make(chan struct{})
	go func() { sm.resourceLoop(ctx); close(done) }()
	for {
		if snap, ok := sm.Resources.Latest(); ok {
			if took := time.Since(start); took > time.Second || snap.Uptime == 0 {
				t.Errorf("first snapshot after %v: %+v", took, snap)
			}
			break
		}
		if time.Since(start) > 2*time.Second {
			t.Fatal("no snapshot two seconds after start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}
