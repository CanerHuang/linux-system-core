package monitor

import (
	"testing"
	"time"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
	"systemcore/internal/subsys/netctl"
)

func counters(name string, index int, rxBytes, txBytes, rxPackets, txPackets uint64) netctl.Counters {
	return netctl.Counters{Name: name, Present: true, Index: index,
		Stats: platform.LinkStats{RxBytes: rxBytes, TxBytes: txBytes, RxPackets: rxPackets, TxPackets: txPackets,
			RxErrors: 1, TxErrors: 2, RxDropped: 3, TxDropped: 4}}
}

func TestInterfaceUsageRates(t *testing.T) {
	t0 := time.Now()
	first, seen := interfaceUsage([]netctl.Counters{
		counters("lan", 2, 1000, 2000, 10, 20),
		{Name: "br0"},
	}, t0, nil)
	if len(first) != 2 || first[0].Name != "lan" || first[1].Name != "br0" {
		t.Fatalf("names and order: %+v", first)
	}
	if u := first[0]; u.Counters.RxBytes != 1000 || u.Counters.TxDropped != 4 || u.RxBytesPerSec != 0 || u.TxPacketsPerSec != 0 {
		t.Errorf("first round: %+v", u)
	}
	if first[1] != (InterfaceUsage{Name: "br0"}) {
		t.Errorf("a device that is not there: %+v", first[1])
	}

	// Two seconds later: the rates are over the time that actually passed.
	second, seen := interfaceUsage([]netctl.Counters{
		counters("lan", 2, 5000, 2000, 30, 24),
		counters("br0", 7, 100, 100, 1, 1),
	}, t0.Add(2*time.Second), seen)
	if u := second[0]; u.RxBytesPerSec != 2000 || u.TxBytesPerSec != 0 || u.RxPacketsPerSec != 10 || u.TxPacketsPerSec != 2 {
		t.Errorf("lan: %+v", u)
	}
	if u := second[1]; u.Counters.RxBytes != 100 || u.RxBytesPerSec != 0 {
		t.Errorf("br0 seen for the first time: %+v", u)
	}

	// lan's rx counter went down; br0 is a new device under the same name,
	// with larger counters all the same.
	third, seen := interfaceUsage([]netctl.Counters{
		counters("lan", 2, 10, 2500, 31, 25),
		counters("br0", 9, 900, 900, 9, 9),
	}, t0.Add(3*time.Second), seen)
	if u := third[0]; u.RxBytesPerSec != 0 || u.TxBytesPerSec != 500 || u.RxPacketsPerSec != 1 {
		t.Errorf("lan after its rx counter went down: %+v", u)
	}
	if u := third[1]; u.RxBytesPerSec != 0 || u.TxBytesPerSec != 0 {
		t.Errorf("br0 made again: %+v", u)
	}

	// Gone and back: a first sight again.
	_, seen = interfaceUsage([]netctl.Counters{{Name: "lan"}, counters("br0", 9, 900, 900, 9, 9)}, t0.Add(4*time.Second), seen)
	back, _ := interfaceUsage([]netctl.Counters{counters("lan", 2, 99999, 99999, 999, 999)}, t0.Add(5*time.Second), seen)
	if u := back[0]; u.RxBytesPerSec != 0 || u.Counters.RxBytes != 99999 {
		t.Errorf("lan back: %+v", u)
	}
}

// TestSampleHasInterfaces: a sample carries what Interfaces gives, rates and
// all, and the other parts with it.
func TestSampleHasInterfaces(t *testing.T) {
	sm := NewSampler(&config.Params{}, platform.Systemctl{Path: "systemctl", Run: &fake.Runner{}})
	var rx uint64
	sm.Interfaces = func() []netctl.Counters {
		rx += 1000
		return []netctl.Counters{counters("lan", 2, rx, 0, 0, 0)}
	}
	var st resourceState
	first := sm.sampleResources(&st)
	time.Sleep(50 * time.Millisecond)
	second := sm.sampleResources(&st)
	if len(first.Interfaces) != 1 || first.Interfaces[0].RxBytesPerSec != 0 || first.Uptime == 0 {
		t.Errorf("first: %+v", first)
	}
	// 1000 bytes in a little over 50 ms.
	if r := second.Interfaces[0].RxBytesPerSec; r <= 0 || r > 20000 {
		t.Errorf("second rate %v", r)
	}
}

// TestInterfaceUsageCarriesTheDevice: carrier, kind, speed and monitor only
// come as Counters has them; a device that is not there has none.
func TestInterfaceUsageCarriesTheDevice(t *testing.T) {
	cur := []netctl.Counters{
		{Name: "lan", Present: true, Index: 2, Carrier: true, DeviceKind: "physical", SpeedMbps: 1000},
		{Name: "ogstun0", Present: true, Index: 9, Carrier: true, DeviceKind: "tun", MonitorOnly: true},
		{Name: "br0"},
	}
	out, _ := interfaceUsage(cur, time.Now(), nil)
	if u := out[0]; !u.Carrier || u.DeviceKind != "physical" || u.SpeedMbps != 1000 || u.MonitorOnly {
		t.Errorf("lan %+v", u)
	}
	if u := out[1]; !u.MonitorOnly || u.DeviceKind != "tun" {
		t.Errorf("ogstun0 %+v", u)
	}
	if out[2] != (InterfaceUsage{Name: "br0"}) {
		t.Errorf("br0 %+v", out[2])
	}
}
