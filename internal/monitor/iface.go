package monitor

import (
	"time"

	"systemcore/internal/platform"
	"systemcore/internal/subsys/netctl"
)

// InterfaceUsage is one interface as sampled this round.
type InterfaceUsage struct {
	// Name is the one NetworkGet reports the interface by.
	Name string
	// Counters are the kernel's, since boot or since the device was made;
	// all zero when the device is not there.
	Counters platform.LinkStats
	// The rates are per second, over the time since the previous sample.
	// They are zero the first time a device is seen — the interface is new,
	// came back, or is a new device under the same name — and a counter that
	// went down has a zero rate.
	RxBytesPerSec, TxBytesPerSec     float64
	RxPacketsPerSec, TxPacketsPerSec float64
	// Carrier, DeviceKind and SpeedMbps are the device's this round:
	// whether it has a link, what the kernel says it is, and the speed of a
	// physical NIC's link (0 otherwise).
	Carrier    bool
	DeviceKind string
	SpeedMbps  int
	// MonitorOnly marks a device [monitor] extra_interfaces lists, which
	// NetworkGet does not.
	MonitorOnly bool
}

// ifaceSeen is an interface's device as the previous sample read it.
type ifaceSeen struct {
	index int
	stats platform.LinkStats
	at    time.Time
}

// interfaceUsage turns one round of counters, read at at, into usage, with
// rates against seen, and returns what the next round compares with: the
// devices there now, and nothing of the ones gone.
func interfaceUsage(cur []netctl.Counters, at time.Time, seen map[string]ifaceSeen) ([]InterfaceUsage, map[string]ifaceSeen) {
	out := make([]InterfaceUsage, len(cur))
	next := make(map[string]ifaceSeen, len(cur))
	for i, c := range cur {
		out[i].Name, out[i].MonitorOnly = c.Name, c.MonitorOnly
		if !c.Present {
			continue
		}
		out[i].Counters = c.Stats
		out[i].Carrier, out[i].DeviceKind, out[i].SpeedMbps = c.Carrier, c.DeviceKind, c.SpeedMbps
		if was, ok := seen[c.Name]; ok && was.index == c.Index {
			if secs := at.Sub(was.at).Seconds(); secs > 0 {
				out[i].RxBytesPerSec = rate(was.stats.RxBytes, c.Stats.RxBytes, secs)
				out[i].TxBytesPerSec = rate(was.stats.TxBytes, c.Stats.TxBytes, secs)
				out[i].RxPacketsPerSec = rate(was.stats.RxPackets, c.Stats.RxPackets, secs)
				out[i].TxPacketsPerSec = rate(was.stats.TxPackets, c.Stats.TxPackets, secs)
			}
		}
		next[c.Name] = ifaceSeen{index: c.Index, stats: c.Stats, at: at}
	}
	return out, next
}

// rate is how fast a counter went from prev to cur in secs; a counter that
// went down — reset, or wrapped by a driver that keeps 32 bits — gives 0
// rather than a nonsense number.
func rate(prev, cur uint64, secs float64) float64 {
	if cur < prev {
		return 0
	}
	return float64(cur-prev) / secs
}
