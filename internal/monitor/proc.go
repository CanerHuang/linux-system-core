package monitor

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// procRoot is where /proc is read from; tests point it at a fixture tree.
var procRoot = "/proc"

// cpuTimes is one line of /proc/stat, in jiffies.
type cpuTimes struct {
	busy, total uint64
}

// readCPUTimes returns the aggregate line first, then one per core.
//
// Busy is everything except idle and iowait. guest and guest_nice are left
// out of the total because the kernel already counts them inside user and
// nice; adding them again would double-count a busy VM host.
func readCPUTimes() ([]cpuTimes, error) {
	raw, err := os.ReadFile(procRoot + "/stat")
	if err != nil {
		return nil, err
	}
	var out []cpuTimes
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 || !strings.HasPrefix(fields[0], "cpu") {
			continue
		}
		var v [8]uint64 // user nice system idle iowait irq softirq steal
		for i := 0; i < len(v) && i+1 < len(fields); i++ {
			if v[i], err = strconv.ParseUint(fields[i+1], 10, 64); err != nil {
				return nil, fmt.Errorf("/proc/stat %s: %w", fields[0], err)
			}
		}
		var total uint64
		for _, x := range v {
			total += x
		}
		idle := v[3] + v[4]
		out = append(out, cpuTimes{busy: total - idle, total: total})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("/proc/stat has no cpu lines")
	}
	return out, nil
}

// cpuPercent is the busy share between two readings. A counter that went
// backwards (a CPU hot-unplugged and back) or did not move reads as 0 rather
// than as a nonsense number.
func cpuPercent(prev, cur cpuTimes) float64 {
	if cur.total <= prev.total || cur.busy < prev.busy {
		return 0
	}
	p := float64(cur.busy-prev.busy) / float64(cur.total-prev.total) * 100
	return min(max(p, 0), 100)
}

// readMemory reports from /proc/meminfo the way `free` does since 3.3.10:
// used is total minus available, because buffers and page cache the kernel
// can drop on demand are not memory anyone is short of.
func readMemory() (MemoryUsage, error) {
	raw, err := os.ReadFile(procRoot + "/meminfo")
	if err != nil {
		return MemoryUsage{}, err
	}
	var total, avail uint64
	var haveTotal, haveAvail bool
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		key, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		kb, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		switch key {
		case "MemTotal":
			total, haveTotal = kb*1024, true
		case "MemAvailable":
			avail, haveAvail = kb*1024, true
		}
	}
	if !haveTotal || !haveAvail {
		return MemoryUsage{}, fmt.Errorf("/proc/meminfo lacks MemTotal or MemAvailable")
	}
	m := MemoryUsage{TotalBytes: total, AvailableBytes: min(avail, total)}
	m.UsedBytes = total - m.AvailableBytes
	if total > 0 {
		m.UsedPercent = float64(m.UsedBytes) / float64(total) * 100
	}
	return m, nil
}

func readUptime() (time.Duration, error) {
	raw, err := os.ReadFile(procRoot + "/uptime")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0, fmt.Errorf("/proc/uptime is empty")
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, fmt.Errorf("/proc/uptime: %w", err)
	}
	return time.Duration(secs * float64(time.Second)), nil
}
