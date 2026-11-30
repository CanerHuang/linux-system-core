// Package monitor samples the host for the monitoring streams.
package monitor

import (
	"syscall"

	"systemcore/internal/config"
)

// DiskUsage is one [monitor.disk.<alias>] as read this round.
type DiskUsage struct {
	// Alias is what the caller displays; Mount is kept for debugging.
	Alias       string
	Mount       string
	TotalBytes  uint64
	UsedBytes   uint64
	UsedPercent float64

	// Err is why the mount could not be read this round. The row is still
	// reported, zeroed: a mount that is not up yet at boot is a normal state,
	// and a row that came and went would look like a configuration change.
	// The caller logs it at debug level.
	Err error
}

// ReadDisks reads every configured disk, in declaration order.
func ReadDisks(p *config.Params) []DiskUsage {
	names := p.DiskNames()
	out := make([]DiskUsage, 0, len(names))
	for _, alias := range names {
		out = append(out, readDisk(alias, p.Monitor.Disk[alias].Mount))
	}
	return out
}

// readDisk follows df rather than the raw block counts: used is total minus
// free, and the percentage is taken against what an unprivileged writer can
// reach (used + available), so blocks reserved for root count as full. That is
// the point at which writes start failing, which is what a usage bar is for.
func readDisk(alias, mount string) DiskUsage {
	d := DiskUsage{Alias: alias, Mount: mount}
	var st syscall.Statfs_t
	if err := syscall.Statfs(mount, &st); err != nil {
		d.Err = err
		return d
	}
	// The block counts are in fragment-size units; f_bsize is only the
	// preferred I/O size. The two agree on most filesystems, not all.
	bsize := uint64(st.Frsize)
	if bsize == 0 {
		bsize = uint64(st.Bsize)
	}
	d.TotalBytes = st.Blocks * bsize
	d.UsedBytes = (st.Blocks - st.Bfree) * bsize
	if reachable := d.UsedBytes + st.Bavail*bsize; reachable > 0 {
		d.UsedPercent = float64(d.UsedBytes) / float64(reachable) * 100
	}
	return d
}
