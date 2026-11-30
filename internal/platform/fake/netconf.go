package fake

import (
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"systemcore/internal/platform"
)

// kernelConf is what a new network namespace starts with, for all and
// default alike.
var kernelConf = map[platform.ConfParam]int{
	platform.IPv4Forwarding:           0,
	platform.IPv4RPFilter:             0,
	platform.IPv4IgnoreRoutesLinkdown: 0,
	platform.IPv6Forwarding:           0,
	platform.IPv6IgnoreRoutesLinkdown: 0,
	platform.IPv6KeepAddrOnDown:       0,
	platform.IPv6AcceptRA:             1,
	platform.IPv6Disable:              0,
}

// pushedDown holds the parameters whose all entry, when it changes, is
// written to default and to every device as well. The others only take all
// into account where they are used.
var pushedDown = map[platform.ConfParam]bool{
	platform.IPv4Forwarding:           true,
	platform.IPv6Forwarding:           true,
	platform.IPv6Disable:              true,
	platform.IPv6IgnoreRoutesLinkdown: true,
}

// bornLocked gives a new device the default entry's values, as the kernel
// does.
func (f *Linker) bornLocked(name string) {
	c := maps.Clone(f.confLocked(platform.ConfDefault))
	f.conf[name] = c
}

// confLocked returns dev's parameters, nil for a device that is not there.
func (f *Linker) confLocked(dev string) map[platform.ConfParam]int {
	if f.conf == nil {
		f.conf = map[string]map[platform.ConfParam]int{}
	}
	if c := f.conf[dev]; c != nil {
		return c
	}
	if dev != platform.ConfAll && dev != platform.ConfDefault {
		return nil
	}
	c := maps.Clone(kernelConf)
	f.conf[dev] = c
	return c
}

func confMissing(p platform.ConfParam, dev string) error {
	return &fs.PathError{Op: "open", Path: "/proc/sys/net/" + p.File(dev), Err: unix.ENOENT}
}

func ipv6(p platform.ConfParam) bool { return strings.HasPrefix(p.File(""), "ipv6/") }

// ConfGet reads p for dev.
func (f *Linker) ConfGet(p platform.ConfParam, dev string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.confLocked(dev)[p]
	if !ok {
		return 0, confMissing(p, dev)
	}
	return v, nil
}

// ConfSet writes p for dev, recording "sysctl <file> <value>". Fail takes
// "sysctl <file>" to fail one parameter of one device, or "sysctl" for all.
// Turning disable_ipv6 on takes the device's IPv6 addresses and routes away.
func (f *Linker) ConfSet(p platform.ConfParam, dev string, v int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("sysctl", p.File(dev)+" "+strconv.Itoa(v)); err != nil {
		return err
	}
	if err := f.Fail["sysctl "+p.File(dev)]; err != nil {
		return err
	}
	c := f.confLocked(dev)
	old, ok := c[p]
	if !ok {
		return confMissing(p, dev)
	}
	f.setLocked(p, dev, v)
	if dev == platform.ConfAll && pushedDown[p] && old != v {
		for name := range f.conf {
			if name != platform.ConfAll {
				f.setLocked(p, name, v)
			}
		}
	}
	return nil
}

func (f *Linker) setLocked(p platform.ConfParam, dev string, v int) {
	c := f.conf[dev]
	if _, ok := c[p]; !ok {
		return
	}
	c[p] = v
	l, ok := f.byNameLocked(dev)
	if p != platform.IPv6Disable || v == 0 || !ok {
		return
	}
	f.addrs = slices.DeleteFunc(f.addrs, func(a platform.Addr) bool { return a.LinkIndex == l.Index && a.Prefix.Addr().Is6() })
	f.routes = slices.DeleteFunc(f.routes, func(r platform.Route) bool { return r.LinkIndex == l.Index && r.Dst.Addr().Is6() })
}

// DropIPv6 makes name a device the kernel runs no IPv6 on — one with an MTU
// below 1280, say: it has no ipv6 parameters.
func (f *Linker) DropIPv6(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for p := range f.confLocked(name) {
		if ipv6(p) {
			delete(f.conf[name], p)
		}
	}
}

// Conf returns p for dev, or -1 when dev does not have it.
func (f *Linker) Conf(p platform.ConfParam, dev string) int {
	v, err := f.ConfGet(p, dev)
	if err != nil {
		return -1
	}
	return v
}

func (f *Linker) keepAddrOnDownLocked(dev string) bool {
	return f.confLocked(platform.ConfAll)[platform.IPv6KeepAddrOnDown] != 0 ||
		f.confLocked(dev)[platform.IPv6KeepAddrOnDown] != 0
}

func (f *Linker) ipv6OffLocked(dev string) bool {
	v, ok := f.confLocked(dev)[platform.IPv6Disable]
	return !ok || v != 0
}
