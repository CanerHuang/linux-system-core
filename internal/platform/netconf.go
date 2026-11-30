package platform

import (
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// ConfParam is one per-device parameter of the kernel's network stack: the
// file /proc/sys/net/<family>/conf/<device>/<name>. Its fields are
// unexported, so the variables below are the only ones there are: a path is
// always one of them and a device name, never something a caller made up.
type ConfParam struct{ family, name string }

// The parameters systemcore writes.
var (
	IPv4Forwarding           = ConfParam{"ipv4", "forwarding"}
	IPv4RPFilter             = ConfParam{"ipv4", "rp_filter"}
	IPv4IgnoreRoutesLinkdown = ConfParam{"ipv4", "ignore_routes_with_linkdown"}
	IPv6Forwarding           = ConfParam{"ipv6", "forwarding"}
	IPv6IgnoreRoutesLinkdown = ConfParam{"ipv6", "ignore_routes_with_linkdown"}
	IPv6KeepAddrOnDown       = ConfParam{"ipv6", "keep_addr_on_down"}
	IPv6AcceptRA             = ConfParam{"ipv6", "accept_ra"}
	IPv6Disable              = ConfParam{"ipv6", "disable_ipv6"}
)

// ConfAll and ConfDefault are the two entries beside the devices: all is the
// box's own value, default the one a device created from then on starts with.
const (
	ConfAll     = "all"
	ConfDefault = "default"
)

// File is the parameter's path under /proc/sys/net for dev.
func (p ConfParam) File(dev string) string { return p.family + "/conf/" + dev + "/" + p.name }

// ErrConfNotKept is a write the kernel took without error that does not
// read back as the value written.
var ErrConfNotKept = errors.New("the kernel did not keep the value")

const procNet = "/proc/sys/net/"

// ConfGet reads p for dev: a device, ConfAll or ConfDefault. The file is
// missing — fs.ErrNotExist — for a device that is not there, and in the ipv6
// family for one the kernel runs no IPv6 on.
func (n *Netlink) ConfGet(p ConfParam, dev string) (int, error) {
	path, err := confPath(p, dev)
	if err != nil {
		return 0, err
	}
	return readConf(path)
}

// ConfSet writes v to p for dev and reads it back; the write counts when the
// kernel holds v afterwards.
//
// The value goes in one write(2). The kernel's handler for IPv6
// ignore_routes_with_linkdown stores the value and reports 1 byte written
// whatever was sent; os.File would write the rest again, and that second
// write fails with EINVAL.
func (n *Netlink) ConfSet(p ConfParam, dev string, v int) error {
	path, err := confPath(p, dev)
	if err != nil {
		return err
	}
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return &fs.PathError{Op: "open", Path: path, Err: err}
	}
	data := []byte(strconv.Itoa(v) + "\n")
	for {
		_, err = unix.Write(fd, data)
		if err != unix.EINTR {
			break
		}
	}
	unix.Close(fd)
	if err != nil {
		return &fs.PathError{Op: "write", Path: path, Err: err}
	}
	got, err := readConf(path)
	if err != nil {
		return err
	}
	if got != v {
		return fmt.Errorf("%s: wrote %d, reads %d: %w", path, v, got, ErrConfNotKept)
	}
	return nil
}

func confPath(p ConfParam, dev string) (string, error) {
	if p.family == "" {
		return "", errors.New("no such parameter")
	}
	if !confDevice(dev) {
		return "", fmt.Errorf("%q is not a device name", dev)
	}
	return procNet + p.File(dev), nil
}

// confDevice is the kernel's rule for a device name (dev_valid_name), which
// also keeps the name one directory under conf/: not empty, shorter than
// IFNAMSIZ, not "." or "..", and no '/', ':' or white space.
func confDevice(dev string) bool {
	if dev == "" || len(dev) >= unix.IFNAMSIZ || dev == "." || dev == ".." {
		return false
	}
	return !strings.ContainsFunc(dev, func(r rune) bool {
		return r == '/' || r == ':' || r == 0 || r == ' ' || r >= '\t' && r <= '\r'
	})
}

// readConf reads one value with a bare open, read and close: os.ReadFile's
// stat and buffer growing cost more than the read itself, and the box-wide
// parameters are read on every device.
func readConf(path string) (int, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	var buf [32]byte
	var n int
	for {
		n, err = unix.Read(fd, buf[:])
		if err != unix.EINTR {
			break
		}
	}
	unix.Close(fd)
	if err != nil {
		return 0, &fs.PathError{Op: "read", Path: path, Err: err}
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(buf[:n])))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}
