package platform

import (
	"errors"
	"io/fs"
	"testing"
)

// TestConfReadWrite runs in a namespace of its own, where /proc/sys/net is
// that namespace's.
func TestConfReadWrite(t *testing.T) {
	inNetns(t, func(n *Netlink) {
		addDummy(t, n, "sc.10")
		for _, tc := range []struct {
			p   ConfParam
			dev string
			v   int
		}{
			{IPv4Forwarding, "sc.10", 1},
			{IPv4RPFilter, ConfAll, 2},
			{IPv4RPFilter, ConfDefault, 2},
			{IPv4IgnoreRoutesLinkdown, "sc.10", 1},
			// The kernel reports 1 byte written for this one.
			{IPv6IgnoreRoutesLinkdown, ConfAll, 1},
			{IPv6IgnoreRoutesLinkdown, "sc.10", 1},
			{IPv6KeepAddrOnDown, ConfAll, 1},
			{IPv6AcceptRA, "sc.10", 2},
			{IPv6Disable, "sc.10", 1},
			{IPv6Forwarding, ConfAll, 1},
		} {
			if err := n.ConfSet(tc.p, tc.dev, tc.v); err != nil {
				t.Errorf("set %s = %d: %v", tc.p.File(tc.dev), tc.v, err)
				continue
			}
			if got, err := n.ConfGet(tc.p, tc.dev); err != nil || got != tc.v {
				t.Errorf("%s = %d, %v; want %d", tc.p.File(tc.dev), got, err, tc.v)
			}
		}
		if _, err := n.ConfGet(IPv4RPFilter, "nosuch0"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("a device that is not there: %v, want fs.ErrNotExist", err)
		}
		if err := n.ConfSet(IPv4RPFilter, "nosuch0", 1); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("writing for a device that is not there: %v, want fs.ErrNotExist", err)
		}
	})
}

// TestConfPathIsFixed: nothing but a parameter of the list and a device name
// can make up the path.
func TestConfPathIsFixed(t *testing.T) {
	n := &Netlink{}
	for _, dev := range []string{"", ".", "..", "../all", "a/b", "eth0:1", "eth 0", "a\tb", "a\nb", "abcdefghijklmnop"} {
		if _, err := n.ConfGet(IPv4RPFilter, dev); err == nil || errors.Is(err, fs.ErrNotExist) {
			t.Errorf("device %q: %v, want refused before any file is opened", dev, err)
		}
	}
	if _, err := n.ConfGet(ConfParam{}, "lo"); err == nil {
		t.Error("the zero parameter was read")
	}
	if got := IPv6Disable.File("eth0.10"); got != "ipv6/conf/eth0.10/disable_ipv6" {
		t.Errorf("File = %q", got)
	}
}
