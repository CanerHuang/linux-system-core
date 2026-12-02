package platform

import (
	"errors"
	"os/exec"
	"slices"
	"testing"
)

var (
	m10h   = LinkMode{10, DuplexHalf}
	m100f  = LinkMode{100, DuplexFull}
	m1000f = LinkMode{1000, DuplexFull}
)

// nic is link settings as a gigabit copper NIC's driver has them:
// autonegotiating every mode, with the pause bit advertised as well.
func nic() LinkSettings {
	supported := MaskOf(m10h, m100f, m1000f)
	adv := supported.set(13) // ETHTOOL_LINK_MODE_Pause_BIT
	return LinkSettings{Autoneg: true, Speed: 1000, Duplex: DuplexFull, Supported: supported, Advertising: adv}
}

func TestLinkModes(t *testing.T) {
	m := MaskOf(m1000f, m10h, m100f)
	if got := m.Modes(); !slices.Equal(got, []LinkMode{m10h, m100f, m1000f}) {
		t.Errorf("modes %v", got)
	}
	if s := m1000f.String(); s != "1000/full" {
		t.Errorf("String %q", s)
	}
}

func TestAdjust(t *testing.T) {
	for _, tc := range []struct {
		name    string
		have    LinkSettings
		want    LinkWant
		changed bool
		adv     []LinkMode
		err     error
	}{
		{"autoneg, as it is", nic(), LinkWant{Autoneg: true}, false, []LinkMode{m10h, m100f, m1000f}, nil},
		{"autoneg, one mode", nic(), LinkWant{Autoneg: true, Speed: 100, Duplex: DuplexFull}, true, []LinkMode{m100f}, nil},
		{"autoneg, a mode the NIC lacks", nic(), LinkWant{Autoneg: true, Speed: 100, Duplex: DuplexHalf}, false, nil, ErrNoLinkMode},
		{"forced", nic(), LinkWant{Speed: 100, Duplex: DuplexFull}, true, nil, nil},
		{"forced, as it is", func() LinkSettings { l := nic(); l.Autoneg, l.Speed = false, 100; return l }(),
			LinkWant{Speed: 100, Duplex: DuplexFull}, false, nil, nil},
		{"forced, no link to say", func() LinkSettings { l := nic(); l.Autoneg, l.Speed, l.Duplex = false, 0, ""; return l }(),
			LinkWant{Speed: 100, Duplex: DuplexFull}, true, nil, nil},
		{"forced, another speed", func() LinkSettings { l := nic(); l.Autoneg, l.Speed = false, 10; return l }(),
			LinkWant{Speed: 100, Duplex: DuplexFull}, true, nil, nil},
		{"back to autoneg", func() LinkSettings { l := nic(); l.Autoneg = false; return l }(),
			LinkWant{Autoneg: true}, true, []LinkMode{m10h, m100f, m1000f}, nil},
		{"autoneg, fewer advertised than supported", func() LinkSettings { l := nic(); l.Advertising = MaskOf(m100f); return l }(),
			LinkWant{Autoneg: true}, true, []LinkMode{m10h, m100f, m1000f}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next, changed, err := tc.have.Adjust(tc.want)
			if !errors.Is(err, tc.err) || changed != tc.changed {
				t.Fatalf("changed %v, err %v", changed, err)
			}
			if err != nil {
				return
			}
			if next.Autoneg != tc.want.Autoneg {
				t.Errorf("autoneg %v", next.Autoneg)
			}
			if tc.want.Autoneg {
				if got := next.Advertising.Modes(); !slices.Equal(got, tc.adv) {
					t.Errorf("advertising %v, want %v", got, tc.adv)
				}
				if !next.Advertising.Has(13) && tc.have.Advertising.Has(13) {
					t.Error("the pause bit went")
				}
			} else if next.Speed != tc.want.Speed || next.Duplex != tc.want.Duplex {
				t.Errorf("forced to %d/%s", next.Speed, next.Duplex)
			}
		})
	}
}

func TestUnreported(t *testing.T) {
	forced := LinkWant{Speed: 100, Duplex: DuplexFull}
	for _, tc := range []struct {
		name string
		have LinkSettings
		w    LinkWant
		want bool
	}{
		{"forced, nothing said", LinkSettings{}, forced, true},
		{"forced, speed alone said", LinkSettings{Speed: 100}, forced, true},
		{"forced, another speed said", LinkSettings{Speed: 10}, forced, false},
		{"forced, all said", LinkSettings{Speed: 100, Duplex: DuplexFull}, forced, false},
		{"autonegotiating", LinkSettings{Autoneg: true}, forced, false},
		{"autoneg wanted", LinkSettings{}, LinkWant{Autoneg: true}, false},
	} {
		if got := tc.have.Unreported(tc.w); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// TestLinkSettingsOnARealKernel: a dummy's driver has no link settings; a
// veth's reports 10000/full and cannot be set; a tun's keeps what it is set
// to, so a read, a set and a read again go through the kernel.
func TestLinkSettingsOnARealKernel(t *testing.T) {
	inNetns(t, func(n *Netlink) {
		addDummy(t, n, "sct0")
		if _, err := n.LinkSettings("sct0"); !errors.Is(err, ErrLinkSettingsUnsupported) {
			t.Errorf("dummy: %v", err)
		}
		if _, err := n.LinkSettings("nope0"); !errors.Is(err, ErrLinkNotFound) {
			t.Errorf("no such device: %v", err)
		}
		if out, err := exec.Command("ip", "link", "add", "scv0", "type", "veth", "peer", "name", "scv1").CombinedOutput(); err != nil {
			t.Fatalf("veth: %v %s", err, out)
		}
		v, err := n.LinkSettings("scv0")
		if err != nil || v.Speed != 10000 || v.Duplex != DuplexFull || v.Autoneg {
			t.Errorf("veth: %+v %v", v, err)
		}
		next, _, _ := v.Adjust(LinkWant{Speed: 1000, Duplex: DuplexFull})
		if err := n.SetLinkSettings("scv0", next); !errors.Is(err, ErrLinkSettingsUnsupported) {
			t.Errorf("set a veth: %v", err)
		}

		if out, err := exec.Command("ip", "tuntap", "add", "dev", "sctun0", "mode", "tun").CombinedOutput(); err != nil {
			t.Skipf("tun: %v %s", err, out)
		}
		tun, err := n.LinkSettings("sctun0")
		if err != nil || tun.Speed != 10 || tun.Duplex != DuplexFull {
			t.Fatalf("tun: %+v %v", tun, err)
		}
		forced, changed, err := tun.Adjust(LinkWant{Speed: 100, Duplex: DuplexHalf})
		if err != nil || !changed {
			t.Fatalf("adjust: %v %v", changed, err)
		}
		if err := n.SetLinkSettings("sctun0", forced); err != nil {
			t.Fatalf("set a tun: %v", err)
		}
		got, err := n.LinkSettings("sctun0")
		if err != nil || got.Speed != 100 || got.Duplex != DuplexHalf || got.Autoneg {
			t.Errorf("tun after the set: %+v %v", got, err)
		}
		if _, changed, _ := got.Adjust(LinkWant{Speed: 100, Duplex: DuplexHalf}); changed {
			t.Error("as it was set, and yet to change")
		}
		auto, _, _ := got.Adjust(LinkWant{Autoneg: true})
		if err := n.SetLinkSettings("sctun0", auto); err != nil {
			t.Fatalf("autoneg on a tun: %v", err)
		}
		if got, err := n.LinkSettings("sctun0"); err != nil || !got.Autoneg {
			t.Errorf("tun after autoneg: %+v %v", got, err)
		}
	})
}
