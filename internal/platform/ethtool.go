package platform

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Duplex values of a link.
const (
	DuplexFull = "full"
	DuplexHalf = "half"
)

// ErrLinkSettingsUnsupported is a device whose driver has no link settings
// to read or set: a dummy, the loopback, most virtual devices.
var ErrLinkSettingsUnsupported = errors.New("the device has no link settings")

// ErrNoLinkMode is autonegotiation asked to advertise a speed and duplex the
// NIC has no mode for.
var ErrNoLinkMode = errors.New("the NIC has no mode for that speed and duplex")

// LinkMode is a speed and duplex a NIC can run at.
type LinkMode struct {
	Speed  int // Mb/s
	Duplex string
}

func (m LinkMode) String() string { return fmt.Sprintf("%d/%s", m.Speed, m.Duplex) }

// LinkModeMask is a set of ETHTOOL_LINK_MODE_* bits, as the kernel's 32-bit
// words.
type LinkModeMask []uint32

// Has reports bit.
func (m LinkModeMask) Has(bit int) bool {
	return bit/32 < len(m) && m[bit/32]&(1<<(bit%32)) != 0
}

// set returns m with bit set, growing it as needed; m is not changed.
func (m LinkModeMask) set(bit int) LinkModeMask {
	out := slices.Clone(m)
	for len(out) <= bit/32 {
		out = append(out, 0)
	}
	out[bit/32] |= 1 << (bit % 32)
	return out
}

// MaskOf is the mask of the first bit of each mode, for tests and the fake.
func MaskOf(modes ...LinkMode) LinkModeMask {
	var m LinkModeMask
	for _, want := range modes {
		for _, e := range linkModeTable {
			if e.speed == want.Speed && e.duplex == want.Duplex {
				m = m.set(e.bit)
				break
			}
		}
	}
	return m
}

// Modes are the speeds and duplexes in m, each once, from the slowest, half
// before full.
func (m LinkModeMask) Modes() []LinkMode {
	var out []LinkMode
	for _, e := range linkModeTable {
		if m.Has(e.bit) {
			out = append(out, LinkMode{e.speed, e.duplex})
		}
	}
	slices.SortFunc(out, func(a, b LinkMode) int {
		if a.Speed != b.Speed {
			return a.Speed - b.Speed
		}
		return cmpDuplex(a.Duplex) - cmpDuplex(b.Duplex)
	})
	return slices.Compact(out)
}

func cmpDuplex(d string) int {
	if d == DuplexHalf {
		return 0
	}
	return 1
}

// modeBits returns the speed-and-duplex bits of m that keep says to keep,
// and every other bit of m — autoneg, port, pause — as it is.
func (m LinkModeMask) modeBits(keep func(LinkMode) bool) LinkModeMask {
	out := slices.Clone(m)
	for _, e := range linkModeTable {
		if out.Has(e.bit) && !keep(LinkMode{e.speed, e.duplex}) {
			out[e.bit/32] &^= 1 << (e.bit % 32)
		}
	}
	return out
}

// sameModes reports whether a and b have the same speed-and-duplex bits.
func sameModes(a, b LinkModeMask) bool {
	for _, e := range linkModeTable {
		if a.Has(e.bit) != b.Has(e.bit) {
			return false
		}
	}
	return true
}

// LinkSettings is a NIC's ETHTOOL_GLINKSETTINGS.
type LinkSettings struct {
	Autoneg bool
	// Speed (Mb/s) and Duplex are what the link runs at: 0 and "" when the
	// driver does not know — no link, or a virtual NIC that says nothing.
	Speed  int
	Duplex string
	// Supported are the modes the NIC can run at; Advertising those it
	// offers when it autonegotiates.
	Supported, Advertising LinkModeMask

	// raw is the kernel's struct as read, which a set sends back with the
	// fields above written over it.
	raw []byte
}

// LinkWant is how a NIC's link is to be set: Autoneg without a Speed is
// autonegotiation offering every mode the NIC has; Autoneg with a Speed and
// Duplex offers those alone; without Autoneg the link is forced to them.
type LinkWant struct {
	Autoneg bool
	Speed   int
	Duplex  string
}

func (w LinkWant) String() string {
	switch {
	case w.Autoneg && w.Speed == 0:
		return "autoneg"
	case w.Autoneg:
		return fmt.Sprintf("autoneg %d/%s", w.Speed, w.Duplex)
	}
	return fmt.Sprintf("%d/%s forced", w.Speed, w.Duplex)
}

// String is the link settings as the driver reports them, the modes
// advertised when it autonegotiates.
func (ls LinkSettings) String() string {
	if ls.Autoneg {
		modes := ls.Advertising.Modes()
		if len(modes) == 0 {
			return "autoneg, no mode advertised"
		}
		names := make([]string, len(modes))
		for i, m := range modes {
			names[i] = m.String()
		}
		return "autoneg " + strings.Join(names, ",")
	}
	switch {
	case ls.Speed == 0:
		return "forced, speed not reported"
	case ls.Duplex == "":
		return fmt.Sprintf("%d forced, duplex not reported", ls.Speed)
	}
	return fmt.Sprintf("%d/%s forced", ls.Speed, ls.Duplex)
}

// Adjust returns ls as w has it, and whether that differs from ls: a set
// only when it does, since every set makes the link negotiate again. A forced
// link whose speed or duplex the driver does not report differs, and so does
// one the driver writes another way than w: only the caller can know whether
// it was set so (see SameSettingsFor). ErrNoLinkMode when w advertises or
// forces a speed and duplex the NIC has no mode for; forced, only when the
// NIC reports its modes — virtual NICs report none, and their drivers decide.
func (ls LinkSettings) Adjust(w LinkWant) (LinkSettings, bool, error) {
	next := ls
	if !w.Autoneg {
		want := LinkMode{w.Speed, w.Duplex}
		if modes := ls.Supported.Modes(); len(modes) > 0 && !slices.Contains(modes, want) {
			return ls, false, fmt.Errorf("%v: %w", want, ErrNoLinkMode)
		}
		changed := ls.Autoneg || ls.Speed != w.Speed || ls.Duplex != w.Duplex
		next.Autoneg, next.Speed, next.Duplex = false, w.Speed, w.Duplex
		return next, changed, nil
	}
	wanted := ls.Supported.modeBits(func(m LinkMode) bool {
		return w.Speed == 0 || m.Speed == w.Speed && m.Duplex == w.Duplex
	})
	if w.Speed != 0 && len(wanted.Modes()) == 0 {
		return ls, false, fmt.Errorf("%v: %w", LinkMode{w.Speed, w.Duplex}, ErrNoLinkMode)
	}
	// The advertising mask keeps its other bits: pause, the port.
	next.Advertising = ls.Advertising.modeBits(func(LinkMode) bool { return false })
	for _, e := range linkModeTable {
		if wanted.Has(e.bit) {
			next.Advertising = next.Advertising.set(e.bit)
		}
	}
	next.Autoneg = true
	return next, !ls.Autoneg || !sameModes(ls.Advertising, next.Advertising), nil
}

// SameSettings reports whether ls has the settings o has, as far as the
// driver says. The settings are compared, not the link:
//   - autoneg is the same;
//   - autonegotiating, so are the speeds and duplexes advertised;
//   - forced, so are the speed and the duplex; one either side does not
//     report — as many drivers do not while there is no link — counts as
//     the same.
func (ls LinkSettings) SameSettings(o LinkSettings) bool {
	if ls.Autoneg != o.Autoneg {
		return false
	}
	if ls.Autoneg {
		return sameModes(ls.Advertising, o.Advertising)
	}
	return (ls.Speed == 0 || o.Speed == 0 || ls.Speed == o.Speed) &&
		(ls.Duplex == "" || o.Duplex == "" || ls.Duplex == o.Duplex)
}

// SameSettingsFor is SameSettings on a link wanted as w, o being what was
// written for w or what the driver reported once it was: a driver may take
// w another way — igb takes 1000/full forced as autonegotiation advertising
// 1000/full alone. A forced w's speed and duplex stand for o's.
func (ls LinkSettings) SameSettingsFor(o LinkSettings, w LinkWant) bool {
	if !w.Autoneg {
		o.Speed, o.Duplex = w.Speed, w.Duplex
	}
	return ls.SameSettings(o)
}

// Restorable reports whether ls, as read, can be written back: a link forced
// at a speed or duplex the driver does not report cannot.
func (ls LinkSettings) Restorable() bool {
	return ls.Autoneg || ls.Speed != 0 && ls.Duplex != ""
}

// ---- ETHTOOL_GLINKSETTINGS / ETHTOOL_SLINKSETTINGS ----

// struct ethtool_link_settings: a 48-byte head, then the supported,
// advertising and link partner masks, link_mode_masks_nwords words each.
const (
	ethtoolHeadLen  = 48
	ethtoolSpeed    = 4
	ethtoolDuplex   = 8
	ethtoolAutoneg  = 11
	ethtoolNwords   = 15
	ethtoolUnknown  = 0xffffffff
	ethtoolDuplexHF = 0
	ethtoolDuplexFF = 1
)

// ifreqData is struct ifreq with ifr_data: the name, then a pointer padded
// to the size of the union.
type ifreqData struct {
	name [unix.IFNAMSIZ]byte
	data unsafe.Pointer
	_    [2*unsafe.Sizeof(uintptr(0)) + 8 - unsafe.Sizeof(uintptr(0))]byte
}

// ethtool runs SIOCETHTOOL on the device name with buf as ifr_data.
func ethtool(fd int, name string, buf []byte) error {
	if len(name) >= unix.IFNAMSIZ {
		return fmt.Errorf("%s: %w", name, unix.EINVAL)
	}
	var ifr ifreqData
	copy(ifr.name[:], name)
	ifr.data = unsafe.Pointer(&buf[0])
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifr)))
	if errno != 0 {
		return errno
	}
	return nil
}

// linkSettings reads name's link settings through the socket fd. nwords is
// how many words a mask has, 0 when not known yet: the kernel says, when
// asked with none, and it is the same for every device.
func linkSettings(fd int, name string, nwords int) (LinkSettings, int, error) {
	if nwords == 0 {
		head := make([]byte, ethtoolHeadLen)
		ne.PutUint32(head, unix.ETHTOOL_GLINKSETTINGS)
		if err := ethtoolErr(name, ethtool(fd, name, head)); err != nil {
			return LinkSettings{}, 0, err
		}
		nwords = -int(int8(head[ethtoolNwords]))
		if nwords <= 0 {
			return LinkSettings{}, 0, fmt.Errorf("%s: the kernel gave no mask size", name)
		}
	}
	raw := make([]byte, ethtoolHeadLen+3*4*nwords)
	ne.PutUint32(raw, unix.ETHTOOL_GLINKSETTINGS)
	raw[ethtoolNwords] = byte(int8(nwords))
	if err := ethtoolErr(name, ethtool(fd, name, raw)); err != nil {
		return LinkSettings{}, nwords, err
	}
	if got := int(int8(raw[ethtoolNwords])); got != nwords {
		// Not the size the kernel said: ask again from the start.
		return linkSettings(fd, name, 0)
	}
	ls := LinkSettings{Autoneg: raw[ethtoolAutoneg] == 1, raw: raw}
	if speed := ne.Uint32(raw[ethtoolSpeed:]); speed != ethtoolUnknown {
		ls.Speed = int(speed)
	}
	switch raw[ethtoolDuplex] {
	case ethtoolDuplexHF:
		ls.Duplex = DuplexHalf
	case ethtoolDuplexFF:
		ls.Duplex = DuplexFull
	}
	if ls.Speed == 0 {
		ls.Duplex = ""
	}
	ls.Supported = maskAt(raw, nwords, 0)
	ls.Advertising = maskAt(raw, nwords, 1)
	return ls, nwords, nil
}

func maskAt(raw []byte, nwords, i int) LinkModeMask {
	m := make(LinkModeMask, nwords)
	for w := range m {
		m[w] = ne.Uint32(raw[ethtoolHeadLen+(i*nwords+w)*4:])
	}
	return m
}

// setLinkSettings writes ls, as read by linkSettings and then changed, to
// name.
func setLinkSettings(fd int, name string, ls LinkSettings) error {
	if ls.raw == nil {
		return fmt.Errorf("%s: link settings that were not read from the device", name)
	}
	raw := slices.Clone(ls.raw)
	nwords := int(int8(raw[ethtoolNwords]))
	ne.PutUint32(raw, unix.ETHTOOL_SLINKSETTINGS)
	raw[ethtoolAutoneg] = 0
	if ls.Autoneg {
		raw[ethtoolAutoneg] = 1
	}
	if !ls.Autoneg {
		ne.PutUint32(raw[ethtoolSpeed:], uint32(ls.Speed))
		raw[ethtoolDuplex] = ethtoolDuplexFF
		if ls.Duplex == DuplexHalf {
			raw[ethtoolDuplex] = ethtoolDuplexHF
		}
	}
	for w := range nwords {
		var v uint32
		if w < len(ls.Advertising) {
			v = ls.Advertising[w]
		}
		ne.PutUint32(raw[ethtoolHeadLen+(nwords+w)*4:], v)
	}
	return ethtoolErr(name, ethtool(fd, name, raw))
}

// ethtoolErr says which device, and makes a driver without link settings
// ErrLinkSettingsUnsupported.
func ethtoolErr(name string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.EOPNOTSUPP):
		return fmt.Errorf("%s: %w", name, ErrLinkSettingsUnsupported)
	case errors.Is(err, unix.ENODEV):
		return fmt.Errorf("%s: %w", name, ErrLinkNotFound)
	}
	return fmt.Errorf("%s: link settings: %w", name, err)
}
