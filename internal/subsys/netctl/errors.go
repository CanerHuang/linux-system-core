package netctl

import (
	"errors"
	"fmt"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"systemcore/internal/platform"
)

// What a converge can run into on the host, matched with errors.Is. Each is
// the host's to fix — plug the NIC in, free the name, lower a VLAN — and
// retrying changes nothing until someone does.
var (
	// ErrNotPresent: an interface the setting names, or the parent or port
	// it needs, is not on this host.
	ErrNotPresent = errors.New("not present on this host")
	// ErrNotListed: a device without an alternative name is of a kind
	// [network.discover].kinds does not list.
	ErrNotListed = errors.New("not a kind [network.discover] lists")
	// ErrNameTaken: a device by a VLAN's or bridge's name exists, is
	// something else, and is not one this daemon made.
	ErrNameTaken = errors.New("name taken by another device")
	// ErrMTU: the kernel refused an MTU, which for a VLAN means it would be
	// larger than its parent's.
	ErrMTU = errors.New("mtu out of range")
	// ErrRefused: the kernel refused an address, a route or a kernel
	// parameter the setting has.
	ErrRefused = errors.New("refused by the kernel")
)

// hostError carries one of the sentinels with a message that names only
// what callers know an interface by: never the device behind an alternative
// name.
type hostError struct {
	kind error
	msg  string
}

func (e *hostError) Error() string { return e.msg }
func (e *hostError) Unwrap() error { return e.kind }

func hostErr(kind error, format string, args ...any) error {
	return &hostError{kind: kind, msg: fmt.Sprintf(format, args...)}
}

// refused reports the kernel refusing what, an address or route operation on
// the interface named, as ErrRefused with the kernel's reason. An error that
// is not a refusal — the netlink socket itself failing — is passed on as it
// is.
func refused(name, what string, err error) error {
	var errno unix.Errno
	if !errors.As(err, &errno) {
		return fmt.Errorf("network.interface.%s: %s: %w", name, what, err)
	}
	return hostErr(ErrRefused, "network.interface.%s: the kernel refused to %s: %v", name, what, errno)
}

// confRefused reports the kernel refusing v for key, one of the interface
// name's own parameters.
func confRefused(name, key string, v int, err error) error {
	var errno unix.Errno
	switch {
	case errors.As(err, &errno):
		return hostErr(ErrRefused, "network.interface.%s.%s: the kernel refused %d: %v", name, key, v, errno)
	case errors.Is(err, platform.ErrConfNotKept):
		return hostErr(ErrRefused, "network.interface.%s.%s: the kernel did not keep %d", name, key, v)
	}
	return fmt.Errorf("network.interface.%s.%s: writing %d failed", name, key, v)
}

// gone reports a delete that found nothing to delete — EADDRNOTAVAIL for an
// address, ESRCH for a route. The kernel takes some away by itself, IPv6
// addresses and every route on a link that goes down among them, and that is
// what the delete wanted, so it counts as done rather than refused.
func gone(err error) bool {
	return errors.Is(err, unix.EADDRNOTAVAIL) || errors.Is(err, unix.ESRCH)
}

// lenient reports the errors a lenient converge logs and skips rather than
// fails on.
func lenient(err error) bool {
	return errors.Is(err, ErrNotPresent) || errors.Is(err, ErrNotListed) || errors.Is(err, ErrNameTaken)
}

// mtuErr reports the kernel refusing an MTU on member m, the one in setting
// entry name. Any refusal is the device's to explain — a virtio NIC rejects
// anything above 1500 with EINVAL — so it is ErrMTU whatever the errno; the
// errno goes into the log with the device.
func mtuErr(m *member, name string, mtu int, err error) error {
	log.Debug().Err(err).Str("interface", m.name).Str("device", m.device).Int("mtu", mtu).Msg("netctl: the kernel refused an mtu")
	if errors.Is(err, platform.ErrLinkNotFound) {
		return hostErr(ErrNotPresent, "network.interface.%s: %v", m.name, ErrNotPresent)
	}
	if m.name == name {
		return hostErr(ErrMTU, "network.interface.%s.mtu %d: the device does not accept this mtu", name, mtu)
	}
	return hostErr(ErrMTU, "network.interface.%s.mtu %d: its port %s does not accept this mtu", name, mtu, m.name)
}

// opErr wraps a failed netlink call on member m. The platform's messages
// name links by index, never by device, except a lookup's, which is
// reported as not present instead; the errno is what is left worth saying.
func opErr(m *member, what string, err error) error {
	// The full error, device and all, stays in the log.
	log.Debug().Err(err).Str("interface", m.name).Str("device", m.device).Msgf("netctl: %s failed", what)
	if errors.Is(err, platform.ErrLinkNotFound) {
		return hostErr(ErrNotPresent, "network.interface.%s: %v", m.name, ErrNotPresent)
	}
	var errno unix.Errno
	if errors.As(err, &errno) {
		return fmt.Errorf("network.interface.%s: %s: %w", m.name, what, errno)
	}
	return fmt.Errorf("network.interface.%s: %s failed", m.name, what)
}
