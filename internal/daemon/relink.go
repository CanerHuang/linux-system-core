package daemon

import (
	"context"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"systemcore/internal/config"
	"systemcore/internal/subsys/netctl"
)

// holder is the part of config.Store relink needs.
type holder interface {
	Hold(fn func(*config.Setting) error) error
}

// linkNet is the part of netctl.Controller relink needs.
type linkNet interface {
	Watch(ctx context.Context, notify func(netctl.LinkEvent)) error
	ConvergeLinks(ctx context.Context, s *config.Setting, aliases []string) error
}

// linkSeen is what relink remembers of a declared interface between events.
// The zero value is "not present", which is what every interface starts as.
type linkSeen struct {
	present bool
	index   int
	up      bool
}

// cameBack records ev in seen and reports whether the interface needs
// converging again: it appeared, it was replaced by a new device under the
// same name, IFF_UP went from off to on, IFF_UP went from on to off on an
// interface the setting has enabled, or it is a VLAN or bridge this daemon
// creates and it went away.
//
// Up and down follow the setting both ways: an enabled interface someone
// set down is set up again, and a disabled one someone set up — the off to
// on transition — is set down again by the converge. netctl's flap guard
// stops that once something keeps fighting over one interface.
//
// The first three are the transitions that take addresses and routes with
// them, and a VLAN or bridge that is deleted behind the daemon's back is
// simply created again — once its parent is there, if it was the parent
// going that took it. Taking
// IFF_UP away deletes every static route on the link and, with
// keep_addr_on_down = 0, its IPv6 addresses; a device that goes away takes
// all of it. Neither comes back by itself. Carrier is not looked at: a
// pulled cable leaves addresses and routes in place, marked linkdown, and
// they work again as soon as it is plugged back in.
//
// Every event is compared, not a snapshot taken once events settle: a link
// set down and up again within the settle window looks unchanged in a
// snapshot, but its routes are gone all the same. A new ifindex counts as a
// reappearance even when the RTM_DELLINK in between was lost to an overflow.
func cameBack(seen map[string]linkSeen, ev netctl.LinkEvent) bool {
	prev := seen[ev.Name]
	cur := linkSeen{present: ev.Present, index: ev.Link.Index, up: ev.Link.AdminUp()}
	seen[ev.Name] = cur
	switch {
	case !cur.present:
		return prev.present && (ev.Kind == config.KindVlan || ev.Kind == config.KindBridge)
	case !prev.present, prev.index != cur.index:
		return true
	default:
		return !prev.up && cur.up || prev.up && !cur.up && ev.Enabled
	}
}

// relink converges a declared interface's addresses and routes again
// whenever it comes back (see cameBack), until ctx ends.
//
// Interfaces that come back within netctl.Settle of each other are converged
// together, once. The converge holds the store's writer lock: a change being
// applied finishes and publishes first, and the converge then works from the
// setting it published, not from the one it replaced.
//
// Every interface starts as not present, so the first event of each, from
// the re-read the watch starts with, converges it. That closes the gap
// between the startup converge and the moment the watch is up; on a box
// where nothing happened in between it changes nothing.
//
// A failed converge is logged and not retried. Whatever failed will most
// likely fail again the same way; the next time the link comes back, or the
// next change to the setting, tries again.
func relink(ctx context.Context, store holder, net linkNet) {
	var mu sync.Mutex
	pending := map[string]bool{}
	kick := make(chan struct{}, 1)

	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() {
		seen := map[string]linkSeen{}
		err := net.Watch(ctx, func(ev netctl.LinkEvent) {
			// A device nobody has configured is nothing to converge.
			if !ev.Managed || !cameBack(seen, ev) {
				return
			}
			mu.Lock()
			pending[ev.Name] = true
			mu.Unlock()
			select {
			case kick <- struct{}{}:
			default:
			}
		})
		if err != nil && ctx.Err() == nil {
			log.Error().Err(err).Msg("daemon: link event watch ended; links that come back will not be converged until the next change")
		}
	})

	var timer <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-kick:
			if timer == nil {
				timer = time.After(netctl.Settle)
			}
		case <-timer:
			timer = nil
			mu.Lock()
			aliases := slices.Sorted(maps.Keys(pending))
			clear(pending)
			mu.Unlock()
			log.Info().Strs("interfaces", aliases).Msg("daemon: links came up or appeared; converging their addresses and routes")
			if err := store.Hold(func(s *config.Setting) error {
				return net.ConvergeLinks(ctx, s, aliases)
			}); err != nil {
				log.Warn().Err(err).Strs("interfaces", aliases).Msg("daemon: converging links that came back failed; not retrying")
			}
		}
	}
}
