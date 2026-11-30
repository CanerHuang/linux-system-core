package monitor

import (
	"sync"

	"github.com/rs/zerolog/log"
)

// subscriberBuffer is how far a subscriber may fall behind before its updates
// are dropped (INV-25). Every update is a full snapshot, so a dropped one is
// replaced by the next rather than lost for good.
const subscriberBuffer = 64

// Hub fans one stream of snapshots out to any number of subscribers and keeps
// the latest, which doubles as the cache the unary RPCs read.
//
// Publish never blocks: a stuck subscriber — a client that stopped reading —
// only loses its own updates, never stalls the sampler or anyone else.
type Hub[T any] struct {
	name string

	mu     sync.Mutex
	latest T
	have   bool
	subs   map[chan T]struct{}
}

func NewHub[T any](name string) *Hub[T] {
	return &Hub[T]{name: name, subs: map[chan T]struct{}{}}
}

// Latest returns the most recent snapshot, and false before the first one.
func (h *Hub[T]) Latest() (T, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.latest, h.have
}

// Publish records v as the latest and offers it to every subscriber.
func (h *Hub[T]) Publish(v T) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.latest, h.have = v, true
	for ch := range h.subs {
		select {
		case ch <- v:
		default:
			log.Debug().Str("hub", h.name).Msg("monitor: subscriber is behind; dropped an update")
		}
	}
}

// Subscribe returns a channel of snapshots and a function that ends the
// subscription. The current snapshot, when there is one, is already waiting
// on the channel, so a new watcher does not sit idle for a whole interval
// (INV-25).
func (h *Hub[T]) Subscribe() (<-chan T, func()) {
	ch := make(chan T, subscriberBuffer)
	h.mu.Lock()
	if h.have {
		ch <- h.latest
	}
	h.subs[ch] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	return ch, func() {
		once.Do(func() {
			h.mu.Lock()
			delete(h.subs, ch)
			h.mu.Unlock()
		})
	}
}
