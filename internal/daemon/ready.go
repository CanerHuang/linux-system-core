package daemon

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"systemcore/internal/platform"
	"systemcore/internal/reconcile"
)

// readyDeadline is how long after the process started the service manager is
// told the daemon is ready, done or not. Every command the start runs has its
// own timeout, and all of them hitting it would add up to more than the
// unit's TimeoutStartSec (90 s), where systemd takes the daemon for a failed
// start and starts it over, never to get done; and everything ordered after
// network.target, sshd among it, would wait with it.
const readyDeadline = 60 * time.Second

// processStart is when this process started, as near as it can be told.
var processStart = time.Now()

// notifier is the part of platform.Notifier readiness needs.
type notifier interface {
	Enabled() bool
	Ready(status string) error
	Status(status string) error
}

// readiness tells the service manager what the start is doing, and that the
// daemon is ready once everything but the services is set up: the network,
// the firewall, resolv.conf, the host name and the time zone are then as the
// setting has them, so what is ordered after network.target or
// network-online.target finds them so. A step that fails is not waited for:
// the converge health says what failed, and not being ready would only hold
// up the units after it.
//
// The services come after ready: their systemctl start waits for jobs that
// systemd has queued already, behind the very units that wait for this one.
type readiness struct {
	mu     sync.Mutex
	n      notifier
	timer  *time.Timer
	ready  bool
	doing  string
	failed []string
}

// newReadiness starts the deadline, at readyDeadline after start; with no
// service manager to tell, there is none.
func newReadiness(n notifier, start time.Time) *readiness {
	r := &readiness{n: n, doing: "the start"}
	if n.Enabled() {
		r.timer = time.AfterFunc(max(0, time.Until(start.Add(readyDeadline))), r.expired)
	}
	return r
}

// step says what the start is doing.
func (r *readiness) step(what string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.doing = what
	r.sent(r.n.Status("starting: " + what))
}

// stepDone records a step that failed.
func (r *readiness) stepDone(what string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.failed = append(r.failed, what)
	}
}

// follow reports e's startup converge: each step as it begins, ready before
// the first service's, and which failed. It stops with the function it
// returns, so an import or a reset that runs the same engine later is none of
// its business.
func (r *readiness) follow(e *reconcile.Engine) (stop func()) {
	e.OnStart = func(step string) {
		if strings.HasPrefix(step, servicePrefix) {
			r.done()
		}
		r.step(step)
	}
	e.OnResult = r.stepDone
	return func() { e.OnStart, e.OnResult = nil, nil }
}

// servicePrefix begins the names of the services' steps.
const servicePrefix = "svc."

// done says the daemon is ready, once.
func (r *readiness) done() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.becomeReady("the network and the firewall are set up" + r.failures() + "; starting the services")
}

// expired says the daemon is ready at the deadline, with the start still going.
func (r *readiness) expired() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ready {
		return
	}
	log.Warn().Str("step", r.doing).Dur("deadline", readyDeadline).
		Msg("daemon: the start is not done by the deadline; reporting ready anyway, so the units ordered after it are not held up")
	r.becomeReady(fmt.Sprintf("not done %s after the start, still at %s; reported ready", readyDeadline, r.doing))
}

// finished says how the whole startup converge came out. The daemon is ready
// by now; the status stays.
func (r *readiness) finished() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.becomeReady("startup converge done")
	if len(r.failed) > 0 {
		r.sent(r.n.Status("startup converge: " + strings.Join(r.failed, ", ") + " failed"))
		return
	}
	r.sent(r.n.Status("startup converge done"))
}

// stop ends the deadline.
func (r *readiness) stop() {
	if r.timer != nil {
		r.timer.Stop()
	}
}

// becomeReady sends READY=1 with status the first time; the caller holds mu.
func (r *readiness) becomeReady(status string) {
	if r.ready {
		return
	}
	r.ready = true
	r.stop()
	r.sent(r.n.Ready(status))
}

func (r *readiness) failures() string {
	if len(r.failed) == 0 {
		return ""
	}
	return ", but " + strings.Join(r.failed, ", ") + " failed"
}

func (r *readiness) sent(err error) {
	if err != nil {
		log.Warn().Err(err).Msg("daemon: the service manager could not be told how the start is going")
	}
}

var _ notifier = (*platform.Notifier)(nil)
