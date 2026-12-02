// Package reconcile drives the subsystems toward a setting, in a fixed order.
//
// The order is a table, not code: adding a subsystem is adding a row, and the
// sequence the box converges in can be read in one place.
package reconcile

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/rs/zerolog/log"

	"systemcore/internal/config"
)

// Subsystem is what the engine needs from a controller. It is declared here,
// by the consumer, so the subsystem packages never import this one.
type Subsystem interface {
	// Apply converges fully: regenerate, rewrite, restart. The operator path.
	Apply(ctx context.Context, s *config.Setting) error
	// Reconcile converges only what differs from the host. The startup path,
	// which must not restart a service whose configuration has not changed.
	Reconcile(ctx context.Context, s *config.Setting) error
}

// Step is one row of the converge order.
type Step struct {
	Name      string
	Apply     func(ctx context.Context, s *config.Setting) error
	Reconcile func(ctx context.Context, s *config.Setting) error
	// Fatal stops a full run when this step fails: the steps after it assume
	// what it set up, and there is an old setting to put back. A startup run
	// never stops — with nothing to put back, stopping would only leave more
	// of the box not set up. Everything else is logged and skipped over, so
	// one broken service never keeps the firewall from going up or the API
	// from coming up.
	Fatal bool
}

// StepOf builds a step from a Subsystem.
func StepOf(name string, s Subsystem, fatal bool) Step {
	return Step{Name: name, Apply: s.Apply, Reconcile: s.Reconcile, Fatal: fatal}
}

// StepError is one step's failure, named so the log and the API can say which
// subsystem it was.
type StepError struct {
	Step string
	Err  error
}

func (e *StepError) Error() string { return e.Step + ": " + e.Err.Error() }
func (e *StepError) Unwrap() error { return e.Err }

// ErrAborted marks a run cut short by a fatal step; the steps after it did
// not run.
var ErrAborted = errors.New("converge aborted")

// Engine runs the steps in order.
type Engine struct {
	steps []Step
	// OnStart, when set, is told each step as it begins.
	OnStart func(step string)
	// OnResult, when set, sees every step's outcome (nil on success), so the
	// health view can show the last error per subsystem.
	OnResult func(step string, err error)
}

func New(steps ...Step) *Engine { return &Engine{steps: steps} }

// Steps returns the order, for logging and tests.
func (e *Engine) Steps() []string {
	out := make([]string, len(e.steps))
	for i, s := range e.steps {
		out[i] = s.Name
	}
	return out
}

// Startup is the diff-aware converge run once at daemon start (INV-01). Every
// step runs, whatever fails before it.
func (e *Engine) Startup(ctx context.Context, s *config.Setting) error {
	return e.run(ctx, s, "startup", false, func(st Step) func(context.Context, *config.Setting) error { return st.Reconcile })
}

// Full is the converge an operator asked for — a config import or a reset to
// defaults: every subsystem regenerates and restarts (INV-01). A Fatal step
// that fails ends it.
func (e *Engine) Full(ctx context.Context, s *config.Setting) error {
	return e.run(ctx, s, "full", true, func(st Step) func(context.Context, *config.Setting) error { return st.Apply })
}

func (e *Engine) run(ctx context.Context, s *config.Setting, mode string, stop bool,
	pick func(Step) func(context.Context, *config.Setting) error) error {
	var errs []error
	for _, st := range e.steps {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		if e.OnStart != nil {
			e.OnStart(st.Name)
		}
		start := time.Now()
		err := pick(st)(ctx, s)
		if e.OnResult != nil {
			e.OnResult(st.Name, err)
		}
		if err == nil {
			log.Debug().Str("step", st.Name).Str("mode", mode).Dur("took", time.Since(start)).Msg("reconcile: step done")
			continue
		}
		errs = append(errs, &StepError{Step: st.Name, Err: err})
		if st.Fatal && stop {
			log.Error().Err(err).Str("step", st.Name).Str("mode", mode).Msg("reconcile: fatal step failed; remaining steps skipped")
			errs = append(errs, fmt.Errorf("%w after %s", ErrAborted, st.Name))
			break
		}
		log.Error().Err(err).Str("step", st.Name).Str("mode", mode).Msg("reconcile: step failed; continuing")
	}
	return errors.Join(errs...)
}
