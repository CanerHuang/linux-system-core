// Package resetctl runs the [reset.<name>] actions: stop a set of units, wipe a
// set of targets, then either reboot or bring the stopped units back.
//
// Failure policy, which the gRPC layer turns into status codes:
//
//   - Stop phase: a unit that cannot be stopped, or is still running after the
//     stop, aborts the action with ErrStopFailed. Nothing has been deleted at
//     that point and nothing is rebooted or restarted — the caller fixes the
//     unit and retries (FailedPrecondition).
//   - Wipe phase: once every unit is confirmed down, deletion runs to the end
//     even when an entry fails, and the failures come back as ErrDeleteFailed
//     (Internal). The reboot still happens: the services are already down and
//     part of their data may be gone, so a reboot is the only way back to a
//     known state. With reboot = false the units are restarted for the same
//     reason.
package resetctl

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"

	"github.com/rs/zerolog/log"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

var (
	// ErrNotFound is a name with no [reset.<name>] block.
	ErrNotFound = errors.New("reset action is not declared")
	// ErrStopFailed is a unit that would not stop. Nothing was deleted.
	ErrStopFailed = errors.New("services could not be stopped")
	// ErrDeleteFailed is a target that could not be (fully) wiped. The rest of
	// the action — reboot or restart — still ran.
	ErrDeleteFailed = errors.New("targets could not be fully deleted")
)

// fileSiblings are removed along with a file target, so an sqlite database in
// WAL mode goes completely: deleting only the main file would leave a -wal
// that the next open replays into a fresh, empty database.
var fileSiblings = []string{"-wal", "-shm", "-journal"}

// Controller runs reset actions.
type Controller struct {
	actions map[string]config.ResetSpec
	sc      platform.Systemctl
	reboot  func()

	// running rejects a second action while one is in progress. Two resets
	// interleaving their stop and restart phases would leave services in
	// whichever state the slower one decided on.
	running sync.Mutex
}

// New builds a controller over the declared actions. reboot is called when an
// action asks for one; it must return immediately and do the delayed,
// request-independent reboot itself, so the RPC's reply gets out first
// (INV-19).
func New(p *config.Params, sc platform.Systemctl, reboot func()) *Controller {
	return &Controller{actions: p.Reset, sc: sc, reboot: reboot}
}

// Names lists the declared actions, sorted.
func (c *Controller) Names() []string {
	names := make([]string, 0, len(c.actions))
	for name := range c.actions {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Run executes one action. See the package comment for what each error means
// and what has or has not happened when it is returned.
func (c *Controller) Run(ctx context.Context, name string) error {
	spec, ok := c.actions[name]
	if !ok {
		return fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	if !c.running.TryLock() {
		return fmt.Errorf("reset %s: %w", name, config.ErrBusy)
	}
	defer c.running.Unlock()

	logger := log.With().Str("reset", name).Logger()
	logger.Warn().Strs("stop_services", spec.StopServices).Strs("targets", spec.Targets).
		Bool("reboot", spec.Reboot).Msg("reset starting")

	wasActive, err := c.stopAll(ctx, spec.StopServices)
	if err != nil {
		logger.Error().Err(err).Msg("reset aborted before deleting anything")
		return err
	}

	var errs []error
	for _, target := range spec.Targets {
		if err := wipe(target); err != nil {
			logger.Error().Err(err).Str("target", target).Msg("wipe failed")
			errs = append(errs, err)
		}
	}
	var deleteErr error
	if len(errs) > 0 {
		deleteErr = fmt.Errorf("%w: %w", ErrDeleteFailed, errors.Join(errs...))
	}

	if spec.Reboot {
		logger.Warn().Msg("reset done, rebooting")
		c.reboot()
		return deleteErr
	}

	// Only what was running goes back up: a unit the operator had stopped on
	// purpose stays stopped.
	var restartErrs []error
	for _, unit := range wasActive {
		if err := c.sc.Start(ctx, unit); err != nil {
			logger.Error().Err(err).Str("unit", unit).Msg("restart after reset failed")
			restartErrs = append(restartErrs, fmt.Errorf("restart %s: %w", unit, err))
		}
	}
	logger.Warn().Strs("restarted", wasActive).Msg("reset done")
	return errors.Join(deleteErr, errors.Join(restartErrs...))
}

// stopAll stops every unit and confirms it is down, returning the ones that
// were running beforehand. The states are all read before anything is
// stopped: stopping one unit can take a dependent one down with it, which
// would otherwise be recorded as "was not running" and never restarted.
func (c *Controller) stopAll(ctx context.Context, units []string) ([]string, error) {
	var wasActive []string
	for _, unit := range units {
		active, err := c.sc.IsActive(ctx, unit)
		if err != nil {
			return nil, fmt.Errorf("%w: read state of %s: %w", ErrStopFailed, unit, err)
		}
		if active {
			wasActive = append(wasActive, unit)
		}
	}
	for _, unit := range units {
		if err := c.stopOne(ctx, unit); err != nil {
			return nil, err
		}
	}
	return wasActive, nil
}

// stopOne stops a unit and confirms it went down.
//
// A unit that is not installed counts as stopped: a stop_services entry may
// name a unit that exists only on some machines, and a unit that is not there
// cannot be holding the files about to be deleted. Stopping an inactive unit
// is still worth the call, because it cancels a start job queued by socket or
// timer activation.
func (c *Controller) stopOne(ctx context.Context, unit string) error {
	if err := c.sc.Stop(ctx, unit); err != nil {
		if exists, xerr := c.sc.Exists(ctx, unit); xerr == nil && !exists {
			log.Warn().Str("unit", unit).Msg("unit is not installed, nothing to stop")
			return nil
		}
		return fmt.Errorf("%w: stop %s: %w", ErrStopFailed, unit, err)
	}
	state, err := c.sc.ActiveState(ctx, unit)
	if err != nil {
		return fmt.Errorf("%w: verify %s: %w", ErrStopFailed, unit, err)
	}
	// Only a unit that has fully come down counts. "deactivating" is still
	// running its stop logic and "activating" means something restarted it
	// (Restart=always, or another unit pulling it in) — either way it may
	// still have the files open.
	if state != "inactive" && state != "failed" {
		return fmt.Errorf("%w: %s is %s after stop", ErrStopFailed, unit, state)
	}
	return nil
}

// wipe clears one target. What happens depends on what the target is: a
// directory loses its contents but stays (keeping its owner and mode, which
// whatever recreates the contents expects), and a file goes along with its
// sqlite siblings. A target that does not exist has nothing to wipe.
//
// A target that is itself a symlink is refused. The load-time guard compares
// the literal path against the protected list, and a /data that points at /
// passes it; listing that "directory" and removing each entry would empty the
// root filesystem.
func wipe(target string) error {
	info, err := os.Lstat(target)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// The main file may be gone while a -wal from a crashed writer is
		// still there; that is still part of what this target names.
		return removeSiblings(target)
	case err != nil:
		return err
	case info.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%s is a symlink; refusing to wipe through it", target)
	case info.IsDir():
		return clearDir(target)
	default:
		return errors.Join(remove(target), removeSiblings(target))
	}
}

// clearDir removes every entry of dir and leaves dir itself.
//
// The directory is opened with O_NOFOLLOW so that one swapped for a symlink
// after the Lstat in wipe is refused rather than listed. Entries go through
// os.RemoveAll, which removes a symlink rather than what it points to.
// Every entry is attempted, so one undeletable file does not hide the rest.
func clearDir(dir string) error {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	names, err := f.Readdirnames(-1)
	f.Close()
	if err != nil {
		return fmt.Errorf("list %s: %w", dir, err)
	}
	var errs []error
	for _, name := range names {
		p := filepath.Join(dir, name)
		if err := os.RemoveAll(p); err != nil {
			errs = append(errs, fmt.Errorf("remove %s: %w", p, err))
		}
	}
	return errors.Join(errs...)
}

// removeSiblings removes target's -wal / -shm / -journal files. A sibling
// that is a directory is left alone and reported: no sqlite file has that
// shape, so it is something else that happens to share the name.
func removeSiblings(target string) error {
	var errs []error
	for _, suffix := range fileSiblings {
		p := target + suffix
		info, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if info.IsDir() {
			errs = append(errs, fmt.Errorf("%s is a directory, not removing it", p))
			continue
		}
		errs = append(errs, remove(p))
	}
	return errors.Join(errs...)
}

func remove(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
