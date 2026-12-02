package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/pelletier/go-toml/v2"
)

// TakeoverFile is the record's name in [paths] state_dir.
const TakeoverFile = "takeover.toml"

// What the takeover did to a unit.
const (
	// UnitMasked: the unit was not masked, and the takeover masked it.
	UnitMasked = "mask"
	// UnitDisabledByTakeover: the unit was enabled, and the takeover
	// disabled it.
	UnitDisabledByTakeover = "disable"
)

// TakeoverRecord is what the takeover changed on this host for the network
// to be systemCore's, so that systemcore -release can give it back. Only
// what it changed is in it: a unit it found already masked or disabled is
// not.
type TakeoverRecord struct {
	// Unit is, by unit name, what the takeover did to the unit.
	Unit map[string]UnitChange `toml:"unit"`
	// ResolvConf is there when the takeover replaced a symlink at
	// [paths] resolv_conf with a regular file.
	ResolvConf *ResolvConfChange `toml:"resolv_conf,omitempty"`
}

// UnitChange is what the takeover did to one unit, and when.
type UnitChange struct {
	Action string    `toml:"action"`
	At     time.Time `toml:"at"`
}

// ResolvConfChange is the symlink the takeover replaced.
type ResolvConfChange struct {
	Path string `toml:"path"`
	// Target is what the symlink pointed at, as readlink gave it.
	Target string    `toml:"target"`
	At     time.Time `toml:"at"`
}

// TakeoverLog keeps the record in <state_dir>/takeover.toml. Every change is
// recorded before it is made, so a record never lacks one that was made; the
// first one recorded for a unit stays, since that is the state to give back.
// A nil TakeoverLog records nothing.
type TakeoverLog struct {
	path string
	now  func() time.Time
	mu   sync.Mutex
}

func NewTakeoverLog(stateDir string) *TakeoverLog {
	return &TakeoverLog{path: filepath.Join(stateDir, TakeoverFile), now: time.Now}
}

// Path is where the record is.
func (l *TakeoverLog) Path() string { return l.path }

// Unit records that the takeover is about to do action to unit, unless the
// record has the unit already.
func (l *TakeoverLog) Unit(unit, action string) error {
	if l == nil {
		return nil
	}
	return l.update(func(r *TakeoverRecord) bool {
		if _, ok := r.Unit[unit]; ok {
			return false
		}
		r.Unit[unit] = UnitChange{Action: action, At: l.now().UTC().Truncate(time.Second)}
		return true
	})
}

// ResolvConf records that the takeover is about to replace the symlink at
// path, which points at target, unless the record has one already.
func (l *TakeoverLog) ResolvConf(path, target string) error {
	if l == nil {
		return nil
	}
	return l.update(func(r *TakeoverRecord) bool {
		if r.ResolvConf != nil {
			return false
		}
		r.ResolvConf = &ResolvConfChange{Path: path, Target: target, At: l.now().UTC().Truncate(time.Second)}
		return true
	})
}

// Load reads the record. With none, it returns nil and no error.
func (l *TakeoverLog) Load() (*TakeoverRecord, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, err := l.load()
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return r, err
}

// Remove deletes the record; one that is not there is not an error.
func (l *TakeoverLog) Remove() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := os.Remove(l.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

const takeoverHeader = `# systemcore keeps here what its network takeover changed on this host,
# for "systemcore -release" to give back. -release removes this file.

`

func (l *TakeoverLog) load() (*TakeoverRecord, error) {
	raw, err := os.ReadFile(l.path)
	if err != nil {
		return nil, err
	}
	if err := CheckTOMLDepth(raw); err != nil {
		return nil, fmt.Errorf("%s: %w", l.path, err)
	}
	r := &TakeoverRecord{}
	if err := toml.Unmarshal(raw, r); err != nil {
		return nil, fmt.Errorf("%s: %w", l.path, err)
	}
	if r.Unit == nil {
		r.Unit = map[string]UnitChange{}
	}
	return r, nil
}

func (l *TakeoverLog) update(change func(*TakeoverRecord) bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, err := l.load()
	if errors.Is(err, os.ErrNotExist) {
		r, err = &TakeoverRecord{Unit: map[string]UnitChange{}}, nil
	}
	if err != nil {
		return fmt.Errorf("read the takeover record: %w", err)
	}
	if !change(r) {
		return nil
	}
	body, err := toml.Marshal(r)
	if err != nil {
		return fmt.Errorf("encode the takeover record: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0o755); err != nil {
		return fmt.Errorf("make the state directory: %w", err)
	}
	if err := AtomicWrite(l.path, append([]byte(takeoverHeader), body...), 0o644); err != nil {
		return fmt.Errorf("write the takeover record: %w", err)
	}
	return nil
}

// Release collects what systemcore -release did and found, a line each, and
// which of the record's units it has been through.
type Release struct {
	// Record is the takeover record; nil when there is none.
	Record *TakeoverRecord
	lines  []string
	failed bool
	seen   map[string]bool
}

func NewRelease(r *TakeoverRecord) *Release { return &Release{Record: r, seen: map[string]bool{}} }

// Add is one line of what was done or found.
func (r *Release) Add(format string, args ...any) {
	r.lines = append(r.lines, fmt.Sprintf(format, args...))
}

// Fail is one line on what could not be done; the record then stays, for
// another -release to finish.
func (r *Release) Fail(format string, args ...any) {
	r.failed = true
	r.Add("failed "+format, args...)
}

func (r *Release) Lines() []string { return r.lines }
func (r *Release) Failed() bool    { return r.failed }

// Change returns what the record has for unit, and marks the unit as dealt
// with.
func (r *Release) Change(unit string) (UnitChange, bool) {
	r.seen[unit] = true
	if r.Record == nil {
		return UnitChange{}, false
	}
	ch, ok := r.Record.Unit[unit]
	return ch, ok
}

// Recorded returns the record's units, sorted.
func (r *Release) Recorded() []string {
	if r.Record == nil {
		return nil
	}
	return slices.Sorted(mapKeys(r.Record.Unit))
}

// Unseen returns the record's units Change has not been asked about, sorted.
func (r *Release) Unseen() []string {
	var out []string
	for _, unit := range r.Recorded() {
		if !r.seen[unit] {
			out = append(out, unit)
		}
	}
	return out
}

// ReleaseUnit gives back what the takeover did to unit, as ch has it, if the
// unit is still the way the takeover left it. It does not start or stop
// anything: a unit enabled again starts at the next boot.
func ReleaseUnit(ctx context.Context, sc Systemctl, unit string, ch UnitChange, r *Release) {
	at := ch.At.UTC().Format(time.RFC3339)
	state, err := sc.LoadState(ctx, unit)
	if err != nil {
		r.Fail("%s: %v", unit, err)
		return
	}
	switch ch.Action {
	case UnitMasked:
		if state != "masked" {
			r.Add("left %s: systemcore masked it at %s, and it is not masked now", unit, at)
			return
		}
		if err := sc.Unmask(ctx, unit); err != nil {
			r.Fail("unmask %s: %v", unit, err)
			return
		}
		r.Add("unmasked %s: systemcore masked it at %s", unit, at)
	case UnitDisabledByTakeover:
		switch state {
		case "not-found":
			r.Add("left %s: systemcore disabled it at %s, and it is not installed now", unit, at)
			return
		case "masked":
			r.Add("left %s: systemcore disabled it at %s, and it is masked now; unmask and enable it if it is to run at boot", unit, at)
			return
		}
		enabled, err := sc.IsEnabled(ctx, unit)
		if err != nil {
			r.Fail("%s: %v", unit, err)
			return
		}
		if enabled != UnitDisabled {
			r.Add("left %s: systemcore disabled it at %s, and it is %s now", unit, at, enabled)
			return
		}
		if err := sc.Enable(ctx, unit); err != nil {
			r.Fail("enable %s: %v", unit, err)
			return
		}
		r.Add("enabled %s: systemcore disabled it at %s; it starts at the next boot", unit, at)
	default:
		r.Fail("%s: the record says %q, which is neither mask nor disable", unit, ch.Action)
	}
}

// MaskedUnits lists the unit files matching pattern that are masked, such
// as the masked instances of a template ("ifup@*.service").
func (s Systemctl) MaskedUnits(ctx context.Context, pattern string) ([]string, error) {
	out, err := s.Run.Run(ctx, nil, s.Path, "list-unit-files", "--no-legend", "--state=masked", pattern)
	// list-unit-files exits 1 when nothing matches.
	if err != nil && !(ExitCode(err) == 1 && len(bytes.TrimSpace(out)) == 0) {
		return nil, err
	}
	var units []string
	for line := range bytes.Lines(out) {
		if fields := bytes.Fields(line); len(fields) > 0 {
			units = append(units, string(fields[0]))
		}
	}
	return units, nil
}

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}
