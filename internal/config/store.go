package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"

	"github.com/pelletier/go-toml/v2"

	"systemcore/internal/platform"
)

const settingFileMode = 0o644

// ErrBusy is returned when a change is already in progress. Changes are
// serialized globally, and a second one is rejected immediately rather than
// queued: an operator waiting on a spinner has no idea why, while an explicit
// "someone else is changing things" is actionable.
//
// The server layer maps this to gRPC Aborted, whose meaning is exactly
// "concurrency conflict, retry at a higher level".
var ErrBusy = errors.New("another change is already in progress")

// ErrInvalid marks a change or payload refused because it does not parse or
// does not validate — the caller's mistake, which the server layer maps to
// InvalidArgument. Everything else Update can return is the host's or the
// filesystem's problem. The message is unchanged by the marking.
var ErrInvalid = errors.New("invalid setting")

type invalidError struct{ err error }

func (e invalidError) Error() string   { return e.err.Error() }
func (e invalidError) Unwrap() []error { return []error{ErrInvalid, e.err} }

func invalid(err error) error { return invalidError{err} }

// Store owns one pair of config files.
//
// The global helpers below wrap a package-level Store, which is what the rest
// of the daemon uses. The type stays exported so tests can build their own and
// run in parallel without fighting over global state.
type Store struct {
	// mu serializes writers. Readers never take it: the current Setting is
	// swapped atomically, so a reader either sees the old snapshot or the new
	// one, never a half-applied change.
	mu sync.Mutex

	params      *Params
	setting     atomic.Pointer[Setting]
	settingPath string

	// backfilled names the services New added to the setting file, and
	// backfillErr why writing them back failed. Neither stops the load; the
	// daemon logs them.
	backfilled  []string
	backfillErr error
}

// New loads both files, validates them, and seeds the setting file from
// [default_setting] when it does not exist yet.
func New(paramsPath, settingPath string) (*Store, error) {
	params, err := loadParams(paramsPath)
	if err != nil {
		return nil, err
	}
	s := &Store{params: params, settingPath: settingPath}

	setting, err := s.loadOrSeedSetting()
	if err != nil {
		return nil, err
	}
	s.setting.Store(setting)
	return s, nil
}

func loadParams(path string) (*Params, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read params %q: %w", path, err)
	}
	p := &Params{}
	var ps problems
	complete, err := decodeStrict(raw, p)
	ps.add(within(fmt.Sprintf("parse params %q", path), err))
	if !complete {
		return nil, ps.err()
	}
	if p.Paths.StateDir == "" {
		p.Paths.StateDir = DefaultStateDir
	}
	// Recover declaration order before validating: the firewall validator
	// reports duplicate ports in file order, which is what an operator sees.
	p.serviceOrder = declarationOrder(raw, serviceHeaderRE, p.Service)
	p.inputOrder = declarationOrder(raw, inputHeaderRE, p.Firewall.Input)
	p.diskOrder = declarationOrder(raw, diskHeaderRE, p.Monitor.Disk)
	p.takeoverOrder = declarationOrder(raw, takeoverHeaderRE, p.Network.Takeover)

	ps.add(within(fmt.Sprintf("params %q", path), p.Validate()))
	if err := ps.err(); err != nil {
		return nil, err
	}
	return p, nil
}

func (s *Store) loadOrSeedSetting() (*Setting, error) {
	setting, missing, added, err := readSetting(s.params, s.settingPath)
	if err != nil {
		return nil, err
	}
	if missing {
		return s.seedFromDefault()
	}
	if len(added) > 0 {
		s.backfilled = added
		s.backfillErr = s.persist(setting)
	}
	return setting, nil
}

// readSetting loads and validates the setting file at path, with the
// services backfillServices adds, in memory only. missing reports that there
// is no file, and then setting is nil: New seeds one from [default_setting].
func readSetting(p *Params, path string) (setting *Setting, missing bool, added []string, err error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, true, nil, nil
	}
	if err != nil {
		return nil, false, nil, fmt.Errorf("read setting %q: %w", path, err)
	}
	setting = &Setting{}
	var ps problems
	complete, err := decodeStrict(raw, setting)
	ps.add(within(fmt.Sprintf("parse setting %q", path), err))
	if !complete {
		return nil, false, nil, ps.err()
	}
	added = p.backfillServices(setting)
	ps.add(within(fmt.Sprintf("setting %q", path), setting.Validate(p)))
	if err := ps.err(); err != nil {
		return nil, false, nil, err
	}
	return setting, false, added, nil
}

// Inspection is both files as New would load them, read without New's
// writes.
type Inspection struct {
	Params *Params
	// Setting is the setting the daemon would start with: the file's, with
	// Backfill's services in it, or [default_setting] when SettingMissing.
	Setting *Setting
	// SettingMissing: there is no setting file, and New would write one
	// from [default_setting].
	SettingMissing bool
	// Backfill names the services New would copy into the setting file
	// from [default_setting].
	Backfill []string
}

// Inspect loads and validates both files as New does, and writes nothing:
// no seed, no backfill. When the params file loads and the setting does not,
// it returns both the inspection, Setting nil, and the setting's problems,
// so whatever only needs the params can still be checked.
func Inspect(paramsPath, settingPath string) (*Inspection, error) {
	p, err := loadParams(paramsPath)
	if err != nil {
		return nil, err
	}
	in := &Inspection{Params: p}
	setting, missing, added, err := readSetting(p, settingPath)
	if err != nil {
		return in, err
	}
	if missing {
		setting = p.DefaultSetting.Clone()
	}
	in.Setting, in.SettingMissing, in.Backfill = setting, missing, added
	return in, nil
}

// LoadParams loads and validates the params file alone.
func LoadParams(path string) (*Params, error) { return loadParams(path) }

// Backfilled reports which services New copied into the setting from
// [default_setting], and the error from writing them back, if any. The
// in-memory setting has them either way; a failed write only means the next
// start backfills again.
func (s *Store) Backfilled() ([]string, error) { return s.backfilled, s.backfillErr }

// backfillServices gives every control = true service a setting block when
// the setting has none, copied from [default_setting] (INV-05).
//
// Without it, a service added to the params file after a box was deployed
// would have no desired state at all: never started, never configured, and
// ServiceStart would be its only way in. Absence is read off the decoded map,
// which — unlike a decoded bool — can tell "not there" from "false".
//
// control = false services are not backfilled: they are watched, not
// managed, and a seed block would start managing them behind the operator's
// back.
func (p *Params) backfillServices(s *Setting) []string {
	var added []string
	for _, name := range p.ServiceNames() {
		if !p.Service[name].Control {
			continue
		}
		if _, ok := s.Service[name]; ok {
			continue
		}
		seed, ok := p.DefaultSetting.Service[name]
		if !ok {
			continue
		}
		if s.Service == nil {
			s.Service = map[string]SettingService{}
		}
		s.Service[name] = SettingService{Enabled: seed.Enabled, Vars: cloneVars(seed.Vars)}
		added = append(added, name)
	}
	return added
}

// seedFromDefault materialises [default_setting] onto disk. Params.Validate
// already proved the seed is valid, so a failure here is a filesystem problem.
func (s *Store) seedFromDefault() (*Setting, error) {
	seed := s.params.DefaultSetting.Clone()
	if err := s.persist(seed); err != nil {
		return nil, fmt.Errorf("seed setting from [default_setting]: %w", err)
	}
	return seed, nil
}

// decodeStrict rejects keys the struct does not know. A misspelled key is
// otherwise accepted and silently ignored, which turns a typo into a setting
// that quietly never takes effect. Its errors say where (tomlProblems). A
// document nested too deep is refused without decoding it.
//
// complete reports whether out holds everything else in raw, so that it is
// worth validating too: a key the struct does not know is skipped and the
// rest decoded, while a syntax error or a value of the wrong type stops the
// decode where it is.
func decodeStrict(raw []byte, out any) (complete bool, err error) {
	if err := platform.CheckTOMLDepth(raw); err != nil {
		return false, err
	}
	dec := toml.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	err = dec.Decode(out)
	var missing *toml.StrictMissingError
	return err == nil || errors.As(err, &missing), tomlProblems(err)
}

// Params returns the read-only configuration. It never changes after New, so
// the pointer is safe to hold.
func (s *Store) Params() *Params { return s.params }

// Setting returns the current snapshot. Treat it as immutable — it is shared
// with every other reader. Changes go through Update.
func (s *Store) Setting() *Setting { return s.setting.Load() }

// SettingPath is where the writable file lives.
func (s *Store) SettingPath() string { return s.settingPath }

// Update is the only way the setting changes.
//
//	clone → mutate → validate → apply → persist → publish
//
// Because mutate works on a clone, any failure simply discards it: there is no
// rollback path that could be written wrong, and no window where readers can
// see a rejected change.
//
// apply runs before persist so that a subsystem refusing the change leaves the
// file untouched and memory consistent with disk. The reverse failure —
// persist failing after apply succeeded — leaves the host ahead of the file;
// that is reported to the caller, which should log it, because the next
// startup will converge the host back to the older on-disk values.
//
// apply may be nil for changes with no host-side effect.
func (s *Store) Update(mutate func(*Setting) error, apply func(*Setting) error) error {
	if !s.mu.TryLock() {
		return ErrBusy
	}
	defer s.mu.Unlock()

	next := s.setting.Load().Clone()
	if err := mutate(next); err != nil {
		return err
	}
	if err := next.Validate(s.params); err != nil {
		return invalid(within("validate", err))
	}
	if apply != nil {
		if err := apply(next); err != nil {
			return fmt.Errorf("apply: %w", err)
		}
	}
	if err := s.persist(next); err != nil {
		return fmt.Errorf("persist: %w", err)
	}
	s.setting.Store(next)
	return nil
}

// Hold runs fn on the current setting with the writer lock held, so no
// Update or Import can publish a new setting while fn works from this one.
//
// It is for converges the daemon starts on its own, such as putting back the
// routes of a link that came back up. Without the lock, one could read the
// snapshot just before a change is applied and finish just after it, undoing
// that change on the host while the file says otherwise.
//
// Hold waits rather than returning ErrBusy: nobody is waiting on a spinner,
// and skipping the converge would leave the host off its setting. While fn
// runs, Update and Import return ErrBusy as they do for each other.
func (s *Store) Hold(fn func(*Setting) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fn(s.setting.Load())
}

// ResetToDefault replaces the whole setting with the [default_setting] seed.
func (s *Store) ResetToDefault(apply func(*Setting) error) error {
	return s.Update(func(cur *Setting) error {
		*cur = *s.params.DefaultSetting.Clone()
		return nil
	}, apply)
}

// Export returns the setting file exactly as it is on disk. Reading the file
// rather than re-encoding the snapshot means an exported backup keeps whatever
// formatting and comments the file carries.
func (s *Store) Export() ([]byte, error) {
	data, err := os.ReadFile(s.settingPath)
	if err != nil {
		return nil, fmt.Errorf("read setting for export: %w", err)
	}
	return data, nil
}

// Validate parses and validates a payload without writing or applying
// anything, so a caller can dry-run an import.
func (s *Store) Validate(raw []byte) error {
	_, err := s.parse(raw)
	return err
}

// Import replaces the entire setting file.
//
// The caller's exact bytes are what gets written, so a restored backup is
// byte-identical to the one that was taken.
func (s *Store) Import(raw []byte, apply func(*Setting) error) error {
	setting, err := s.parse(raw)
	if err != nil {
		return err
	}

	if !s.mu.TryLock() {
		return ErrBusy
	}
	defer s.mu.Unlock()

	if apply != nil {
		if err := apply(setting); err != nil {
			return fmt.Errorf("apply: %w", err)
		}
	}
	if err := platform.AtomicWrite(s.settingPath, raw, settingFileMode); err != nil {
		return fmt.Errorf("persist: %w", err)
	}
	s.setting.Store(setting)
	return nil
}

func (s *Store) parse(raw []byte) (*Setting, error) {
	if len(raw) == 0 {
		return nil, invalid(fmt.Errorf("payload is empty"))
	}
	setting := &Setting{}
	var ps problems
	complete, err := decodeStrict(raw, setting)
	ps.add(within("parse", err))
	if !complete {
		return nil, invalid(ps.err())
	}
	// An imported backup older than a service gets the same backfill as a
	// file loaded at startup, in memory only: the file keeps the caller's
	// exact bytes.
	s.params.backfillServices(setting)
	ps.add(within("validate", setting.Validate(s.params)))
	if err := ps.err(); err != nil {
		return nil, invalid(err)
	}
	return setting, nil
}

func (s *Store) persist(setting *Setting) error {
	data, err := setting.Encode()
	if err != nil {
		return err
	}
	return platform.AtomicWrite(s.settingPath, data, settingFileMode)
}
