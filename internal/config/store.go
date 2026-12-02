package config

import (
	"bytes"
	"context"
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

	// parsing is held while a payload of Validate or Import is decoded and
	// checked, so that only one is at a time: a large one keeps the CPU busy
	// for seconds, and each more at once would keep one more busy.
	parsing chan struct{}

	// backfilled names the services New added to the setting file,
	// filledMACs the bridges it gave a mac, seeded whether it wrote the file
	// from [default_setting], and backfillErr why writing them back failed.
	// None of them stops the load; the daemon logs them.
	backfilled  []string
	filledMACs  []string
	seeded      bool
	backfillErr error
}

// New loads both files, validates them, and seeds the setting file from
// [default_setting] when it does not exist yet.
func New(paramsPath, settingPath string) (*Store, error) {
	params, err := loadParams(paramsPath)
	if err != nil {
		return nil, err
	}
	s := &Store{params: params, settingPath: settingPath, parsing: make(chan struct{}, 1)}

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
	r, err := readSetting(s.params, s.settingPath)
	if err != nil {
		return nil, err
	}
	if r.missing {
		return s.seedFromDefault()
	}
	if len(r.services) > 0 || len(r.macs) > 0 {
		s.backfilled, s.filledMACs = r.services, r.macs
		s.backfillErr = s.persist(r.setting)
	}
	return r.setting, nil
}

// readResult is a setting file as readSetting found it.
type readResult struct {
	setting *Setting
	// missing reports that there is no file, and then setting is nil: New
	// seeds one from [default_setting].
	missing bool
	// services are the ones backfillServices added, macs the bridges that
	// got a random mac.
	services, macs []string
}

// readSetting loads and validates the setting file at path, with the
// services backfillServices adds and a mac for every bridge that lacks one,
// in memory only.
func readSetting(p *Params, path string) (readResult, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return readResult{missing: true}, nil
	}
	if err != nil {
		return readResult{}, fmt.Errorf("read setting %q: %w", path, err)
	}
	setting := &Setting{}
	var ps problems
	complete, err := decodeStrict(raw, setting)
	ps.add(within(fmt.Sprintf("parse setting %q", path), err))
	if !complete {
		return readResult{}, ps.err()
	}
	r := readResult{setting: setting, services: p.backfillServices(setting)}
	// The macs the file has are checked as written; the ones given here
	// cannot clash with them.
	ps.add(within(fmt.Sprintf("setting %q", path), setting.Validate(p)))
	if err := ps.err(); err != nil {
		return readResult{}, err
	}
	r.macs = setting.fillMACs()
	return r, nil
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
	// MACs names the bridges New would give a random mac and write it to
	// the setting file: the ones without, or with SettingMissing every
	// bridge of the seed.
	MACs []string
	// BackfillErr is why what New would fill in could not be written to the
	// setting file — it would be too large — which New logs and starts all
	// the same.
	BackfillErr error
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
	r, err := readSetting(p, settingPath)
	if err != nil {
		return in, err
	}
	if r.missing {
		r.setting = p.DefaultSetting.Clone()
		r.macs = r.setting.fillMACs()
		// New could not write this seed and would not start.
		if _, err := encodeChecked(r.setting); err != nil {
			return in, fmt.Errorf("seed setting from [default_setting]: %w", err)
		}
	} else if len(r.services) > 0 || len(r.macs) > 0 {
		_, in.BackfillErr = encodeChecked(r.setting)
	}
	in.Setting, in.SettingMissing, in.Backfill, in.MACs = r.setting, r.missing, r.services, r.macs
	return in, nil
}

// LoadParams loads and validates the params file alone.
func LoadParams(path string) (*Params, error) { return loadParams(path) }

// Backfilled reports which services New copied into the setting from
// [default_setting], and the error from writing them back, if any. The
// in-memory setting has them either way; a failed write only means the next
// start backfills again.
func (s *Store) Backfilled() ([]string, error) { return s.backfilled, s.backfillErr }

// FilledMACs reports which bridges New gave a random mac, and whether that
// was because it wrote the setting file from [default_setting] rather than
// because the file lacked them. A failed write is Backfilled's error; the
// next start then gives them other ones.
func (s *Store) FilledMACs() (bridges []string, seeded bool) { return s.filledMACs, s.seeded }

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
//
// Each bridge of the seed gets a random mac on the way: the params file is the
// same on every box, and this is where a box's bridges get their own.
func (s *Store) seedFromDefault() (*Setting, error) {
	seed := s.params.DefaultSetting.Clone()
	s.filledMACs, s.seeded = seed.fillMACs(), true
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
	if err := platform.CheckTOML(raw); err != nil {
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
//
// A bridge the change leaves without a mac — a new one, or one that was a
// VLAN — gets a random one.
func (s *Store) Update(mutate func(*Setting) error, apply func(*Setting) error) error {
	if !s.mu.TryLock() {
		return ErrBusy
	}
	defer s.mu.Unlock()

	next := s.setting.Load().Clone()
	if err := mutate(next); err != nil {
		return err
	}
	next.fillMACs()
	if err := next.Validate(s.params); err != nil {
		return invalid(within("validate", err))
	}
	// What would be written is checked before anything is applied, so the
	// file a change leaves can always be read back.
	data, err := encodeChecked(next)
	if err != nil {
		return err
	}
	if apply != nil {
		if err := apply(next); err != nil {
			return fmt.Errorf("apply: %w", err)
		}
	}
	if err := platform.AtomicWrite(s.settingPath, data, settingFileMode); err != nil {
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
// A bridge of the seed that the setting has too keeps the mac it has; the
// others get a random one.
func (s *Store) ResetToDefault(apply func(*Setting) error) error {
	return s.Update(func(cur *Setting) error {
		seed := s.params.DefaultSetting.Clone()
		seed.takeMACs(cur)
		*cur = *seed
		return nil
	}, apply)
}

// RenewMACs gives every bridge of the setting a new random mac, whatever it
// had, and writes the setting file. It is for a setting that has come to
// another machine. It returns the bridges, sorted.
func (s *Store) RenewMACs() ([]string, error) {
	var renewed []string
	err := s.Update(func(cur *Setting) error {
		for _, name := range cur.bridges() {
			ifc := cur.Network.Interface[name]
			ifc.MAC = ""
			cur.Network.Interface[name] = ifc
		}
		renewed = cur.MissingMACs()
		return nil
	}, nil)
	if err != nil {
		return nil, err
	}
	return renewed, nil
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
// anything, so a caller can dry-run an import. It checks what Import does
// and gives no bridge a mac.
func (s *Store) Validate(raw []byte) error { return s.ValidateContext(context.Background(), raw) }

// ValidateContext is Validate for a caller that may go away while its payload
// waits for its turn to be parsed (see parse); then it returns ctx's error.
func (s *Store) ValidateContext(ctx context.Context, raw []byte) error {
	_, err := s.parse(ctx, raw)
	return err
}

// Import replaces the entire setting file.
//
// The macs of the payload's bridges are not taken: a bridge the setting has
// by that name keeps its mac, and any other gets a random one, so a backup
// from another box does not bring that box's addresses. A payload without a
// bridge is written as the caller's exact bytes, so a restored backup is
// byte-identical to the one that was taken; one with a bridge is written as
// encoded here, with this box's macs.
//
// The payload is parsed before the writer lock is taken: a large one can take
// a while, and other changes and the daemon's own converges (Hold) are not
// held up by it, while a payload that does not parse is refused as invalid
// whatever else is going on.
func (s *Store) Import(raw []byte, apply func(*Setting) error) error {
	return s.ImportContext(context.Background(), raw, apply)
}

// ImportContext is Import for a caller that may go away while its payload
// waits for its turn to be parsed (see parse); then it returns ctx's error
// and nothing is done. Once the payload is parsed ctx is not looked at again:
// apply gets to finish.
func (s *Store) ImportContext(ctx context.Context, raw []byte, apply func(*Setting) error) error {
	setting, err := s.parse(ctx, raw)
	if err != nil {
		return err
	}

	if !s.mu.TryLock() {
		return ErrBusy
	}
	defer s.mu.Unlock()

	// The macs taken come from the setting in force, which is valid, and the
	// ones given avoid them, so the setting needs no second validation.
	setting.takeMACs(s.setting.Load())
	setting.fillMACs()

	data := raw
	if len(setting.bridges()) > 0 {
		// Checked before anything is applied, as for Update.
		if data, err = encodeChecked(setting); err != nil {
			return err
		}
	}
	if apply != nil {
		if err := apply(setting); err != nil {
			return fmt.Errorf("apply: %w", err)
		}
	}
	if err := platform.AtomicWrite(s.settingPath, data, settingFileMode); err != nil {
		return fmt.Errorf("persist: %w", err)
	}
	s.setting.Store(setting)
	return nil
}

// parse decodes and validates a payload for Validate and Import. The macs
// its bridges carry are checked on their own and then dropped, since they are
// not taken, so two of them being the same is not a problem; the setting it
// returns has bridges without a mac.
//
// One payload is parsed at a time; the others wait their turn, and one whose
// caller goes away while it waits is not parsed. A payload too deep or too
// wide (platform.CheckTOML) is refused before it waits: that check is quick.
func (s *Store) parse(ctx context.Context, raw []byte) (*Setting, error) {
	if len(raw) == 0 {
		return nil, invalid(fmt.Errorf("payload is empty"))
	}
	if err := platform.CheckTOML(raw); err != nil {
		return nil, invalid(within("parse", err))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case s.parsing <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-s.parsing }()
	setting := &Setting{}
	var ps problems
	complete, err := decodeStrict(raw, setting)
	ps.add(within("parse", err))
	if !complete {
		return nil, invalid(ps.err())
	}
	// An imported backup older than a service gets the same backfill as a
	// file loaded at startup.
	s.params.backfillServices(setting)
	ps.add(within("validate", setting.checkGivenMACs()))
	setting.clearMACs()
	ps.add(within("validate", setting.Validate(s.params)))
	if err := ps.err(); err != nil {
		return nil, invalid(err)
	}
	return setting, nil
}

// persist writes setting to the file, unless it is too large to read back.
func (s *Store) persist(setting *Setting) error {
	data, err := encodeChecked(setting)
	if err != nil {
		return err
	}
	return platform.AtomicWrite(s.settingPath, data, settingFileMode)
}

// encodeChecked encodes setting as the file would have it, and refuses it,
// as invalid, when a load could not read it back: more keys, tables and array
// values than platform.MaxTOMLItems.
func encodeChecked(setting *Setting) ([]byte, error) {
	data, err := setting.Encode()
	if err != nil {
		return nil, err
	}
	if err := platform.CheckTOML(data); err != nil {
		return nil, invalid(fmt.Errorf("the setting would be too large to write: %w", err))
	}
	return data, nil
}
