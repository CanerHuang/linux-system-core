package config

import (
	"fmt"
	"sync/atomic"
)

// The daemon runs one configuration, so the package keeps a process-wide Store
// and exposes it through these helpers. Load must be called once, from main,
// before anything else touches config.
//
// The accessors are GetParams / GetSetting rather than Params / Setting only
// because Go will not let a function share a name with a type in the same
// package, and the types are what appear in signatures everywhere else.
var std atomic.Pointer[Store]

// Load reads and validates both files and installs them as the process
// configuration. Every problem surfaces here, so later calls never fail for
// configuration reasons.
func Load(paramsPath, settingPath string) error {
	s, err := New(paramsPath, settingPath)
	if err != nil {
		return err
	}
	std.Store(s)
	return nil
}

// Std returns the process Store, or nil before Load.
func Std() *Store { return std.Load() }

func mustStd() *Store {
	s := std.Load()
	if s == nil {
		panic("config: Load has not been called")
	}
	return s
}

// GetParams returns the read-only configuration.
func GetParams() *Params { return mustStd().Params() }

// GetSetting returns the current immutable snapshot. Do not modify it.
func GetSetting() *Setting { return mustStd().Setting() }

// SettingPath is where the writable file lives.
func SettingPath() string { return mustStd().SettingPath() }

// Update applies a change to the setting: mutate a clone, validate it, apply it
// to the host, persist it, publish it. See Store.Update for the failure
// semantics.
func Update(mutate func(*Setting) error, apply func(*Setting) error) error {
	return mustStd().Update(mutate, apply)
}

// ResetToDefault replaces the setting with the [default_setting] seed.
func ResetToDefault(apply func(*Setting) error) error {
	return mustStd().ResetToDefault(apply)
}

// Export returns the setting file as it is on disk.
func Export() ([]byte, error) { return mustStd().Export() }

// Validate parses and validates a payload without writing or applying it.
func Validate(raw []byte) error { return mustStd().Validate(raw) }

// Import replaces the whole setting with the given payload.
func Import(raw []byte, apply func(*Setting) error) error { return mustStd().Import(raw, apply) }

// ---- params lookups ----

// Service returns one service declaration.
func Service(name string) (ServiceSpec, bool) {
	spec, ok := mustStd().Params().Service[name]
	return spec, ok
}

// ServiceNames lists services in declaration order, which is the order the
// reconcile engine converges them in.
func ServiceNames() []string { return mustStd().Params().ServiceNames() }

// Physical returns one alternative-name declaration.
func Physical(name string) (PhysicalSpec, bool) {
	spec, ok := mustStd().Params().Network.Physical[name]
	return spec, ok
}

// FirewallInput returns one input rule declaration.
func FirewallInput(name string) (InputSpec, bool) {
	spec, ok := mustStd().Params().Firewall.Input[name]
	return spec, ok
}

// InputNames lists firewall input rules in declaration order, which is the
// order they are emitted into the chain.
func InputNames() []string { return mustStd().Params().InputNames() }

// ResetAction returns one reset action declaration.
func ResetAction(name string) (ResetSpec, bool) {
	spec, ok := mustStd().Params().Reset[name]
	return spec, ok
}

// ---- vars ----

// ServiceVars returns a copy of one service's current var values, ready to feed
// a template.
func ServiceVars(name string) (map[string]any, error) {
	if _, ok := mustStd().Params().Service[name]; !ok {
		return nil, fmt.Errorf("service %q is not declared", name)
	}
	return mustStd().Setting().ServiceVars(name), nil
}

// ValidateVars checks a candidate vars map against the service's declared
// types without touching any state, so a handler can reject a bad payload
// before anything is written or restarted.
func ValidateVars(service string, enabled bool, vars map[string]any) error {
	return mustStd().Params().ValidateVars(service, enabled, vars)
}
