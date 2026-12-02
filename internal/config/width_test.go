package config_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

// addresses is n distinct /32 addresses.
func addresses(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("10.%d.%d.%d/32", i>>16, i>>8&0xff, i&0xff)
	}
	return out
}

// items is how many keys, tables and array values s has as written.
func items(t *testing.T, s *config.Setting) int {
	t.Helper()
	raw, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	// Each item is one: count by adding single keys until CheckTOML refuses.
	lo, hi := 0, platform.MaxTOMLItems+1
	for lo < hi {
		mid := (lo + hi) / 2
		var extra strings.Builder
		for i := range mid {
			fmt.Fprintf(&extra, "z%d = 1\n", i)
		}
		if platform.CheckTOML(append(append([]byte(nil), raw...), extra.String()...)) == nil {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return platform.MaxTOMLItems - (lo - 1)
}

// TestChangeTooLargeToWrite: a change whose setting would be too wide to read
// back is refused as invalid before it is applied; one that fits goes in.
func TestChangeTooLargeToWrite(t *testing.T) {
	store, paramsPath, settingPath := newStore(t)
	before, _ := os.ReadFile(settingPath)
	base := items(t, store.Setting())
	grow := func(n int) func(s *config.Setting) error {
		return func(s *config.Setting) error {
			mgmt := s.Network.Interface["mgmt"]
			mgmt.IPs = append(mgmt.IPs, addresses(n)...)
			s.Network.Interface["mgmt"] = mgmt
			return nil
		}
	}
	applied := false
	apply := func(*config.Setting) error { applied = true; return nil }
	err := store.Update(grow(platform.MaxTOMLItems-base+1), apply)
	if !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), "the setting would be too large to write: line") ||
		!strings.Contains(err.Error(), "more than 20000 keys, tables and array values") {
		t.Errorf("one too many: %v", err)
	}
	if after, _ := os.ReadFile(settingPath); applied || string(after) != string(before) {
		t.Errorf("applied %v, file changed %v", applied, string(after) != string(before))
	}
	if err := store.Update(grow(platform.MaxTOMLItems-base), apply); err != nil || !applied {
		t.Fatalf("at the limit: %v (applied %v)", err, applied)
	}
	// What was written loads again, and exports and imports.
	if _, err := config.New(paramsPath, settingPath); err != nil {
		t.Errorf("reload: %v", err)
	}
	raw, _ := store.Export()
	if err := store.Validate(raw); err != nil {
		t.Errorf("validate the export: %v", err)
	}
}

// withAddresses is the holder's setting with n more addresses on mgmt: a payload
// of n plus the setting's own items.
func withAddresses(t *testing.T, store interface{ Setting() *config.Setting }, n int) *config.Setting {
	t.Helper()
	s := store.Setting().Clone()
	mgmt := s.Network.Interface["mgmt"]
	mgmt.IPs = append(mgmt.IPs, addresses(n)...)
	s.Network.Interface["mgmt"] = mgmt
	return s
}

// TestImportTooLargeToWrite: a payload within the limit whose bridge gets a
// mac here, and so would be written one item over it, is refused before it
// is applied.
func TestImportTooLargeToWrite(t *testing.T) {
	store, _, settingPath := newStore(t)
	before, _ := os.ReadFile(settingPath)
	payload := withAddresses(t, store, 0)
	payload.Network.Interface["br0"] = config.SettingInterface{Kind: config.KindBridge}
	payload = withAddresses(t, &fixed{payload}, platform.MaxTOMLItems-items(t, payload))
	raw, err := payload.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := platform.CheckTOML(raw); err != nil {
		t.Fatalf("the payload itself: %v", err)
	}
	applied := false
	err = store.Import(raw, func(*config.Setting) error { applied = true; return nil })
	if !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), "the setting would be too large to write") {
		t.Errorf("import: %v", err)
	}
	if after, _ := os.ReadFile(settingPath); applied || string(after) != string(before) {
		t.Errorf("applied %v, file changed %v", applied, string(after) != string(before))
	}
}

// fixed is a store-like holder of one setting, for withAddresses.
type fixed struct{ s *config.Setting }

func (f *fixed) Setting() *config.Setting { return f.s }

// TestLoadTooWide: a setting file over the limit does not load, nor does a
// params file; a start whose filling in would take the file over the limit
// uses it and does not write it.
func TestLoadTooWide(t *testing.T) {
	store, paramsPath, settingPath := newStore(t)
	over := withAddresses(t, store, platform.MaxTOMLItems-items(t, store.Setting())+1)
	raw, _ := over.Encode()
	if err := os.WriteFile(settingPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	want := "more than 20000 keys, tables and array values"
	if _, err := config.New(paramsPath, settingPath); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("setting: %v", err)
	}
	if _, err := config.Inspect(paramsPath, settingPath); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("inspect: %v", err)
	}

	// At the limit with a bridge that has no mac: the start gives it one,
	// and does not write it.
	full := withAddresses(t, store, 0)
	full.Network.Interface["br0"] = config.SettingInterface{Kind: config.KindBridge}
	full = withAddresses(t, &fixed{full}, platform.MaxTOMLItems-items(t, full))
	raw, _ = full.Encode()
	if err := os.WriteFile(settingPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.New(paramsPath, settingPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loaded.Backfilled(); !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), want) {
		t.Errorf("backfill: %v", err)
	}
	if bridges, _ := loaded.FilledMACs(); len(bridges) != 1 || loaded.Setting().Network.Interface["br0"].MAC == "" {
		t.Errorf("filled %v", bridges)
	}
	if after, _ := os.ReadFile(settingPath); string(after) != string(raw) {
		t.Error("the file was written")
	}

	params, _ := os.ReadFile(paramsPath)
	var extra strings.Builder
	for i := range platform.MaxTOMLItems {
		fmt.Fprintf(&extra, "x%d = 1\n", i)
	}
	wide := paramsPath + ".wide"
	if err := os.WriteFile(wide, append([]byte(extra.String()), params...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := config.LoadParams(wide); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("params: %v", err)
	}
}

// TestParsingOneAtATime: a payload waits while another is parsed, and one
// whose caller goes away meanwhile is not parsed; a payload over the limit is
// refused without waiting.
func TestParsingOneAtATime(t *testing.T) {
	store, _, _ := newStore(t)
	raw, err := store.Setting().Encode()
	if err != nil {
		t.Fatal(err)
	}
	release := store.HoldParsing()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- store.ValidateContext(ctx, raw) }()
	select {
	case err := <-done:
		t.Fatalf("parsed while another was: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled while waiting: %v", err)
	}
	applied := false
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if err := store.ImportContext(ctx, raw, func(*config.Setting) error { applied = true; return nil }); !errors.Is(err, context.Canceled) || applied {
		t.Errorf("import cancelled while waiting: %v, applied %v", err, applied)
	}

	tooWide := []byte(strings.Repeat("[[x]]\n", platform.MaxTOMLItems+1))
	if err := store.Validate(tooWide); !errors.Is(err, config.ErrInvalid) {
		t.Errorf("over the limit while waiting: %v", err)
	}

	go func() { done <- store.ValidateContext(context.Background(), raw) }()
	time.Sleep(20 * time.Millisecond)
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("after its turn came: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting after the other was done")
	}
}

// longDomains is n distinct search domains of 252 characters.
func longDomains(n int) []string {
	out := make([]string, n)
	tail := strings.Repeat("x", 63) + "." + strings.Repeat("y", 63) + "." + strings.Repeat("z", 63) + "." + strings.Repeat("w", 52)
	for i := range out {
		out[i] = fmt.Sprintf("d%06d.%s", i, tail)
	}
	return out
}

// TestChangeTooBigToWrite: a change whose setting would be written larger
// than the size limit, with far fewer items than their limit, is refused as
// invalid before it is applied.
func TestChangeTooBigToWrite(t *testing.T) {
	store, _, settingPath := newStore(t)
	before, _ := os.ReadFile(settingPath)
	applied := false
	err := store.Update(func(s *config.Setting) error {
		s.DNS.Search = longDomains(4300)
		return nil
	}, func(*config.Setting) error { applied = true; return nil })
	if !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), "the setting would be too large to write: ") ||
		!strings.Contains(err.Error(), "bytes, more than the 1048576 allowed") {
		t.Errorf("update: %v", err)
	}
	if after, _ := os.ReadFile(settingPath); applied || string(after) != string(before) {
		t.Errorf("applied %v, file changed %v", applied, string(after) != string(before))
	}
	if err := store.Update(func(s *config.Setting) error {
		s.DNS.Search = longDomains(3000)
		return nil
	}, nil); err != nil {
		t.Errorf("under the limit: %v", err)
	}
}

// TestTooBigPayloadDoesNotWait: a payload over the size limit — up to the
// 4 MiB a gRPC message may be — is refused at once, while another is parsed.
func TestTooBigPayloadDoesNotWait(t *testing.T) {
	store, _, _ := newStore(t)
	release := store.HoldParsing()
	defer release()
	big := []byte("a = '" + strings.Repeat("x", 3<<20) + "'\n")
	for name, err := range map[string]error{
		"validate": store.Validate(big),
		"import":   store.Import(big, nil),
	} {
		if !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), fmt.Sprintf("%d bytes, more than the 1048576 allowed", len(big))) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// manyBridges is a params file whose [default_setting] has n bridges, which
// the params allow; the seed written from it has a mac more for each.
func manyBridges(t *testing.T, paramsPath string, n int) {
	t.Helper()
	raw, err := os.ReadFile(paramsPath)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(raw), "[network.bridge]\nmax     = 4", fmt.Sprintf("[network.bridge]\nmax     = %d", n), 1)
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "\n[default_setting.network.interface.b%d]\nkind = \"bridge\"\nips = []\n", i)
	}
	if err := os.WriteFile(paramsPath, []byte(s+b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestInspectSeedTooLarge: with no setting file, a seed that would be too
// large to write is the problem -check reports and New stops on, in the same
// words; a fill-in at startup too large to write is only noted.
func TestInspectSeedTooLarge(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	manyBridges(t, paramsPath, 5000)
	if err := platform.CheckTOML(mustRead(t, paramsPath)); err != nil {
		t.Fatalf("the params file itself: %v", err)
	}
	missing := paramsPath + ".none"
	_, inspectErr := config.Inspect(paramsPath, missing)
	_, newErr := config.New(paramsPath, missing)
	want := "seed setting from [default_setting]: the setting would be too large to write: line"
	if inspectErr == nil || !strings.Contains(inspectErr.Error(), want) || newErr == nil || !strings.Contains(newErr.Error(), want) {
		t.Errorf("inspect: %v\nnew: %v", inspectErr, newErr)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Error("a setting file was written")
	}
}

// TestInspectBackfillTooLarge: a setting whose fill-in would be too large to
// write loads, and Inspect says so.
func TestInspectBackfillTooLarge(t *testing.T) {
	store, paramsPath, settingPath := newStore(t)
	full := withAddresses(t, store, 0)
	full.Network.Interface["br0"] = config.SettingInterface{Kind: config.KindBridge}
	full = withAddresses(t, &fixed{full}, platform.MaxTOMLItems-items(t, full))
	raw, _ := full.Encode()
	if err := os.WriteFile(settingPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	in, err := config.Inspect(paramsPath, settingPath)
	if err != nil || in.BackfillErr == nil || !strings.Contains(in.BackfillErr.Error(), "too large to write") {
		t.Errorf("inspect: %v, backfill %v", err, in.BackfillErr)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
