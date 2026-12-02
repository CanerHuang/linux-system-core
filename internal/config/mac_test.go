package config_test

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"systemcore/internal/config"
)

// randomLooking reports a mac as fillMACs gives them: lowercase, unicast and
// locally administered (the second hex digit is 2, 6, a or e).
func randomLooking(mac string) bool {
	_, err := config.ParseMAC(mac)
	return err == nil && mac == strings.ToLower(mac) && strings.ContainsRune("26ae", rune(mac[1]))
}

func bridgeWith(mac string) config.SettingInterface {
	return config.SettingInterface{Kind: config.KindBridge, MAC: mac}
}

func TestBridgeMACRules(t *testing.T) {
	store, p := networkParams(t)
	for _, tc := range []struct {
		name string
		ifcs map[string]config.SettingInterface
		want string // "" = accepted
	}{
		{"set", map[string]config.SettingInterface{"br0": bridgeWith("02:1A:2b:3c:4d:5e")}, ""},
		{"none", map[string]config.SettingInterface{"br0": bridgeWith("")}, ""},
		{"a NIC's own", map[string]config.SettingInterface{"br0": bridgeWith("08:35:71:34:c7:d5")}, ""},
		{"dashes", map[string]config.SettingInterface{"br0": bridgeWith("02-1a-2b-3c-4d-5e")},
			`network.interface.br0.mac: "02-1a-2b-3c-4d-5e" is not a mac: six pairs of hex digits separated by colons`},
		{"five", map[string]config.SettingInterface{"br0": bridgeWith("02:1a:2b:3c:4d")}, "is not a mac"},
		{"eight", map[string]config.SettingInterface{"br0": bridgeWith("02:1a:2b:3c:4d:5e:6f:70")}, "is not a mac"},
		{"multicast", map[string]config.SettingInterface{"br0": bridgeWith("01:00:5e:00:00:01")},
			`network.interface.br0.mac "01:00:5e:00:00:01" is a multicast address`},
		{"broadcast", map[string]config.SettingInterface{"br0": bridgeWith("ff:ff:ff:ff:ff:ff")}, "is a multicast address"},
		{"zeros", map[string]config.SettingInterface{"br0": bridgeWith("00:00:00:00:00:00")},
			`network.interface.br0.mac "00:00:00:00:00:00" is all zeros`},
		{"shared", map[string]config.SettingInterface{"br0": bridgeWith("02:1a:2b:3c:4d:5e"), "br1": bridgeWith("02:1A:2B:3C:4D:5E")},
			`network.interface.br0.mac "02:1a:2b:3c:4d:5e" and network.interface.br1.mac "02:1A:2B:3C:4D:5E" are the same address`},
		{"vlan", map[string]config.SettingInterface{
			"v100": {Kind: config.KindVlan, Parent: "mgmt", VlanID: 100, MAC: "02:1a:2b:3c:4d:5e"}},
			"network.interface.v100.mac: only a bridge has a mac here"},
		{"nic", map[string]config.SettingInterface{"mgmt": {MAC: "02:1a:2b:3c:4d:5e"}},
			"network.interface.mgmt.mac: only a bridge has a mac here"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := store.Setting().Clone()
			s.Network.Interface = tc.ifcs
			s.Route = nil
			err := s.Validate(p)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// writeSetting writes s as the setting file at path.
func writeSetting(t *testing.T, path string, s *config.Setting) {
	t.Helper()
	raw, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

// withDefaultBridge appends a bridge br9 to the params file's
// [default_setting], with mac when it is not empty.
func withDefaultBridge(t *testing.T, paramsPath, mac string) {
	t.Helper()
	extra := "\n[default_setting.network.interface.br9]\nkind = \"bridge\"\nips = []\n"
	if mac != "" {
		extra += "mac = \"" + mac + "\"\n"
	}
	f, err := os.OpenFile(paramsPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(extra); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultSettingCannotGiveMAC(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	withDefaultBridge(t, paramsPath, "02:00:00:00:00:01")
	_, err := config.LoadParams(paramsPath)
	if err == nil || !strings.Contains(err.Error(), "default_setting.network.interface.br9.mac: the params file cannot give a mac") {
		t.Errorf("got %v", err)
	}
}

// TestSeedGivesBridgesMACs: the setting written from [default_setting] has a
// random mac for each bridge, and the next start keeps it.
func TestSeedGivesBridgesMACs(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	withDefaultBridge(t, paramsPath, "")
	settingPath := paramsPath + ".setting"
	in, err := config.Inspect(paramsPath, settingPath)
	if err != nil || !in.SettingMissing || !slices.Equal(in.MACs, []string{"br9"}) {
		t.Fatalf("inspect: %v %+v", err, in)
	}
	if _, err := os.Stat(settingPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Inspect wrote the setting")
	}
	store, err := config.New(paramsPath, settingPath)
	if err != nil {
		t.Fatal(err)
	}
	mac := store.Setting().Network.Interface["br9"].MAC
	if bridges, seeded := store.FilledMACs(); !randomLooking(mac) || !slices.Equal(bridges, []string{"br9"}) || !seeded {
		t.Errorf("mac %q, filled %v seeded %v", mac, bridges, seeded)
	}
	raw, _ := os.ReadFile(settingPath)
	if !strings.Contains(string(raw), "mac = '"+mac+"'") {
		t.Errorf("file:\n%s", raw)
	}
	again, err := config.New(paramsPath, settingPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Setting().Network.Interface["br9"].MAC; got != mac {
		t.Errorf("after a restart %q, want %q", got, mac)
	}
	if bridges, _ := again.FilledMACs(); len(bridges) != 0 {
		t.Errorf("filled again: %v", bridges)
	}
}

// TestLoadFillsMissingMACs: a bridge without a mac in the setting file gets
// one at the start, written back; -check's Inspect only reports it. A mac
// the file has stays as written.
func TestLoadFillsMissingMACs(t *testing.T) {
	store, paramsPath, settingPath := newStore(t)
	s := store.Setting().Clone()
	s.Network.Interface["br0"] = bridgeWith("")
	s.Network.Interface["br1"] = bridgeWith("02:AA:BB:CC:DD:EE")
	writeSetting(t, settingPath, s)
	before, _ := os.ReadFile(settingPath)

	in, err := config.Inspect(paramsPath, settingPath)
	if err != nil || in.SettingMissing || !slices.Equal(in.MACs, []string{"br0"}) {
		t.Fatalf("inspect: %v %+v", err, in)
	}
	if after, _ := os.ReadFile(settingPath); string(after) != string(before) {
		t.Error("Inspect wrote the setting")
	}

	loaded, err := config.New(paramsPath, settingPath)
	if err != nil {
		t.Fatal(err)
	}
	got := loaded.Setting().Network.Interface
	if !randomLooking(got["br0"].MAC) || got["br1"].MAC != "02:AA:BB:CC:DD:EE" {
		t.Errorf("macs %q %q", got["br0"].MAC, got["br1"].MAC)
	}
	if bridges, seeded := loaded.FilledMACs(); !slices.Equal(bridges, []string{"br0"}) || seeded {
		t.Errorf("filled %v seeded %v", bridges, seeded)
	}
	if _, err := loaded.Backfilled(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(settingPath)
	if !strings.Contains(string(raw), "mac = '"+got["br0"].MAC+"'") {
		t.Errorf("not written back:\n%s", raw)
	}

	// A key the file should not have stops the start, macs or not.
	raw, _ = os.ReadFile(settingPath)
	if err := os.WriteFile(settingPath, append(raw, []byte("\n[network.interface.br0.extra]\nx = 1\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := config.New(paramsPath, settingPath); err == nil || !strings.Contains(err.Error(), "extra") {
		t.Errorf("an unknown key: %v", err)
	}

	// A mac the start would refuse stops it, as any other value does.
	s.Network.Interface["br1"] = bridgeWith("01:00:00:00:00:01")
	writeSetting(t, settingPath, s)
	if _, err := config.New(paramsPath, settingPath); err == nil || !strings.Contains(err.Error(), "network.interface.br1.mac") {
		t.Errorf("a multicast mac: %v", err)
	}
}

// TestUpdateGivesNewBridgesMACs: a change that leaves a bridge without a mac
// gets one; the others keep theirs.
func TestUpdateGivesNewBridgesMACs(t *testing.T) {
	store, _ := networkParams(t)
	if err := store.Update(func(s *config.Setting) error {
		s.Network.Interface["br0"] = bridgeWith("02:00:00:00:00:01")
		s.Network.Interface["br1"] = bridgeWith("")
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	got := store.Setting().Network.Interface
	if got["br0"].MAC != "02:00:00:00:00:01" || !randomLooking(got["br1"].MAC) {
		t.Errorf("macs %q %q", got["br0"].MAC, got["br1"].MAC)
	}
	err := store.Update(func(s *config.Setting) error {
		s.Network.Interface["br1"] = bridgeWith("02:00:00:00:00:01")
		return nil
	}, nil)
	if !errors.Is(err, config.ErrInvalid) ||
		!strings.Contains(err.Error(), `network.interface.br0.mac "02:00:00:00:00:01" and network.interface.br1.mac "02:00:00:00:00:01" are the same address`) {
		t.Errorf("a shared mac: %v", err)
	}
}

// TestResetKeepsMACs: a bridge of [default_setting] that the setting has
// keeps its mac; one it does not have gets a random one.
func TestResetKeepsMACs(t *testing.T) {
	_, paramsPath, _ := newStore(t)
	withDefaultBridge(t, paramsPath, "")
	settingPath := paramsPath + ".setting"
	store, err := config.New(paramsPath, settingPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(s *config.Setting) error {
		ifc := s.Network.Interface["br9"]
		ifc.MAC = "02:00:00:00:00:09"
		s.Network.Interface["br9"] = ifc
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.ResetToDefault(nil); err != nil {
		t.Fatal(err)
	}
	if got := store.Setting().Network.Interface["br9"].MAC; got != "02:00:00:00:00:09" {
		t.Errorf("after a reset %q", got)
	}
	// Not a bridge before: a new one.
	if err := store.Update(func(s *config.Setting) error {
		s.Network.Interface["br9"] = config.SettingInterface{Kind: config.KindVlan, Parent: "mgmt", VlanID: 9}
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.ResetToDefault(nil); err != nil {
		t.Fatal(err)
	}
	if got := store.Setting().Network.Interface["br9"].MAC; got == "02:00:00:00:00:09" || !randomLooking(got) {
		t.Errorf("after a reset from a vlan %q", got)
	}
}

// TestImportTakesNoMACs: a bridge the setting has by the same name keeps its
// mac, any other gets a new one, whatever the payload carries; the payload's
// macs are checked one by one only. A payload with a bridge is written as
// encoded, one without as it came.
func TestImportTakesNoMACs(t *testing.T) {
	store, _, settingPath := newStore(t)
	if err := store.Update(func(s *config.Setting) error {
		s.Network.Interface["br0"] = bridgeWith("02:00:00:00:00:01")
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	payload := store.Setting().Clone()
	payload.Network.Interface["br0"] = bridgeWith("02:00:00:00:00:99")
	payload.Network.Interface["br1"] = bridgeWith("02:00:00:00:00:99") // the same: not taken, not refused
	raw, err := payload.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Validate(raw); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if store.Setting().Network.Interface["br1"].Kind != "" {
		t.Fatal("Validate changed the setting")
	}
	if err := store.Import(raw, nil); err != nil {
		t.Fatal(err)
	}
	got := store.Setting().Network.Interface
	if got["br0"].MAC != "02:00:00:00:00:01" || !randomLooking(got["br1"].MAC) {
		t.Errorf("macs %q %q", got["br0"].MAC, got["br1"].MAC)
	}
	file, _ := os.ReadFile(settingPath)
	if strings.Contains(string(file), "02:00:00:00:00:99") || !strings.Contains(string(file), got["br1"].MAC) {
		t.Errorf("file:\n%s", file)
	}

	for _, tc := range []struct{ name, mac, want string }{
		{"multicast", "03:00:00:00:00:01", "network.interface.br1.mac \"03:00:00:00:00:01\" is a multicast address"},
		{"writing", "02:00:00:00:00", "network.interface.br1.mac: \"02:00:00:00:00\" is not a mac"},
	} {
		bad := payload.Clone()
		bad.Network.Interface["br1"] = bridgeWith(tc.mac)
		raw, _ := bad.Encode()
		for op, err := range map[string]error{"validate": store.Validate(raw), "import": store.Import(raw, nil)} {
			if !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s %s: %v", tc.name, op, err)
			}
		}
	}
	vlan := payload.Clone()
	vlan.Network.Interface["v9"] = config.SettingInterface{Kind: config.KindVlan, Parent: "mgmt", VlanID: 9, MAC: "02:00:00:00:00:02"}
	raw, _ = vlan.Encode()
	if err := store.Import(raw, nil); !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), "network.interface.v9.mac: only a bridge") {
		t.Errorf("a vlan's mac: %v", err)
	}

	noBridges := store.Setting().Clone()
	delete(noBridges.Network.Interface, "br0")
	delete(noBridges.Network.Interface, "br1")
	raw, _ = noBridges.Encode()
	raw = append([]byte("# kept as it came\n"), raw...)
	if err := store.Import(raw, nil); err != nil {
		t.Fatal(err)
	}
	if file, _ := os.ReadFile(settingPath); string(file) != string(raw) {
		t.Errorf("a payload without a bridge was not written as it came:\n%s", file)
	}
}

// TestRenewMACs: every bridge gets a new mac, written to the file.
func TestRenewMACs(t *testing.T) {
	store, _, settingPath := newStore(t)
	if err := store.Update(func(s *config.Setting) error {
		s.Network.Interface["br0"] = bridgeWith("02:00:00:00:00:01")
		s.Network.Interface["br1"] = bridgeWith("")
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	before := store.Setting().Network.Interface
	renewed, err := store.RenewMACs()
	if err != nil || !slices.Equal(renewed, []string{"br0", "br1"}) {
		t.Fatalf("renewed %v, %v", renewed, err)
	}
	after := store.Setting().Network.Interface
	for _, name := range renewed {
		if after[name].MAC == before[name].MAC || !randomLooking(after[name].MAC) {
			t.Errorf("%s: %q, was %q", name, after[name].MAC, before[name].MAC)
		}
	}
	file, _ := os.ReadFile(settingPath)
	if !strings.Contains(string(file), after["br0"].MAC) {
		t.Errorf("file:\n%s", file)
	}
}

// TestImportParsesBeforeTheLock: while another change holds the writer lock,
// a payload that does not validate is refused as invalid, and one that does
// is refused as busy, with nothing applied or written.
func TestImportParsesBeforeTheLock(t *testing.T) {
	store, _, settingPath := newStore(t)
	good := store.Setting().Clone()
	good.Network.Interface["br0"] = bridgeWith("02:00:00:00:00:99")
	goodRaw, err := good.Encode()
	if err != nil {
		t.Fatal(err)
	}
	bad := good.Clone()
	bad.Network.Interface["br0"] = bridgeWith("01:00:00:00:00:01")
	badRaw, _ := bad.Encode()
	before, _ := os.ReadFile(settingPath)

	applied := false
	apply := func(*config.Setting) error { applied = true; return nil }
	if err := store.Hold(func(*config.Setting) error {
		if err := store.Import(badRaw, apply); !errors.Is(err, config.ErrInvalid) || errors.Is(err, config.ErrBusy) {
			t.Errorf("an invalid payload while busy: %v", err)
		}
		if err := store.Import(goodRaw, apply); !errors.Is(err, config.ErrBusy) {
			t.Errorf("a valid payload while busy: %v", err)
		}
		if err := store.Validate(badRaw); !errors.Is(err, config.ErrInvalid) {
			t.Errorf("validate while busy: %v", err)
		}
		if err := store.Validate(goodRaw); err != nil {
			t.Errorf("validate while busy: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(settingPath); applied || string(after) != string(before) {
		t.Errorf("applied %v, file changed %v", applied, string(after) != string(before))
	}
	// Free again: the bridge has no mac from the payload.
	if err := store.Import(goodRaw, apply); err != nil {
		t.Fatal(err)
	}
	if mac := store.Setting().Network.Interface["br0"].MAC; mac == "02:00:00:00:00:99" || !randomLooking(mac) {
		t.Errorf("br0 mac %q", mac)
	}
}
