package daemon

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"

	"systemcore/internal/platform"
)

type renewer struct {
	calls int
	err   error
}

func (r *renewer) RenewMACs() ([]string, error) {
	r.calls++
	return []string{"br0"}, r.err
}

func nic(name, perm string) platform.Link {
	return platform.Link{Name: name, MAC: perm, PermMAC: perm}
}

func linksOf(links ...platform.Link) func() ([]platform.Link, error) {
	return func() ([]platform.Link, error) { return links, nil }
}

// captureLog sends the global logger to a buffer for the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = prev })
	return &buf
}

func TestJudge(t *testing.T) {
	a, b, c := "08:00:00:00:00:0a", "08:00:00:00:00:0b", "08:00:00:00:00:0c"
	for _, tc := range []struct {
		name            string
		recorded, found []string
		want            verdict
	}{
		{"no record", nil, []string{a}, sameMachine},
		{"one still here", []string{a, b}, []string{b, c}, sameMachine},
		{"one gone", []string{a, b}, []string{a}, sameMachine},
		{"none here", []string{a, b}, []string{c}, otherMachine},
		{"no NIC here", []string{a}, nil, noNICs},
		{"no NIC, no record", nil, nil, noNICs},
	} {
		if got := judge(tc.recorded, tc.found); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCheckMachine(t *testing.T) {
	a, b, c := "08:00:00:00:00:0a", "08:00:00:00:00:0b", "08:00:00:00:00:0c"
	// Virtual devices, and NICs without a permanent address, do not count.
	others := []platform.Link{
		{Name: "lo", Flags: unix.IFF_LOOPBACK, MAC: "00:00:00:00:00:00"},
		{Name: "br0", Kind: "bridge", MAC: "02:00:00:00:00:01"},
		{Name: "wwan0", MAC: "02:00:00:00:00:02"},
	}
	host := func(perm ...string) func() ([]platform.Link, error) {
		links := slices.Clone(others)
		for i, p := range perm {
			links = append(links, nic("eth"+string(rune('0'+i)), p))
		}
		return linksOf(links...)
	}
	record := func(t *testing.T, body string) *platform.NICRecord {
		dir := t.TempDir()
		if body != "" {
			if err := os.WriteFile(filepath.Join(dir, platform.NICFile), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return platform.NewNICRecord(dir)
	}
	saved := func(t *testing.T, rec *platform.NICRecord) []string {
		t.Helper()
		got, exists, err := rec.Load()
		if err != nil {
			t.Fatal(err)
		}
		if !exists {
			return nil
		}
		return got
	}

	t.Run("no record", func(t *testing.T) {
		rec, store := record(t, ""), &renewer{}
		checkMachine(host(b, a), store, rec)
		if store.calls != 0 || !slices.Equal(saved(t, rec), []string{a, b}) {
			t.Errorf("renewed %d, record %v", store.calls, saved(t, rec))
		}
	})
	t.Run("the same machine", func(t *testing.T) {
		rec, store := record(t, "permanent = ['"+a+"', '"+b+"']\n"), &renewer{}
		checkMachine(host(b, c), store, rec)
		if store.calls != 0 || !slices.Equal(saved(t, rec), []string{b, c}) {
			t.Errorf("renewed %d, record %v", store.calls, saved(t, rec))
		}
	})
	t.Run("another machine", func(t *testing.T) {
		logs := captureLog(t)
		rec, store := record(t, "permanent = ['"+a+"']\n"), &renewer{}
		checkMachine(host(c), store, rec)
		if store.calls != 1 || !slices.Equal(saved(t, rec), []string{c}) {
			t.Errorf("renewed %d, record %v", store.calls, saved(t, rec))
		}
		if !strings.Contains(logs.String(), `"level":"warn"`) || !strings.Contains(logs.String(), `"bridges":["br0"]`) {
			t.Errorf("log: %s", logs)
		}
	})
	t.Run("the bridges cannot be renewed", func(t *testing.T) {
		rec, store := record(t, "permanent = ['"+a+"']\n"), &renewer{err: errors.New("read-only")}
		checkMachine(host(c), store, rec)
		if !slices.Equal(saved(t, rec), []string{a}) {
			t.Errorf("record %v, want it as it was, for the next start", saved(t, rec))
		}
	})
	t.Run("no NIC with a permanent address", func(t *testing.T) {
		rec, store := record(t, "permanent = ['"+a+"']\n"), &renewer{}
		checkMachine(host(), store, rec)
		if store.calls != 0 || !slices.Equal(saved(t, rec), []string{a}) {
			t.Errorf("renewed %d, record %v", store.calls, saved(t, rec))
		}
		empty := record(t, "")
		checkMachine(host(), store, empty)
		if _, err := os.Stat(empty.Path()); !errors.Is(err, os.ErrNotExist) {
			t.Error("wrote a record with nothing in it")
		}
	})
	t.Run("an empty record", func(t *testing.T) {
		rec, store := record(t, "permanent = []\n"), &renewer{}
		checkMachine(host(c), store, rec)
		if store.calls != 0 || !slices.Equal(saved(t, rec), []string{c}) {
			t.Errorf("renewed %d, record %v", store.calls, saved(t, rec))
		}
	})
	t.Run("a damaged record", func(t *testing.T) {
		logs := captureLog(t)
		rec, store := record(t, "permanent = ['not a mac']\n"), &renewer{}
		checkMachine(host(c), store, rec)
		if store.calls != 0 || !slices.Equal(saved(t, rec), []string{c}) {
			t.Errorf("renewed %d, record %v", store.calls, saved(t, rec))
		}
		if !strings.Contains(logs.String(), `"level":"error"`) || !strings.Contains(logs.String(), "the NIC record cannot be read") {
			t.Errorf("log: %s", logs)
		}
	})
	t.Run("a state directory that cannot be written", func(t *testing.T) {
		logs := captureLog(t)
		dir := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(dir, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		checkMachine(host(a), &renewer{}, platform.NewNICRecord(dir))
		if !strings.Contains(logs.String(), "the NIC record cannot be written") {
			t.Errorf("log: %s", logs)
		}
	})
	t.Run("the links cannot be listed", func(t *testing.T) {
		rec, store := record(t, "permanent = ['"+a+"']\n"), &renewer{}
		checkMachine(func() ([]platform.Link, error) { return nil, errors.New("netlink") }, store, rec)
		if store.calls != 0 || !slices.Equal(saved(t, rec), []string{a}) {
			t.Errorf("renewed %d, record %v", store.calls, saved(t, rec))
		}
	})
}
