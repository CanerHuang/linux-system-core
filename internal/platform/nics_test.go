package platform

import (
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestNICRecord(t *testing.T) {
	r := NewNICRecord(t.TempDir() + "/state")
	if got, exists, err := r.Load(); got != nil || exists || err != nil {
		t.Fatalf("none: %v %v %v", got, exists, err)
	}
	if err := r.Save([]string{"08:00:00:00:00:0b", "08:00:00:00:00:0a"}); err != nil {
		t.Fatal(err)
	}
	got, exists, err := r.Load()
	if err != nil || !exists || !slices.Equal(got, []string{"08:00:00:00:00:0a", "08:00:00:00:00:0b"}) {
		t.Errorf("after Save: %v %v %v", got, exists, err)
	}
	raw, _ := os.ReadFile(r.Path())
	if !strings.HasPrefix(string(raw), "# The permanent addresses") {
		t.Errorf("file:\n%s", raw)
	}
	for _, body := range []string{"permanent = ['nope']\n", "permanent = 3\n", "[[[\n"} {
		if err := os.WriteFile(r.Path(), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := r.Load(); err == nil {
			t.Errorf("%q loaded", body)
		}
	}
	if err := os.WriteFile(r.Path(), []byte("permanent = ['08:00:00:00:00:AA']\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := r.Load(); !slices.Equal(got, []string{"08:00:00:00:00:aa"}) {
		t.Errorf("uppercase: %v", got)
	}
}

func TestPermanentMACs(t *testing.T) {
	links := []Link{
		{Name: "eth1", PermMAC: "08:00:00:00:00:0B"},
		{Name: "eth0", PermMAC: "08:00:00:00:00:0a"},
		{Name: "bond-slave", PermMAC: "08:00:00:00:00:0a"},
		{Name: "lo", Flags: unix.IFF_LOOPBACK},
		{Name: "veth0", Kind: "veth", PermMAC: "08:00:00:00:00:0c"},
		{Name: "wwan0"},
	}
	if got := PermanentMACs(links); !slices.Equal(got, []string{"08:00:00:00:00:0a", "08:00:00:00:00:0b"}) {
		t.Errorf("got %v", got)
	}
}
