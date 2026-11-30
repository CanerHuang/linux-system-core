package monitor

import (
	"os"
	"path/filepath"
	"testing"

	"systemcore/internal/config"
)

// TestReadDisksFollowsConfig reads the shipped file's disks: the rows come
// back in declaration order with their aliases, and a mount that cannot be
// read still produces a zeroed row rather than dropping out.
func TestReadDisksFollowsConfig(t *testing.T) {
	t.Chdir("../..")
	if _, err := os.Stat("/usr/share/zoneinfo"); err != nil {
		t.Skip("no zoneinfo database on this host")
	}
	s, err := config.New("conf/systemcore.toml", filepath.Join(t.TempDir(), "setting.toml"))
	if err != nil {
		t.Fatal(err)
	}
	p := s.Params()

	got := ReadDisks(p)
	names := p.DiskNames()
	if len(got) != len(names) {
		t.Fatalf("got %d rows, want one per disk %v", len(got), names)
	}
	for i, alias := range names {
		if got[i].Alias != alias || got[i].Mount != p.Monitor.Disk[alias].Mount {
			t.Errorf("row %d = %s %s, want %s %s", i, got[i].Alias, got[i].Mount,
				alias, p.Monitor.Disk[alias].Mount)
		}
	}
}

func TestReadDisk(t *testing.T) {
	root := readDisk("system", "/")
	if root.Err != nil {
		t.Fatalf("statfs /: %v", root.Err)
	}
	if root.TotalBytes == 0 || root.UsedBytes > root.TotalBytes {
		t.Errorf("/: total %d, used %d", root.TotalBytes, root.UsedBytes)
	}
	if root.UsedPercent < 0 || root.UsedPercent > 100 {
		t.Errorf("/: used %.1f%%", root.UsedPercent)
	}

	missing := readDisk("gone", "/nowhere/at/all")
	if missing.Err == nil {
		t.Error("statfs of a missing mount reported no error")
	}
	want := DiskUsage{Alias: "gone", Mount: "/nowhere/at/all", Err: missing.Err}
	if missing != want {
		t.Errorf("missing mount = %+v, want a zeroed row %+v", missing, want)
	}
}
