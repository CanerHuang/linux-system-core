package platform_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"

	"systemcore/internal/platform"
)

// fill is n lines that count one each: plain keys.
func fill(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "f%d = 1\n", i)
	}
	return b.String()
}

// TestTOMLItemsCount: what each way of writing counts, checked against the
// limit — filled up to it the document passes, one more is refused.
func TestTOMLItemsCount(t *testing.T) {
	for _, tc := range []struct {
		name, doc string
		items     int
	}{
		{"keys", "a = 1\nb.c.d = 'x'\n", 2},
		{"table headers", "[t]\n[t.u.v]\n[[w]]\n[[w]]\n", 4},
		{"array values", "a = [1, 2, 3]\n", 4},
		{"nested arrays", "a = [[1, 2], [3], []]\n", 7},
		{"inline tables", "a = {b = 1, c.d = 2, e = {f = 3}}\n", 5},
		{"tables in an array", "a = [{b = 1}, {c = 2, d = [4, 5]}]\n", 8},
		{"multi-line array", "a = [\n  1, # one, [two]\n  2,\n]\n", 3},
		{"strings and comments", "a = \"[1, 2] = {b = 3}\" # [c] = [4, 5]\nb = '''\n[x]\ny = [1]\n'''\n", 2},
		{"a key in quotes", "\"a.b = [1]\" = 1\n", 1},
		{"bare values", "a = [true, 1979-05-27T07:32:00Z, -1.5e3, inf]\n", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := toml.Unmarshal([]byte(tc.doc), &map[string]any{}); err != nil {
				t.Fatalf("not TOML: %v", err)
			}
			at := tc.doc + fill(platform.MaxTOMLItems-tc.items)
			if err := platform.CheckTOML([]byte(at)); err != nil {
				t.Errorf("at the limit: %v", err)
			}
			over := at + "g = 1\n"
			want := fmt.Sprintf("line %d: more than 20000 keys, tables and array values", strings.Count(over, "\n"))
			if err := platform.CheckTOML([]byte(over)); fmt.Sprint(err) != want {
				t.Errorf("one more: got %v, want %s", err, want)
			}
		})
	}
}

// TestTOMLItemsLine: the line is the one where the count goes over, however
// the document goes on.
func TestTOMLItemsLine(t *testing.T) {
	elements := strings.TrimSuffix(strings.Repeat("1,\n", platform.MaxTOMLItems+10), ",\n")
	doc := "# comment\na = [\n" + elements + "\n]\n"
	// a is the first; the array's 20000th value is on line 2 + 20000.
	want := fmt.Sprintf("line %d: more than 20000 keys, tables and array values", 2+platform.MaxTOMLItems)
	if err := platform.CheckTOML([]byte(doc)); fmt.Sprint(err) != want {
		t.Errorf("got %v, want %s", err, want)
	}
	tables := strings.Repeat("[[x]]\n", platform.MaxTOMLItems+1)
	if err := platform.CheckTOML([]byte(tables)); fmt.Sprint(err) != "line 20001: more than 20000 keys, tables and array values" {
		t.Errorf("tables: %v", err)
	}
}

// TestRecordsTooWide: the takeover record and the NIC record over the limit
// are refused as damaged.
func TestRecordsTooWide(t *testing.T) {
	dir := t.TempDir()
	var units strings.Builder
	for i := range platform.MaxTOMLItems/2 + 1 {
		fmt.Fprintf(&units, "[unit.'u%d.service']\naction = 'mask'\n", i)
	}
	if err := os.WriteFile(filepath.Join(dir, platform.TakeoverFile), []byte(units.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := platform.NewTakeoverLog(dir).Load(); err == nil || !strings.Contains(err.Error(), "more than 20000") {
		t.Errorf("takeover record: %v", err)
	}
	nics := "permanent = [" + strings.TrimSuffix(strings.Repeat("'08:00:00:00:00:01', ", platform.MaxTOMLItems), ", ") + "]\n"
	if err := os.WriteFile(filepath.Join(dir, platform.NICFile), []byte(nics), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := platform.NewNICRecord(dir).Load(); err == nil || !strings.Contains(err.Error(), "more than 20000") {
		t.Errorf("NIC record: %v", err)
	}
}

// TestTOMLSize: exactly MaxTOMLSize bytes pass, one more is refused before
// anything is counted, whatever is in it.
func TestTOMLSize(t *testing.T) {
	doc := "a = '" + strings.Repeat("x", platform.MaxTOMLSize-len("a = ''\n")) + "'\n"
	if len(doc) != platform.MaxTOMLSize {
		t.Fatalf("built %d bytes", len(doc))
	}
	if err := platform.CheckTOML([]byte(doc)); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if err := platform.CheckTOML([]byte(doc + "\n")); fmt.Sprint(err) != "1048577 bytes, more than the 1048576 allowed" {
		t.Errorf("one byte more: %v", err)
	}
	// Few items, too many bytes: the size is what is said.
	few := strings.Repeat("# "+strings.Repeat("x", 1000)+"\n", 1100) + "a = 1\n"
	if err := platform.CheckTOML([]byte(few)); err == nil || !strings.HasSuffix(err.Error(), "more than the 1048576 allowed") {
		t.Errorf("few items, %d bytes: %v", len(few), err)
	}
}
