package config_test

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

// TestPerfWide measures Store.Validate — what ConfigValidate and ConfigImport
// parse with — on the slowest ways found to write a document at exactly
// platform.MaxTOMLItems keys, tables and array values; the ones larger than
// platform.MaxTOMLSize are refused before they are parsed. It takes half a
// minute, so it only runs when asked:
//
//	SYSTEMCORE_PERF=1 go test ./internal/config/ -run TestPerfWide -v
func TestPerfWide(t *testing.T) {
	if os.Getenv("SYSTEMCORE_PERF") == "" {
		t.Skip("measurement; set SYSTEMCORE_PERF=1 to run it")
	}
	store, _, _ := newStore(t)
	// SYSTEMCORE_PERF_ITEMS measures at a smaller count instead.
	n := platform.MaxTOMLItems
	if v, err := strconv.Atoi(os.Getenv("SYSTEMCORE_PERF_ITEMS")); err == nil && v > 0 && v < n {
		n = v
	}
	lines := func(count int, line func(i int) string) string {
		var b strings.Builder
		for i := range count {
			b.WriteString(line(i))
		}
		return b.String()
	}
	deep := strings.Repeat("a.", platform.MaxTOMLDepth-2)
	shapes := []struct{ name, doc string }{
		{"unknown keys at the top", lines(n, func(i int) string { return fmt.Sprintf("k%d = 1\n", i) })},
		{"unknown tables at the top", lines(n, func(i int) string { return fmt.Sprintf("[t%d]\n", i) })},
		{"unknown tables 31 deep", lines(n, func(i int) string { return fmt.Sprintf("[%st%d]\n", deep, i) })},
		{"keys in vars", "[service.snmp.vars]\n" + lines(n-1, func(i int) string { return fmt.Sprintf("k%d = 1\n", i) })},
		{"tables in vars", lines(n, func(i int) string { return fmt.Sprintf("[service.snmp.vars.t%d]\n", i) })},
		{"tables 31 deep in vars", lines(n, func(i int) string {
			return fmt.Sprintf("[service.snmp.vars.%st%d]\n", strings.Repeat("a.", platform.MaxTOMLDepth-5), i)
		})},
		{"inline tables in an array in vars", "[service.snmp.vars]\nx = [" +
			strings.TrimSuffix(lines((n-2)/2, func(i int) string { return fmt.Sprintf("{k%d = 1}, ", i) }), ", ") + "]\n"},
	}
	// Unknown keys with long string values: the decoder's cost of reporting
	// them grows with the document's size as well as with their number.
	padded := func(size int) string {
		pad := strings.Repeat("x", max(size/n-len(`k00000 = ""`)-1, 0))
		return lines(n, func(i int) string { return fmt.Sprintf("k%05d = %q\n", i, pad) })
	}
	deepLine := func(i int) string { return fmt.Sprintf("[%st%05d]\n", deep, i) }
	shapes = append(shapes,
		struct{ name, doc string }{"unknown tables 31 deep, up to 1 MiB",
			lines(min(n, (1<<20-64)/len(deepLine(0))), deepLine)},
		struct{ name, doc string }{"unknown keys, padded to 1 MiB", padded(1<<20 - 64)},
		struct{ name, doc string }{"unknown keys, padded to 3.9 MiB", padded(39 << 20 / 10)})

	// The rest are a setting the store takes, grown to the limit with what
	// Setting.Validate compares each to each.
	grown := func(name string, grow func(s *config.Setting, k int)) {
		none := items(t, store.Setting())
		s := store.Setting().Clone()
		grow(s, 1)
		k := (n - none) / (items(t, s) - none)
		s = store.Setting().Clone()
		grow(s, k)
		raw, err := s.Encode()
		if err != nil {
			t.Fatal(err)
		}
		shapes = append(shapes, struct{ name, doc string }{name, string(raw)})
	}
	grown("routes", func(s *config.Setting, k int) {
		for i := range k {
			s.Route = append(s.Route, config.SettingRoute{Destination: fmt.Sprintf("10.%d.%d.0/24", i>>8, i&0xff),
				Gateway: "192.168.1.1", Interface: "mgmt"})
		}
	})
	grown("sources of an input rule", func(s *config.Setting, k int) {
		ssh := s.Firewall.Input["ssh"]
		ssh.Sources = append(ssh.Sources, addresses(k)...)
		s.Firewall.Input["ssh"] = ssh
	})
	grown("addresses of an interface", func(s *config.Setting, k int) {
		mgmt := s.Network.Interface["mgmt"]
		mgmt.IPs = append(mgmt.IPs, addresses(k)...)
		s.Network.Interface["mgmt"] = mgmt
	})
	for _, sh := range shapes {
		raw := []byte(sh.doc)
		if err := platform.CheckTOML(raw); err != nil {
			start := time.Now()
			err := store.Validate(raw)
			t.Logf("%-36s %6d KiB  %8v  refused before parsing: %v", sh.name, len(raw)>>10, time.Since(start).Round(time.Microsecond), err)
			continue
		}
		runtime.GC()
		var before runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		err := store.Validate(raw)
		took := time.Since(start)
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		verdict := "accepted"
		if err != nil {
			verdict = "refused: " + strings.SplitN(err.Error(), "\n", 2)[0]
			if len(verdict) > 90 {
				verdict = verdict[:90] + "…"
			}
		}
		t.Logf("%-36s %6d KiB  %8v  %5d MiB allocated  %s", sh.name, len(raw)>>10, took.Round(time.Millisecond),
			(after.TotalAlloc-before.TotalAlloc)>>20, verdict)
	}
}
