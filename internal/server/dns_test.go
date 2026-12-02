package server

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"systemcore/internal/platform"
	api "systemcore/pkg/api/v1"
)

// TestDNSSetWithoutTheRecord: resolv.conf is a symlink and the takeover
// record cannot be written: DNSSet is FailedPrecondition naming the record,
// the setting stays as it was and the link is not touched.
func TestDNSSetWithoutTheRecord(t *testing.T) {
	h := newHarness(t, nil)
	stateDir := t.TempDir()
	record := filepath.Join(stateDir, platform.TakeoverFile)
	if err := os.WriteFile(record, []byte("[[[ not toml\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.api.d.DNS.RecordTakeover(platform.NewTakeoverLog(stateDir))
	path := h.store.Params().Paths.ResolvConf
	stub := filepath.Join(t.TempDir(), "stub-resolv.conf")
	if err := os.WriteFile(stub, []byte("nameserver 127.0.0.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(stub, path); err != nil {
		t.Fatal(err)
	}
	before := slices.Clone(h.store.Setting().DNS.Nameservers)

	_, err := h.api.DNSSet(context.Background(), &api.DNSState{Nameservers: []string{"9.9.9.9"}})
	if status.Code(err) != codes.FailedPrecondition || !strings.Contains(status.Convert(err).Message(), record) {
		t.Errorf("DNSSet: %v", err)
	}
	if got := h.store.Setting().DNS.Nameservers; !slices.Equal(got, before) {
		t.Errorf("the setting has %v, want %v", got, before)
	}
	if target, err := os.Readlink(path); err != nil || target != stub {
		t.Errorf("the symlink was changed: %q %v", target, err)
	}

	// Moved away, the next change takes it over.
	if err := os.Rename(record, record+".bad"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.api.DNSSet(context.Background(), &api.DNSState{Nameservers: []string{"9.9.9.9"}}); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
		t.Errorf("not taken over: %v", err)
	}
	if rec, err := platform.NewTakeoverLog(stateDir).Load(); err != nil || rec == nil || rec.ResolvConf == nil || rec.ResolvConf.Target != stub {
		t.Errorf("record %+v %v", rec, err)
	}
}
