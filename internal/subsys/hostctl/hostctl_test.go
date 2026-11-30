package hostctl

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"systemcore/internal/config"
)

func TestWithHostsLine(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hosts string
		want  string
	}{
		{
			name: "replace keeps every other line",
			hosts: "# comment\n127.0.0.1\tlocalhost\n127.0.1.1\told.example old\n\n" +
				"::1     localhost ip6-localhost ip6-loopback\n10.0.0.5 nas # manual\n",
			want: "# comment\n127.0.0.1\tlocalhost\n127.0.1.1\tbox\n\n" +
				"::1     localhost ip6-localhost ip6-loopback\n10.0.0.5 nas # manual\n",
		},
		{
			name:  "replace the last line without a newline",
			hosts: "127.0.0.1 localhost\n127.0.1.1 old",
			want:  "127.0.0.1 localhost\n127.0.1.1\tbox",
		},
		{
			name:  "only the first managed line is replaced",
			hosts: "127.0.1.1 old\n127.0.1.1 other\n",
			want:  "127.0.1.1\tbox\n127.0.1.1 other\n",
		},
		{
			name:  "a commented-out line is not the managed line",
			hosts: "#127.0.1.1 old\n127.0.0.1 localhost\n",
			want:  "#127.0.1.1 old\n127.0.0.1 localhost\n127.0.1.1\tbox\n",
		},
		{
			name:  "127.0.1.10 is not 127.0.1.1",
			hosts: "127.0.1.10 other\n",
			want:  "127.0.1.10 other\n127.0.1.1\tbox\n",
		},
		{
			name:  "insert after 127.0.0.1",
			hosts: "# top\n127.0.0.1 localhost\n::1 localhost\n",
			want:  "# top\n127.0.0.1 localhost\n127.0.1.1\tbox\n::1 localhost\n",
		},
		{
			name:  "insert after a 127.0.0.1 line with no newline",
			hosts: "::1 localhost\n127.0.0.1 localhost",
			want:  "::1 localhost\n127.0.0.1 localhost\n127.0.1.1\tbox\n",
		},
		{
			name:  "append",
			hosts: "::1 localhost\n",
			want:  "::1 localhost\n127.0.1.1\tbox\n",
		},
		{
			name:  "append after a last line with no newline",
			hosts: "::1 localhost",
			want:  "::1 localhost\n127.0.1.1\tbox\n",
		},
		{
			name:  "empty file",
			hosts: "",
			want:  "127.0.1.1\tbox\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(withHostsLine([]byte(tc.hosts), "box")); got != tc.want {
				t.Errorf("got\n%q\nwant\n%q", got, tc.want)
			}
		})
	}
}

// TestWithHostsLineIsLiteral: the name is spliced in as bytes. A regexp
// replacement would expand "$1" (P-14). Config refuses such a name, so this
// guards the splice itself.
func TestWithHostsLineIsLiteral(t *testing.T) {
	got := string(withHostsLine([]byte("127.0.1.1 old\n"), "a$1b${0}"))
	if want := "127.0.1.1\ta$1b${0}\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

type host struct {
	c       *Controller
	kernel  string
	setCall int
}

// newHost builds a controller over temp files and a fake kernel name.
func newHost(t *testing.T, kernel, hostnameFile, hosts string) (*host, string, string) {
	t.Helper()
	dir := t.TempDir()
	hnPath := filepath.Join(dir, "hostname")
	hostsPath := filepath.Join(dir, "hosts")
	if err := os.WriteFile(hnPath, []byte(hostnameFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostsPath, []byte(hosts), 0o640); err != nil {
		t.Fatal(err)
	}
	h := &host{kernel: kernel}
	h.c = New(&config.Params{Paths: config.PathsParams{HostnameFile: hnPath, HostsFile: hostsPath}})
	h.c.sethostname = func(name string) error { h.setCall++; h.kernel = name; return nil }
	h.c.gethostname = func() (string, error) { return h.kernel, nil }
	return h, hnPath, hostsPath
}

func setting(name string) *config.Setting {
	return &config.Setting{Hostname: config.SettingHostname{Hostname: name}}
}

func TestApplyWritesAllThree(t *testing.T) {
	h, hnPath, hostsPath := newHost(t, "old", "old\n", "127.0.0.1 localhost\n127.0.1.1 old\n")
	if err := h.c.Apply(context.Background(), setting("box")); err != nil {
		t.Fatal(err)
	}
	if h.kernel != "box" {
		t.Errorf("kernel hostname = %q, want box", h.kernel)
	}
	if got := readFile(t, hnPath); got != "box\n" {
		t.Errorf("hostname file = %q", got)
	}
	if got := readFile(t, hostsPath); got != "127.0.0.1 localhost\n127.0.1.1\tbox\n" {
		t.Errorf("hosts = %q", got)
	}
	// hosts is shared with the operator, so its mode is kept.
	if info, err := os.Stat(hostsPath); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("hosts mode = %v (%v), want 0640", info.Mode().Perm(), err)
	}
}

func TestApplyCreatesMissingHosts(t *testing.T) {
	h, _, hostsPath := newHost(t, "old", "old\n", "")
	if err := os.Remove(hostsPath); err != nil {
		t.Fatal(err)
	}
	if err := h.c.Apply(context.Background(), setting("box")); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, hostsPath); got != "127.0.1.1\tbox\n" {
		t.Errorf("hosts = %q", got)
	}
}

func TestReconcileIsANoOpWhenInSync(t *testing.T) {
	// Aliases and a trailing comment on the managed line still count as in
	// sync: the name is the first field after the address.
	h, hnPath, hostsPath := newHost(t, "box", "box\n", "127.0.0.1 localhost\n127.0.1.1 box box.lan # mine\n")
	before := stat(t, hnPath, hostsPath)

	if err := h.c.Reconcile(context.Background(), setting("box")); err != nil {
		t.Fatal(err)
	}
	if h.setCall != 0 {
		t.Errorf("sethostname called %d times on an in-sync host", h.setCall)
	}
	for i, after := range stat(t, hnPath, hostsPath) {
		if !os.SameFile(before[i], after) {
			t.Errorf("%s was rewritten on an in-sync host", after.Name())
		}
	}
}

// TestReconcileDriftRewritesAllThree: any one place out of step brings all
// three steps back (INV-14).
func TestReconcileDriftRewritesAllThree(t *testing.T) {
	inSync := "127.0.0.1 localhost\n127.0.1.1 box\n"
	for _, tc := range []struct {
		name, kernel, hostnameFile, hosts string
	}{
		{"kernel", "old", "box\n", inSync},
		{"hostname file", "box", "old\n", inSync},
		{"hosts line", "box", "box\n", "127.0.0.1 localhost\n127.0.1.1 old\n"},
		{"hosts line missing", "box", "box\n", "127.0.0.1 localhost\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, hnPath, hostsPath := newHost(t, tc.kernel, tc.hostnameFile, tc.hosts)
			before := stat(t, hnPath, hostsPath)
			if err := h.c.Reconcile(context.Background(), setting("box")); err != nil {
				t.Fatal(err)
			}
			if h.setCall != 1 {
				t.Errorf("sethostname called %d times, want 1", h.setCall)
			}
			for i, after := range stat(t, hnPath, hostsPath) {
				if os.SameFile(before[i], after) {
					t.Errorf("%s was not rewritten", after.Name())
				}
			}
			if got := readFile(t, hostsPath); got != "127.0.0.1 localhost\n127.0.1.1\tbox\n" {
				t.Errorf("hosts = %q", got)
			}
		})
	}
}

func TestApplyRefusesEmptyName(t *testing.T) {
	h, _, _ := newHost(t, "old", "old\n", "")
	if err := h.c.Apply(context.Background(), setting("")); err == nil {
		t.Error("Apply with an empty name succeeded")
	}
	if h.setCall != 0 {
		t.Error("an empty name reached sethostname")
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// stat identifies each file by inode, so a test can tell an untouched file
// from one AtomicWrite replaced with identical content.
func stat(t *testing.T, paths ...string) []os.FileInfo {
	t.Helper()
	out := make([]os.FileInfo, len(paths))
	for i, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = info
	}
	return out
}
