package platform_test

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"systemcore/internal/platform"
)

// notifySocket is a socket a service manager would listen on, and the next
// datagram sent to it.
func notifySocket(t *testing.T, name string) (next func() string) {
	t.Helper()
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: name, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return func() string {
		buf := make([]byte, 4096)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		return string(buf[:n])
	}
}

// TestNotify: what goes to the socket, in a file and in the abstract
// namespace, and that the variable is gone for the commands the daemon runs.
func TestNotify(t *testing.T) {
	for _, name := range []string{filepath.Join(t.TempDir(), "notify.sock"), "@systemcore-test-" + filepath.Base(t.TempDir())} {
		next := notifySocket(t, name)
		t.Setenv("NOTIFY_SOCKET", name)
		n := platform.NewNotifier()
		if v, ok := os.LookupEnv("NOTIFY_SOCKET"); ok {
			t.Errorf("NOTIFY_SOCKET left as %q", v)
		}
		if err := n.Status("step one"); err != nil {
			t.Fatal(err)
		}
		if got := next(); got != "STATUS=step one" {
			t.Errorf("%s: %q", name, got)
		}
		if err := n.Ready("up\nand running\tso"); err != nil {
			t.Fatal(err)
		}
		if got := next(); got != "READY=1\nSTATUS=up and running so" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// TestNotifyWithoutManager: without the variable, nothing is sent and nothing
// fails; with a socket nobody has, the failure says so.
func TestNotifyWithoutManager(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	n := platform.NewNotifier()
	if err := n.Ready("x"); err != nil {
		t.Error(err)
	}
	var none *platform.Notifier
	if err := none.Status("x"); err != nil {
		t.Error(err)
	}
	t.Setenv("NOTIFY_SOCKET", filepath.Join(t.TempDir(), "none.sock"))
	if err := platform.NewNotifier().Ready("x"); err == nil {
		t.Error("a socket that is not there was no error")
	}
}
