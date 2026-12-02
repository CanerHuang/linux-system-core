package platform

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// Notifier tells the service manager what the daemon is doing (sd_notify(3)),
// over the socket it names in NOTIFY_SOCKET. A daemon no service manager
// started has none, and a Notifier without one does nothing.
type Notifier struct {
	addr string
}

// NewNotifier takes NOTIFY_SOCKET out of the environment, so the commands the
// daemon runs do not inherit it.
func NewNotifier() *Notifier {
	addr := os.Getenv("NOTIFY_SOCKET")
	_ = os.Unsetenv("NOTIFY_SOCKET")
	return &Notifier{addr: addr}
}

// Enabled reports whether there is a service manager to tell.
func (n *Notifier) Enabled() bool { return n != nil && n.addr != "" }

// Ready says the daemon is up, with a line on what it is doing then.
func (n *Notifier) Ready(status string) error {
	return n.send("READY=1", "STATUS="+oneLine(status))
}

// Status says what the daemon is doing, shown by systemctl status.
func (n *Notifier) Status(status string) error { return n.send("STATUS=" + oneLine(status)) }

func (n *Notifier) send(fields ...string) error {
	if !n.Enabled() {
		return nil
	}
	// A name that begins with "@" is in the abstract namespace, as Go's
	// dialer takes it.
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: n.addr, Net: "unixgram"})
	if err != nil {
		return fmt.Errorf("sd_notify: %w", err)
	}
	defer conn.Close()
	// The manager reads the socket; a full queue must not hold up the
	// daemon's start.
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte(strings.Join(fields, "\n"))); err != nil {
		return fmt.Errorf("sd_notify: %w", err)
	}
	return nil
}

// oneLine is s on one line: a newline in a field would begin another.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }
