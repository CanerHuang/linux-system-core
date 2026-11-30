// Package hostctl owns the host name, which lives in three places that all
// have to agree:
//
//  1. the kernel — sethostname, so running processes see it without a reboot;
//  2. hostname_file — what the kernel is given on the next boot;
//  3. the 127.0.1.1 line of hosts_file — so the name resolves locally. Without
//     it, sudo and anything else that resolves its own host name stalls on a
//     DNS timeout.
package hostctl

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
	"syscall"

	"github.com/rs/zerolog/log"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

// hostnameFileMode is for hostname_file, which this package writes whole.
// hosts_file keeps whatever mode it already has: it is shared with the
// operator and other tools, and only one line of it is ours.
const hostnameFileMode = 0o644

// managedAddr is the address Debian-style systems map the host's own name to.
// 127.0.0.1 is left to localhost so that a rename never touches it.
const managedAddr = "127.0.1.1"

type Controller struct {
	hostnameFile string
	hostsFile    string

	// mu keeps an operator Apply and a startup Reconcile from interleaving
	// their three steps.
	mu sync.Mutex

	// The kernel side, swappable so tests run without CAP_SYS_ADMIN.
	sethostname func(name string) error
	gethostname func() (string, error)
}

func New(p *config.Params) *Controller {
	return &Controller{
		hostnameFile: p.Paths.HostnameFile,
		hostsFile:    p.Paths.HostsFile,
		sethostname:  func(name string) error { return syscall.Sethostname([]byte(name)) },
		gethostname:  os.Hostname,
	}
}

// Apply sets the name in all three places, unconditionally.
func (c *Controller) Apply(ctx context.Context, s *config.Setting) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.apply(s.Hostname.Hostname)
}

// Reconcile is the startup path. The three places are checked together and
// rewritten together (INV-14): if any one has drifted, all three steps run,
// because a partial fix that leaves the kernel and the files disagreeing is
// exactly the state that makes local name lookups stall.
func (c *Controller) Reconcile(ctx context.Context, s *config.Setting) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	name := s.Hostname.Hostname
	drift := c.drift(name)
	if drift == "" {
		log.Info().Str("hostname", name).Msg("hostctl: already in sync")
		return nil
	}
	log.Info().Str("hostname", name).Str("drift", drift).Msg("hostctl: drift, applying")
	return c.apply(name)
}

func (c *Controller) apply(name string) error {
	// Config validation requires a name; this only guards against a Setting
	// that skipped it, which would otherwise blank the kernel hostname.
	if name == "" {
		return fmt.Errorf("hostname is empty")
	}
	if err := c.sethostname(name); err != nil {
		return fmt.Errorf("sethostname %q: %w", name, err)
	}
	if err := platform.AtomicWrite(c.hostnameFile, []byte(name+"\n"), hostnameFileMode); err != nil {
		return fmt.Errorf("write %s: %w", c.hostnameFile, err)
	}
	if err := c.writeHostsLine(name); err != nil {
		return fmt.Errorf("update %s: %w", c.hostsFile, err)
	}
	return nil
}

// drift names the first place that does not hold name, or returns "" when
// all three do. A read error counts as drift: rewriting is the right response
// to a file that is missing or unreadable.
func (c *Controller) drift(name string) string {
	if kernel, err := c.gethostname(); err != nil || kernel != name {
		return "kernel"
	}
	// No fallback to the kernel name here: a missing hostname_file is
	// precisely what the next boot would get wrong.
	if data, err := os.ReadFile(c.hostnameFile); err != nil || strings.TrimSpace(string(data)) != name {
		return c.hostnameFile
	}
	data, err := os.ReadFile(c.hostsFile)
	if err != nil {
		return c.hostsFile
	}
	start, end := findAddrLine(data, managedAddr)
	if start < 0 {
		return c.hostsFile
	}
	fields := strings.Fields(string(stripComment(data[start:end])))
	if len(fields) < 2 || fields[1] != name {
		return c.hostsFile
	}
	return ""
}

func (c *Controller) writeHostsLine(name string) error {
	mode := fs.FileMode(0o644)
	current, err := os.ReadFile(c.hostsFile)
	switch {
	case err == nil:
		if info, serr := os.Stat(c.hostsFile); serr == nil {
			mode = info.Mode().Perm()
		}
	case os.IsNotExist(err):
		// Nothing to preserve; the file will hold just our line.
	default:
		return fmt.Errorf("read: %w", err)
	}
	return platform.AtomicWrite(c.hostsFile, withHostsLine(current, name), mode)
}

// withHostsLine returns hosts with the managed line set to name, every other
// byte untouched. In order of preference it:
//
//  1. replaces the first 127.0.1.1 line;
//  2. inserts one right after the first 127.0.0.1 line, where a reader of the
//     file expects it;
//  3. appends one.
//
// Only the first 127.0.1.1 line is replaced. The resolver answers from the
// first match, so that is the one that decides what the name maps to; any
// later one is the operator's and is left alone like every other line.
//
// The edit is done by slicing, not by a regexp replacement, so nothing in the
// name is ever interpreted — a '$' stays a '$' (P-14).
func withHostsLine(hosts []byte, name string) []byte {
	line := managedAddr + "\t" + name
	var b bytes.Buffer

	if start, end := findAddrLine(hosts, managedAddr); start >= 0 {
		b.Write(hosts[:start])
		b.WriteString(line)
		b.Write(hosts[end:])
		return b.Bytes()
	}
	if _, end := findAddrLine(hosts, "127.0.0.1"); end >= 0 {
		b.Write(hosts[:end])
		if end == len(hosts) {
			// The localhost line is the last line and has no newline of its
			// own; give it one so the two do not run together.
			b.WriteByte('\n')
		} else {
			b.WriteByte(hosts[end]) // its '\n'
			end++
		}
		b.WriteString(line)
		b.WriteByte('\n')
		b.Write(hosts[end:])
		return b.Bytes()
	}
	b.Write(hosts)
	if len(hosts) > 0 && hosts[len(hosts)-1] != '\n' {
		b.WriteByte('\n')
	}
	b.WriteString(line)
	b.WriteByte('\n')
	return b.Bytes()
}

// findAddrLine locates the first line whose first field is addr and returns
// the line's bounds without its newline, or -1, -1. A field match rather than
// a prefix match keeps 127.0.1.10 from passing for 127.0.1.1.
func findAddrLine(data []byte, addr string) (start, end int) {
	for pos := 0; pos < len(data); {
		end := bytes.IndexByte(data[pos:], '\n')
		if end < 0 {
			end = len(data)
		} else {
			end += pos
		}
		fields := bytes.Fields(stripComment(data[pos:end]))
		if len(fields) > 0 && string(fields[0]) == addr {
			return pos, end
		}
		pos = end + 1
	}
	return -1, -1
}

// stripComment drops a '#' comment, so "#127.0.1.1 old" is not mistaken for
// the managed line and a trailing comment is not mistaken for an alias.
func stripComment(line []byte) []byte {
	if i := bytes.IndexByte(line, '#'); i >= 0 {
		return line[:i]
	}
	return line
}
