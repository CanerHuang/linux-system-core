// Package dnsctl owns resolv_conf.
//
// The file is systemCore's outright: Apply writes it whole from the setting,
// and Reconcile rewrites it whenever what it says differs from what Apply
// would have written. Whatever else used to manage it — systemd-resolved, in
// practice — is taken out of the way by TakeOver, at startup and before any
// write that finds a symlink there.
package dnsctl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

const (
	resolvConfMode = 0o644
	resolvedUnit   = "systemd-resolved.service"
)

// ErrNotRecorded is a symlink at resolv_conf that is not taken over because
// the takeover record cannot note it first: nothing was changed, the link and
// systemd-resolved are as they were.
var ErrNotRecorded = errors.New("resolv.conf is not taken over: the takeover record cannot be written")

// notRecordedError says which record, why, and what to do about it.
type notRecordedError struct {
	path, record string
	err          error
}

func (e *notRecordedError) Error() string {
	return fmt.Sprintf("%s is a symlink and is not taken over, so it is left as it is: the takeover record %s cannot be written (%v); "+
		"fix that file or move it away, and the next converge or DNS change takes resolv.conf over", e.path, e.record, e.err)
}

func (e *notRecordedError) Unwrap() []error { return []error{ErrNotRecorded, e.err} }

type Controller struct {
	path string
	sc   platform.Systemctl

	// mu keeps an operator Apply, a startup Reconcile and TakeOver from
	// interleaving.
	mu sync.Mutex

	// now stamps the header; swappable so tests get stable output.
	now func() time.Time
	// record is where TakeOver notes what it changes; nil notes nothing.
	record *platform.TakeoverLog
	// runDir is the tmpfs systemd-resolved keeps its files in; Release
	// writes into it only. Swappable for tests.
	runDir string
}

// RecordTakeover makes TakeOver note the symlink it replaces, and
// systemd-resolved when it disables it, in l before it does, for systemcore
// -release.
func (c *Controller) RecordTakeover(l *platform.TakeoverLog) { c.record = l }

func New(p *config.Params, sc platform.Systemctl) *Controller {
	return &Controller{path: p.Paths.ResolvConf, sc: sc, now: time.Now, runDir: "/run"}
}

// TakeOver makes resolv_conf a regular file this package can own.
//
// A symlink there — usually into /run/systemd/resolve/ — means
// systemd-resolved is managing DNS, and it would keep doing so behind our
// back. It is stopped and disabled, with one WARN, and the symlink is replaced
// by a regular file. A regular file or no file needs nothing; Apply writes it.
// The symlink, and resolved when it was enabled, are in the takeover record
// before anything is changed; when the record cannot be written, nothing is
// changed and the error is ErrNotRecorded.
//
// The replacement holds a copy of what the symlink pointed at rather than
// nothing: the reconcile that follows rewrites it from the setting, but if
// that step fails the daemon carries on (it is not fatal), and a machine with
// some resolv.conf is better off than one with none, which glibc reads as
// "ask 127.0.0.1".
//
// Every write takes the same way first (write), so a symlink that is there
// later — put back by a package upgrade while the daemon runs — is taken over
// and recorded too, never just replaced.
func (c *Controller) TakeOver(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.takeOver(ctx)
}

// isLink reports a symlink at resolv_conf.
func (c *Controller) isLink() bool {
	info, err := os.Lstat(c.path)
	return err == nil && info.Mode()&os.ModeSymlink != 0
}

func (c *Controller) takeOver(ctx context.Context) error {
	info, err := os.Lstat(c.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("lstat %s: %w", c.path, err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return nil
	}

	target, err := os.Readlink(c.path)
	if err != nil {
		return fmt.Errorf("readlink %s: %w", c.path, err)
	}

	// Read through the link before stopping resolved, which may remove the
	// file it points at. A dangling link just leaves the copy empty.
	content, err := os.ReadFile(c.path)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read %s: %w", c.path, err)
	}

	state, err := c.sc.LoadState(ctx, resolvedUnit)
	if err != nil {
		return fmt.Errorf("look up %s: %w", resolvedUnit, err)
	}
	// A masked unit cannot start, so there is nothing to disable.
	enabled := false
	if state != "not-found" && state != "masked" {
		st, err := c.sc.IsEnabled(ctx, resolvedUnit)
		if err != nil {
			return fmt.Errorf("look up %s: %w", resolvedUnit, err)
		}
		enabled = st == platform.UnitEnabled
	}
	if err := c.record.ResolvConf(c.path, target); err != nil {
		return c.notRecorded(err)
	}
	if enabled {
		if err := c.record.Unit(resolvedUnit, platform.UnitDisabledByTakeover); err != nil {
			return c.notRecorded(err)
		}
	}
	// Said only once it is recorded: from here on it is taken over.
	log.Warn().Str("path", c.path).Str("target", target).
		Msg("dnsctl: resolv.conf is a symlink; taking it over from systemd-resolved")
	if state != "not-found" {
		if err := c.sc.Stop(ctx, resolvedUnit); err != nil {
			return fmt.Errorf("stop %s: %w", resolvedUnit, err)
		}
	}
	if enabled {
		if err := c.sc.Disable(ctx, resolvedUnit); err != nil {
			return fmt.Errorf("disable %s: %w", resolvedUnit, err)
		}
	}
	// rename replaces the link itself, not what it points at.
	if err := platform.AtomicWrite(c.path, content, resolvConfMode); err != nil {
		return fmt.Errorf("replace %s with a regular file: %w", c.path, err)
	}
	return nil
}

func (c *Controller) notRecorded(err error) error {
	return &notRecordedError{path: c.path, record: c.record.Path(), err: err}
}

// Apply writes resolv_conf from the setting, unconditionally.
func (c *Controller) Apply(ctx context.Context, s *config.Setting) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.write(ctx, s.DNS)
}

// Reconcile is the startup path: it rewrites resolv_conf only when the file's
// directives differ from what Apply would write.
//
// The comparison is line by line and order-sensitive (INV-15): the resolver
// tries nameservers in file order, so the same servers in another order is a
// different configuration. The header is a comment and is never compared, so
// a stale timestamp alone is not drift. Anything else — an extra options
// line, a second search line, a nameserver too many — is, because the file is
// ours and Apply would not have written it. A symlink is drift whatever it
// points at: the file is then someone else's.
func (c *Controller) Reconcile(ctx context.Context, s *config.Setting) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	data, err := os.ReadFile(c.path)
	if err == nil && !c.isLink() && slices.Equal(directives(data), directives(render(s.DNS, time.Time{}))) {
		log.Info().Strs("nameservers", s.DNS.Nameservers).Strs("search", s.DNS.Search).
			Msg("dnsctl: already in sync")
		return nil
	}
	if err != nil && !os.IsNotExist(err) {
		log.Warn().Err(err).Msg("dnsctl: cannot read resolv.conf, rewriting it")
	} else {
		log.Info().Strs("nameservers", s.DNS.Nameservers).Strs("search", s.DNS.Search).
			Msg("dnsctl: drift, applying")
	}
	return c.write(ctx, s.DNS)
}

// Snapshot reads the nameservers and search list resolv_conf actually
// configures, the way glibc reads them: nameservers in order, and of the
// search and domain lines only the last one, because each replaces whatever
// came before it (P-19).
func (c *Controller) Snapshot() (nameservers, search []string, err error) {
	data, err := os.ReadFile(c.path)
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w", c.path, err)
	}
	for _, line := range directives(data) {
		fields := strings.Fields(line)
		switch fields[0] {
		case "nameserver":
			if len(fields) > 1 {
				nameservers = append(nameservers, fields[1])
			}
		case "search", "domain":
			search = fields[1:]
		}
	}
	return nameservers, search, nil
}

// write takes a symlink at resolv_conf over first, and writes nothing when
// that fails: replacing the link without the record would leave nothing to
// give back.
func (c *Controller) write(ctx context.Context, dns config.SettingDNS) error {
	if err := c.takeOver(ctx); err != nil {
		return err
	}
	if err := platform.AtomicWrite(c.path, render(dns, c.now()), resolvConfMode); err != nil {
		return fmt.Errorf("write %s: %w", c.path, err)
	}
	return nil
}

// render produces the whole file. The header says who wrote it, so an
// operator who edits it by hand knows the edit will not last.
func render(dns config.SettingDNS, at time.Time) []byte {
	var b strings.Builder
	b.WriteString("# systemcore wrote at ")
	b.WriteString(at.UTC().Format("2006-01-02T15:04:05.000Z"))
	b.WriteString("\n")
	for _, ns := range dns.Nameservers {
		b.WriteString("nameserver ")
		b.WriteString(ns)
		b.WriteString("\n")
	}
	if len(dns.Search) > 0 {
		b.WriteString("search ")
		b.WriteString(strings.Join(dns.Search, " "))
		b.WriteString("\n")
	}
	return []byte(b.String())
}

// directives returns the file's non-comment lines with whitespace
// normalised. glibc treats both '#' and ';' as comment starters, at the
// beginning of a line.
func directives(data []byte) []string {
	var out []string
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") || strings.HasPrefix(fields[0], ";") {
			continue
		}
		out = append(out, strings.Join(fields, " "))
	}
	return out
}
