// Package tzctl owns the system time zone, which is two files:
//
//   - localtime_file, a symlink to the zone under zoneinfo_dir. This is the
//     one glibc reads, on each localtime call, so a change takes effect in
//     running processes without a restart.
//   - timezone_file, the zone's name on one line. tzdata itself goes by the
//     symlink, but Debian and Ubuntu installs still carry this file and some
//     programs read it before the symlink (OpenJDK, for one). It is rewritten
//     with every change, since a file left alone would keep naming the old zone.
//
// The list of zones and the existence check live in platform, so config can
// validate a zone without importing this package.
package tzctl

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

const timezoneFileMode = 0o644

type Controller struct {
	zoneinfoDir   string
	timezoneFile  string
	localtimeFile string

	// mu keeps an operator Apply and a startup Reconcile from interleaving.
	mu sync.Mutex
}

func New(p *config.Params) *Controller {
	return &Controller{
		zoneinfoDir:   p.Paths.ZoneinfoDir,
		timezoneFile:  p.Paths.TimezoneFile,
		localtimeFile: p.Paths.LocaltimeFile,
	}
}

// Apply writes both files, unconditionally.
func (c *Controller) Apply(ctx context.Context, s *config.Setting) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.apply(s.Timezone.Timezone)
}

// Reconcile is the startup path: a no-op when timezone_file names the zone
// and localtime_file already links to it. Either one off brings both back.
func (c *Controller) Reconcile(ctx context.Context, s *config.Setting) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	tz := s.Timezone.Timezone
	drift := c.drift(tz)
	if drift == "" {
		log.Info().Str("timezone", tz).Msg("tzctl: already in sync")
		return nil
	}
	log.Info().Str("timezone", tz).Str("drift", drift).Msg("tzctl: drift, applying")
	return c.apply(tz)
}

func (c *Controller) apply(tz string) error {
	// Config validated the zone when the setting was loaded, but the zone
	// file is checked again right before linking to it: a link to a missing
	// file makes glibc fall back to UTC without a word.
	ok, err := platform.TimezoneExists(c.zoneinfoDir, tz)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("timezone %q is not a zone under %s", tz, c.zoneinfoDir)
	}
	if err := platform.AtomicWrite(c.timezoneFile, []byte(tz+"\n"), timezoneFileMode); err != nil {
		return fmt.Errorf("write %s: %w", c.timezoneFile, err)
	}
	if err := atomicSymlink(c.zonePath(tz), c.localtimeFile); err != nil {
		return fmt.Errorf("link %s -> %s: %w", c.localtimeFile, c.zonePath(tz), err)
	}
	return nil
}

// drift names the first file that does not already hold tz, or returns "".
//
// The link is compared by where it resolves to, not by its literal text, so
// the relative "../usr/share/zoneinfo/Asia/Taipei" some installers write is
// as good as the absolute form Apply writes. A regular file at
// localtime_file (a copied zone, as some images ship) is drift: it would not
// follow a later zone change.
func (c *Controller) drift(tz string) string {
	if data, err := os.ReadFile(c.timezoneFile); err != nil || strings.TrimSpace(string(data)) != tz {
		return c.timezoneFile
	}
	target, err := os.Readlink(c.localtimeFile)
	if err != nil {
		return c.localtimeFile
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(c.localtimeFile), target)
	}
	if filepath.Clean(target) != c.zonePath(tz) {
		return c.localtimeFile
	}
	return ""
}

func (c *Controller) zonePath(tz string) string {
	return filepath.Join(c.zoneinfoDir, tz)
}

// atomicSymlink points link at target in one step: the new link is made under
// a temporary name in the same directory and renamed over the old one, so a
// reader sees either the old zone or the new one, never a missing
// localtime_file. Whatever was at link — symlink or regular file — is
// replaced; rename does not follow it.
func atomicSymlink(target, link string) error {
	dir := filepath.Dir(link)
	var tmp string
	for attempt := 0; ; attempt++ {
		tmp = filepath.Join(dir, "."+filepath.Base(link)+"."+strconv.FormatUint(rand.Uint64(), 36)+".tmp")
		err := os.Symlink(target, tmp)
		if err == nil {
			break
		}
		if !os.IsExist(err) || attempt == 10 {
			return err
		}
	}
	if err := os.Rename(tmp, link); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// Make the rename itself durable, as AtomicWrite does for files: the
	// device gets power-cycled, and a zone change that comes back undone after
	// a power cut is confusing to debug.
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
