package dnsctl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"systemcore/internal/platform"
)

// Release gives resolv_conf back to systemd-resolved, for systemcore
// -release, when the takeover record says the takeover replaced a symlink
// there; and enables resolved when the record says the takeover disabled
// it. Nothing is started, and until the reboot the host resolves names with
// the nameservers it has now.
//
// The symlink goes back as it was written. When it points into the run
// directory (a tmpfs) and resolved is not running, what resolv_conf says now
// is written there first, so that the link reads the same; the reboot clears
// it, and resolved writes its own. With resolved running, the file there is
// its own and the link goes straight back. A target anywhere else is never
// written: the link goes back only when the target is there.
//
// Without a record, a regular file where resolved, installed and disabled,
// could be managing DNS is only reported, with the commands.
func (c *Controller) Release(ctx context.Context, r *platform.Release) {
	if r.Record != nil && r.Record.ResolvConf != nil {
		c.relink(ctx, *r.Record.ResolvConf, r)
	} else {
		c.reportUnrecorded(ctx, r)
	}
	if ch, ok := r.Change(resolvedUnit); ok {
		platform.ReleaseUnit(ctx, c.sc, resolvedUnit, ch, r)
	}
}

func (c *Controller) relink(ctx context.Context, ch platform.ResolvConfChange, r *platform.Release) {
	at := ch.At.UTC().Format(time.RFC3339)
	target := ch.Target
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(ch.Path), target)
	}
	info, err := os.Lstat(ch.Path)
	switch {
	case err == nil && info.Mode()&os.ModeSymlink != 0:
		if now, _ := os.Readlink(ch.Path); now == ch.Target {
			r.Add("left %s: it links to %s already, as before the takeover at %s", ch.Path, ch.Target, at)
		} else {
			r.Add("left %s: before the takeover at %s it linked to %s, and something has made it link to %s since", ch.Path, at, ch.Target, now)
		}
		return
	case err == nil && !info.Mode().IsRegular():
		r.Add("left %s: it is not a regular file (%s); before the takeover at %s it linked to %s", ch.Path, info.Mode().Type(), at, ch.Target)
		return
	case err != nil && !errors.Is(err, os.ErrNotExist):
		r.Fail("%s: %v", ch.Path, err)
		return
	}

	note := ""
	if c.underRun(target) {
		active, err := c.sc.IsActive(ctx, resolvedUnit)
		if err != nil {
			r.Fail("%s: %v", resolvedUnit, err)
			return
		}
		if active {
			note = fmt.Sprintf("; %s is running, and %s is its own", resolvedUnit, target)
		} else {
			if err := carry(ch.Path, target); err != nil {
				r.Fail("%s: %v", target, err)
				return
			}
			note = fmt.Sprintf("; %s holds what %s said, so names resolve as they did until the reboot, which clears it", target, ch.Path)
		}
	} else if _, err := os.Stat(target); err != nil {
		r.Add("check %s: before the takeover at %s it linked to %s, which is not there now (%v); linking it again would leave "+
			"the host unable to resolve names. Once %s is there: ln -sfn %s %s", ch.Path, at, ch.Target, err, target, ch.Target, ch.Path)
		return
	}
	if err := relinkAtomic(ch.Path, ch.Target); err != nil {
		r.Fail("link %s to %s: %v", ch.Path, ch.Target, err)
		return
	}
	r.Add("linked %s to %s again, as before the takeover at %s%s", ch.Path, ch.Target, at, note)
}

// carry writes what path says now — nothing, when there is no file — to
// target, making its directory when it is not there.
func carry(path, target string) error {
	content, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	return platform.AtomicWrite(target, content, resolvConfMode)
}

// relinkAtomic replaces path with a symlink to target: made aside, then
// renamed over path, so there is no moment without one.
func relinkAtomic(path, target string) error {
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".systemcore-release")
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// underRun reports whether path is in the run directory, its symlinks
// resolved as far as the path exists: /var/run/... is /run/....
func (c *Controller) underRun(path string) bool {
	run := c.runDir
	if real, err := filepath.EvalSymlinks(run); err == nil {
		run = real
	}
	real := resolveExisting(filepath.Clean(path))
	return real == run || strings.HasPrefix(real, run+string(filepath.Separator))
}

// resolveExisting resolves the symlinks of the longest leading part of path
// that exists, and puts the rest back after it.
func resolveExisting(path string) string {
	rest := ""
	for dir := path; ; dir = filepath.Dir(dir) {
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			return filepath.Join(real, rest)
		}
		if parent := filepath.Dir(dir); parent == dir {
			return path
		}
		rest = filepath.Join(filepath.Base(dir), rest)
	}
}

// reportUnrecorded: with no record of the takeover replacing a symlink, a
// regular file at resolv_conf while resolved is installed and disabled is
// reported, with the commands to give it back by hand.
func (c *Controller) reportUnrecorded(ctx context.Context, r *platform.Release) {
	info, err := os.Lstat(c.path)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	state, err := c.sc.LoadState(ctx, resolvedUnit)
	if err != nil {
		r.Fail("%s: %v", resolvedUnit, err)
		return
	}
	if state == "not-found" || state == "masked" {
		return
	}
	enabled, err := c.sc.IsEnabled(ctx, resolvedUnit)
	if err != nil {
		r.Fail("%s: %v", resolvedUnit, err)
		return
	}
	if enabled != platform.UnitDisabled {
		return
	}
	r.Add("check %s: a regular file, %s is installed and disabled, and there is no record of systemcore taking DNS over from it. "+
		"If resolved managed DNS before systemcore: systemctl enable %s; ln -sfn ../run/systemd/resolve/stub-resolv.conf %s — "+
		"from then until the reboot the host cannot resolve names", c.path, resolvedUnit, resolvedUnit, c.path)
}
