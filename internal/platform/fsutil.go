// Package platform is the only place that touches the OS: exec, netlink,
// filesystem. Everything else goes through it, which is what makes the rest
// of the tree testable without root.
package platform

import (
	"fmt"
	"os"
	"path/filepath"
)

// AtomicWrite replaces path with data via temp file + fsync + rename, so a
// crash mid-write leaves the previous file intact rather than a truncated one.
// The temp file is created in the target's own directory because rename is only
// atomic within a filesystem.
//
// The directory is fsynced after the rename as well. Syncing only the file
// makes its contents durable but leaves the rename itself in the page cache, so
// a power cut can bring the machine back with the old file — or with neither
// name resolving. This is an appliance that gets reset and power-cycled, so
// that window is worth closing.
func AtomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("create temp in %s: %w", dir, err)
	}
	tmp := f.Name()
	cleanup := func() { _ = os.Remove(tmp) }

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("write temp: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return fmt.Errorf("sync temp: %w", err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp: %w", err)
	}
	if err := os.Chmod(tmp, mode); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		cleanup()
		return fmt.Errorf("rename into %s: %w", path, err)
	}
	return syncDir(dir)
}

// syncDir flushes the directory entry created by the rename.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open %s to sync: %w", dir, err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", dir, err)
	}
	return nil
}
