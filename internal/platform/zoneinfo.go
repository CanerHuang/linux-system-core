package platform

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// nonZoneEntries are files under the zoneinfo directory that are not zones.
var nonZoneEntries = map[string]bool{
	"posix": true, "right": true, "posixrules": true, "localtime": true,
	"leapseconds": true, "tzdata.zi": true, "iso3166.tab": true,
	"zone.tab": true, "zone1970.tab": true, "leap-seconds.list": true,
}

// TimezoneExists reports whether name is a zone under dir (e.g. "Asia/Taipei").
// It lives here rather than in tzctl so that config can validate a timezone
// without importing a subsystem — config must stay upstream of everything.
func TimezoneExists(dir, name string) (bool, error) {
	if name == "" {
		return false, nil
	}
	// Reject traversal before touching the filesystem: the name is joined onto
	// a path, so "../../etc/passwd" would otherwise "exist".
	if strings.Contains(name, "..") || filepath.IsAbs(name) {
		return false, nil
	}
	info, err := os.Stat(filepath.Join(dir, name))
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("stat zone %q: %w", name, err)
	}
	return info.Mode().IsRegular(), nil
}

// TimezoneList walks dir and returns every zone name, sorted. Shared by the
// timezone validator and the RPC that offers the list to a UI, so both agree
// on what counts as a zone.
func TimezoneList(dir string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(dir, path)
		if rerr != nil {
			return rerr
		}
		if rel == "." {
			return nil
		}
		top := strings.SplitN(rel, string(filepath.Separator), 2)[0]
		if nonZoneEntries[top] {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		// Zone names are Area/Location; bare lower-case files at the top level
		// are tzdata bookkeeping, not zones.
		if !strings.Contains(rel, string(filepath.Separator)) && strings.ToLower(rel) == rel {
			return nil
		}
		out = append(out, rel)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk zoneinfo %q: %w", dir, err)
	}
	sort.Strings(out)
	return out, nil
}
