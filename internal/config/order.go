package config

import "regexp"

// TOML tables decode into Go maps, which do not preserve the order the tables
// were written in. For firewall rules that order is load-bearing — iptables
// evaluates a chain top to bottom, and a map-ordered chain would also be
// rebuilt in a different byte order on every run, which would make the
// "rendered output is unchanged, don't restart" comparison always report a
// change.
//
// So the order is recovered by scanning the raw file for table headers.
var (
	serviceHeaderRE = regexp.MustCompile(`(?m)^[ \t]*\[[ \t]*service[ \t]*\.[ \t]*([A-Za-z0-9_-]+)[ \t]*\][ \t]*$`)
	inputHeaderRE   = regexp.MustCompile(`(?m)^[ \t]*\[[ \t]*firewall[ \t]*\.[ \t]*input[ \t]*\.[ \t]*([A-Za-z0-9_-]+)[ \t]*\][ \t]*$`)
	diskHeaderRE    = regexp.MustCompile(`(?m)^[ \t]*\[[ \t]*monitor[ \t]*\.[ \t]*disk[ \t]*\.[ \t]*([A-Za-z0-9_-]+)[ \t]*\][ \t]*$`)

	takeoverHeaderRE = regexp.MustCompile(`(?m)^[ \t]*\[[ \t]*network[ \t]*\.[ \t]*takeover[ \t]*\.[ \t]*([A-Za-z0-9_-]+)[ \t]*\][ \t]*$`)
)

// declarationOrder returns the names matched by re in file order, de-duplicated,
// then appends any keys of present that the scan missed (sorted) so the result
// always covers the decoded map even if the file uses a form the regexp does
// not recognise, such as quoted keys.
func declarationOrder[T any](raw []byte, re *regexp.Regexp, present map[string]T) []string {
	seen := make(map[string]bool, len(present))
	out := make([]string, 0, len(present))
	for _, m := range re.FindAllSubmatch(raw, -1) {
		name := string(m[1])
		if _, ok := present[name]; !ok || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	for _, name := range sortedKeys(present) {
		if !seen[name] {
			out = append(out, name)
		}
	}
	return out
}
