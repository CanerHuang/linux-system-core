package svcctl

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"text/template"

	"systemcore/internal/config"
)

// updateTimeVar is the reserved var systemCore supplies to every template. It
// is not stored in the setting, and params refuses to declare a var by that
// name.
const (
	updateTimeVar    = config.ReservedTemplateVar
	updateTimeLayout = "2006-01-02T15:04:05.000Z"
)

// sentinel stands in for every volatile var when rendering the skeleton that
// the file on disk is compared against. It holds NUL bytes so it cannot
// collide with a real value: every var type rejects control characters.
const sentinel = "\x00systemcore-volatile\x00"

// rendered is one render of a service's template: the content to write, and
// the fixed segments a file on disk must consist of to be in sync with it.
type rendered struct {
	content []byte
	fixed   []string
}

// render executes the template twice from one parse: once with the real
// update_time for writing, once with the sentinel for comparing.
//
// missingkey=error makes a misspelled var fail here, rather than writing
// "<no value>" into a daemon's config. Optional vars are guarded in the
// template with {{if index . "key"}}, the one form that is safe for both an
// empty value and an absent key under that option.
func (v *Service) render(vars map[string]any) (rendered, error) {
	raw, err := os.ReadFile(v.spec.Template)
	if err != nil {
		return rendered{}, fmt.Errorf("service.%s: read template: %w", v.name, err)
	}
	tpl, err := template.New(filepath.Base(v.spec.Template)).Option("missingkey=error").Parse(string(raw))
	if err != nil {
		return rendered{}, fmt.Errorf("service.%s: parse template %s: %w", v.name, v.spec.Template, err)
	}
	exec := func(updateTime string) (string, error) {
		data := maps.Clone(vars)
		if data == nil {
			data = map[string]any{}
		}
		data[updateTimeVar] = updateTime
		var b bytes.Buffer
		if err := tpl.Execute(&b, data); err != nil {
			return "", fmt.Errorf("service.%s: render template %s: %w", v.name, v.spec.Template, err)
		}
		return b.String(), nil
	}
	content, err := exec(v.m.now().UTC().Format(updateTimeLayout))
	if err != nil {
		return rendered{}, err
	}
	skeleton, err := exec(sentinel)
	if err != nil {
		return rendered{}, err
	}
	return rendered{content: []byte(content), fixed: strings.Split(skeleton, sentinel)}, nil
}

// matches reports whether disk is this render up to its volatile values.
//
// The fixed segments must make up the whole file, in order, with each gap
// between them — where a volatile value was — confined to one line. Both ends
// are anchored, so a line appended to the file, or a hand-edited sysLocation,
// is drift.
func (r rendered) matches(disk []byte) bool {
	if disk == nil {
		return false
	}
	s := string(disk)
	if !strings.HasPrefix(s, r.fixed[0]) {
		return false
	}
	return matchRest(s[len(r.fixed[0]):], r.fixed[1:])
}

// matchRest matches rest against a volatile gap followed by segs[0], then
// recurses. A gap may not cross a newline, which also keeps the search to one
// line per gap.
func matchRest(rest string, segs []string) bool {
	if len(segs) == 0 {
		return rest == ""
	}
	limit := strings.IndexByte(rest, '\n')
	if limit < 0 {
		limit = len(rest)
	}
	for i := 0; i <= limit; i++ {
		if strings.HasPrefix(rest[i:], segs[0]) && matchRest(rest[i+len(segs[0]):], segs[1:]) {
			return true
		}
	}
	return false
}
