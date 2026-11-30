package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// maxProblems caps how many problems one load or validation lists.
const maxProblems = 50

// Problems is more than one thing wrong with a file or a payload. Error has
// one problem per line; Unwrap gives them one by one, so errors.Is and
// errors.As see each. A single problem is never wrapped in one: its error
// reads exactly as it would on its own.
type Problems struct {
	errs []error
	// more counts the problems past maxProblems, which are not listed.
	more int
}

func (p *Problems) Error() string {
	lines := make([]string, len(p.errs), len(p.errs)+1)
	for i, err := range p.errs {
		lines[i] = err.Error()
	}
	if p.more > 0 {
		lines = append(lines, fmt.Sprintf("… and %d more problems", p.more))
	}
	return strings.Join(lines, "\n")
}

func (p *Problems) Unwrap() []error { return p.errs }

// List returns err's problems one by one — the listed ones, when err holds a
// Problems — and how many there were in all, listed or not.
func List(err error) ([]error, int) {
	var ps *Problems
	if errors.As(err, &ps) {
		return ps.errs, len(ps.errs) + ps.more
	}
	return []error{err}, 1
}

// problems collects what a validation finds, in the order it finds it.
type problems struct {
	errs []error
	more int
}

// add records err — every problem of it, when it has several — and reports
// whether there was one.
func (ps *problems) add(err error) bool {
	if err == nil {
		return false
	}
	if multi, ok := err.(*Problems); ok {
		ps.errs = append(ps.errs, multi.errs...)
		ps.more += multi.more
		return true
	}
	ps.errs = append(ps.errs, err)
	return true
}

func (ps *problems) addf(format string, args ...any) { ps.add(fmt.Errorf(format, args...)) }

// err is nil, the one problem as it is, or the first maxProblems of several.
func (ps *problems) err() error {
	switch {
	case len(ps.errs) == 0:
		return nil
	case len(ps.errs) == 1 && ps.more == 0:
		return ps.errs[0]
	}
	out := &Problems{errs: ps.errs, more: ps.more}
	if len(out.errs) > maxProblems {
		out.more += len(out.errs) - maxProblems
		out.errs = out.errs[:maxProblems:maxProblems]
	}
	return out
}

// within puts prefix in front of every problem of err, so each line still
// says which file or payload it is about.
func within(prefix string, err error) error {
	if err == nil {
		return nil
	}
	multi, ok := err.(*Problems)
	if !ok {
		return fmt.Errorf("%s: %w", prefix, err)
	}
	out := &Problems{errs: make([]error, len(multi.errs)), more: multi.more}
	for i, e := range multi.errs {
		out.errs[i] = fmt.Errorf("%s: %w", prefix, e)
	}
	return out
}

// tomlProblems turns a decode error into ones that say where: each key the
// struct does not have, with its whole path and line, or for anything else —
// a syntax error, a value of the wrong type — the line and column. A syntax
// error stops the parser, so it is only ever the first one.
func tomlProblems(err error) error {
	if err == nil {
		return nil
	}
	var missing *toml.StrictMissingError
	if errors.As(err, &missing) {
		var ps problems
		for _, e := range missing.Errors {
			row, _ := e.Position()
			ps.addf("line %d: unknown key %q", row, strings.Join(e.Key(), "."))
		}
		return ps.err()
	}
	var decode *toml.DecodeError
	if errors.As(err, &decode) {
		row, col := decode.Position()
		if key := decode.Key(); len(key) > 0 {
			return fmt.Errorf("line %d, column %d: key %q: %w", row, col, strings.Join(key, "."), err)
		}
		return fmt.Errorf("line %d, column %d: %w", row, col, err)
	}
	return err
}
