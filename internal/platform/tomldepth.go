package platform

import (
	"bytes"
	"fmt"
)

// MaxTOMLDepth is how deep a TOML document systemCore reads may go: the
// levels of a key (a.b.c has three, in a table's header too), and how many
// arrays and inline tables a value is inside of. systemCore's own files stay
// under ten.
const MaxTOMLDepth = 32

// CheckTOMLDepth refuses a document deeper than MaxTOMLDepth, saying on which
// line, and is run before the document is decoded: decoding one a few million
// levels deep takes gigabytes of memory, whoever sent it.
//
// It goes through the document once, keeping nothing but where it is, and
// judges nothing else: what is not TOML is left to the decoder to report.
func CheckTOMLDepth(raw []byte) error {
	var (
		open  [MaxTOMLDepth]byte // the '[' and '{' values the position is in
		depth int
		// key: the position is where a key is, not a value; levels is how
		// many that key has so far.
		key, levels = true, 1
		// start: nothing but blanks on this line yet, outside any value.
		start = true
	)
	tooDeep := func(pos int, what string) error {
		return fmt.Errorf("line %d: %s", bytes.Count(raw[:pos], []byte{'\n'})+1, what)
	}
	push := func(pos int, c byte) error {
		if depth == MaxTOMLDepth {
			return tooDeep(pos, fmt.Sprintf("arrays and inline tables are nested more than %d deep", MaxTOMLDepth))
		}
		open[depth] = c
		depth++
		return nil
	}
	for i := 0; i < len(raw); {
		c := raw[i]
		header := start && c == '['
		start = start && (c == ' ' || c == '\t')
		switch {
		case c == '\n':
			if depth == 0 {
				key, levels, start = true, 1, true
			}
		case c == '#':
			end := bytes.IndexByte(raw[i:], '\n')
			if end < 0 {
				return nil
			}
			i += end
			continue
		case c == '"' || c == '\'':
			i = skipTOMLString(raw, i, !key)
			continue
		case header:
			// "[a.b]" and "[[a.b]]": a key follows, and no value.
			if i+1 < len(raw) && raw[i+1] == '[' {
				i++
			}
		case key && c == '.':
			levels++
			if levels > MaxTOMLDepth {
				return tooDeep(i, fmt.Sprintf("a key has more than %d levels", MaxTOMLDepth))
			}
		case key && c == '=':
			key = false
		case c == '}' && depth > 0 && open[depth-1] == '{':
			depth--
			key = false
		case key:
		case c == '[':
			if err := push(i, c); err != nil {
				return err
			}
		case c == ']' && depth > 0 && open[depth-1] == '[':
			depth--
		case c == '{':
			if err := push(i, c); err != nil {
				return err
			}
			key, levels = true, 1
		case c == ',' && depth > 0 && open[depth-1] == '{':
			key, levels = true, 1
		}
		i++
	}
	return nil
}

// skipTOMLString returns where the string that starts at i ends: past its
// closing quotes, or at the newline, or the end of raw, that cuts it off.
// Only a value can be a multi-line string.
func skipTOMLString(raw []byte, i int, multiline bool) int {
	quote := raw[i]
	if multiline && bytes.HasPrefix(raw[i:], []byte{quote, quote, quote}) {
		for i += 3; i < len(raw); i++ {
			switch {
			case quote == '"' && raw[i] == '\\':
				i++
			case bytes.HasPrefix(raw[i:], []byte{quote, quote, quote}):
				i += 3
				// Up to two more quotes right after are the string's last
				// characters.
				for extra := 0; extra < 2 && i < len(raw) && raw[i] == quote; extra++ {
					i++
				}
				return i
			}
		}
		return len(raw)
	}
	for i++; i < len(raw) && raw[i] != '\n'; i++ {
		switch {
		case raw[i] == quote:
			return i + 1
		case quote == '"' && raw[i] == '\\' && i+1 < len(raw) && raw[i+1] != '\n':
			i++
		}
	}
	return min(i, len(raw))
}
