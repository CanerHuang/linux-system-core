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

// MaxTOMLItems is how many table headers, keys and array values a TOML
// document systemCore reads may have, all told. The decoder checks a key
// against the others at its level one by one, so its time grows with the
// square of how many there are. A setting with a thousand VLANs has six
// thousand; the shipped params file under two hundred.
const MaxTOMLItems = 20000

// MaxTOMLSize is how large, in bytes, a TOML document systemCore reads may
// be. The decoder's report of a key it does not know goes through the whole
// document again, so the time a document full of them takes grows with its
// size as well as with how many there are; at this size and MaxTOMLItems it
// is seconds.
const MaxTOMLSize = 1 << 20

// CheckTOML refuses a document larger than MaxTOMLSize, deeper than
// MaxTOMLDepth, or with more than MaxTOMLItems table headers, keys and array
// values, saying on which line for the last two. It is run before the
// document is decoded: decoding one a few million levels deep takes
// gigabytes of memory, and one with many keys it does not know minutes of a
// CPU, whoever sent it.
//
// What counts as one: a table header ([a.b] or [[a]]); a key, a.b.c = 1 as
// well as a key inside an inline table; an element of an array, at any
// depth. Nothing inside a string or a comment counts.
//
// It goes through the document once, keeping nothing but where it is and the
// count, and judges nothing else: what is not TOML is left to the decoder to
// report.
func CheckTOML(raw []byte) error {
	if len(raw) > MaxTOMLSize {
		return fmt.Errorf("%d bytes, more than the %d allowed", len(raw), MaxTOMLSize)
	}
	var (
		open  [MaxTOMLDepth]byte // the '[' and '{' values the position is in
		depth int
		// element: for each '[' open, the next value starts an element.
		element [MaxTOMLDepth]bool
		// key: the position is where a key is, not a value; levels is how
		// many that key has so far.
		key, levels = true, 1
		// start: nothing but blanks on this line yet, outside any value.
		start = true
		items int
	)
	refuse := func(pos int, what string) error {
		return fmt.Errorf("line %d: %s", bytes.Count(raw[:pos], []byte{'\n'})+1, what)
	}
	count := func(pos int) error {
		if items++; items > MaxTOMLItems {
			return refuse(pos, fmt.Sprintf("more than %d keys, tables and array values", MaxTOMLItems))
		}
		return nil
	}
	// value counts the value that starts at pos when it is an array's
	// element.
	value := func(pos int) error {
		if depth == 0 || open[depth-1] != '[' || !element[depth-1] {
			return nil
		}
		element[depth-1] = false
		return count(pos)
	}
	push := func(pos int, c byte) error {
		if depth == MaxTOMLDepth {
			return refuse(pos, fmt.Sprintf("arrays and inline tables are nested more than %d deep", MaxTOMLDepth))
		}
		open[depth] = c
		element[depth] = c == '['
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
			if !key {
				if err := value(i); err != nil {
					return err
				}
			}
			i = skipTOMLString(raw, i, !key)
			continue
		case header:
			// "[a.b]" and "[[a.b]]": a key follows, and no value.
			if err := count(i); err != nil {
				return err
			}
			if i+1 < len(raw) && raw[i+1] == '[' {
				i++
			}
		case key && c == '.':
			levels++
			if levels > MaxTOMLDepth {
				return refuse(i, fmt.Sprintf("a key has more than %d levels", MaxTOMLDepth))
			}
		case key && c == '=':
			if err := count(i); err != nil {
				return err
			}
			key = false
		case c == '}' && depth > 0 && open[depth-1] == '{':
			depth--
			key = false
		case key:
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
		case c == '[':
			if err := value(i); err != nil {
				return err
			}
			if err := push(i, c); err != nil {
				return err
			}
		case c == ']' && depth > 0 && open[depth-1] == '[':
			depth--
		case c == '{':
			if err := value(i); err != nil {
				return err
			}
			if err := push(i, c); err != nil {
				return err
			}
			key, levels = true, 1
		case c == ',' && depth > 0 && open[depth-1] == '{':
			key, levels = true, 1
		case c == ',' && depth > 0 && open[depth-1] == '[':
			element[depth-1] = true
		default:
			// The first character of a bare value: a number, a date, true or
			// false.
			if err := value(i); err != nil {
				return err
			}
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
