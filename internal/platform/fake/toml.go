package fake

import "strings"

// DeepTOML is the five ways a TOML document can nest n deep, by what nests.
// With a table, an array, an inline table and a dotted key are in it, and a
// header goes n levels past it.
func DeepTOML(table string, n int) map[string]string {
	key := strings.Repeat("a.", n-1) + "a"
	in, under := "", ""
	if table != "" {
		in, under = "["+table+"]\n", table+"."
	}
	return map[string]string{
		"array":        in + "x = " + strings.Repeat("[", n) + strings.Repeat("]", n) + "\n",
		"inline table": in + "x = " + strings.Repeat("{a=", n) + "1" + strings.Repeat("}", n) + "\n",
		"table":        "[" + under + key + "]\n",
		"dotted key":   in + key + " = 1\n",
		"array table":  "[[" + under + key + "]]\n",
	}
}
