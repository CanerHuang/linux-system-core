package platform_test

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2/unstable"

	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
)

// TestTOMLDepthLimit: MaxTOMLDepth levels pass, one more is refused with its
// line, each way there is to nest.
func TestTOMLDepthLimit(t *testing.T) {
	for shape, doc := range fake.DeepTOML("", platform.MaxTOMLDepth) {
		if err := platform.CheckTOML([]byte(doc)); err != nil {
			t.Errorf("%s at the limit: %v", shape, err)
		}
	}
	for shape, doc := range fake.DeepTOML("", platform.MaxTOMLDepth+1) {
		err := platform.CheckTOML([]byte("# one\nb = 2\n" + doc))
		want := "line 3: a key has more than 32 levels"
		if shape == "array" || shape == "inline table" {
			want = "line 3: arrays and inline tables are nested more than 32 deep"
		}
		if fmt.Sprint(err) != want {
			t.Errorf("%s past the limit: got %v, want %s", shape, err, want)
		}
	}
}

// TestTOMLDepthEachOnItsOwn: the limit is each key's and each value's; what
// ended does not count, and a key inside a value counts from one again.
func TestTOMLDepthEachOnItsOwn(t *testing.T) {
	key := strings.Repeat("a.", platform.MaxTOMLDepth-1) + "a"
	nested := strings.Repeat("[", platform.MaxTOMLDepth) + strings.Repeat("]", platform.MaxTOMLDepth)
	for name, doc := range map[string]string{
		"many keys":             strings.Repeat(key+" = 1\n", 3),
		"many tables":           strings.Repeat("[["+key+"]]\n", 3),
		"many values":           "x = " + nested + "\ny = " + nested + "\nz = [" + strings.Repeat("[1], ", 100) + "]\n",
		"keys in a value":       "x = {" + key + " = 1, b." + key[2:] + " = [1.5, 2.5], c = 1}\n",
		"a value after a table": "[" + key + "]\nx = " + nested + "\n",
		"a multi-line array":    "x = [\n" + strings.Repeat("  [1, 2], # ]]]]\n", 100) + "]\n",
		"nothing":               "",
		"crlf":                  "a = [\r\n1,\r\n]\r\n[b.c]\r\n",
	} {
		if err := platform.CheckTOML([]byte(doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A key in a value counts too, and so does a key written over blanks and
	// quotes.
	for name, doc := range map[string]string{
		"key in an inline table":        "x = {" + key + ".b = 1}\n",
		"second key in an inline table": "x = [{b = 1, c = {}, " + key + ".b = 1}]\n",
		"blanks around the dots":        strings.ReplaceAll(key, ".", " \t. ") + ".b = 1\n",
		"quoted":                        `"a".` + strings.ReplaceAll(key, "a", `'a'`) + " = 1\n",
		"indented table":                " \t[ " + key + ".b ]\n",
		"array over lines":              "x = [\n" + strings.Repeat("[\n", platform.MaxTOMLDepth) + "\n",
	} {
		if err := platform.CheckTOML([]byte(doc)); err == nil {
			t.Errorf("%s was let through", name)
		}
	}
}

// TestTOMLDepthCountsThePrefix: a header's levels are all of it, and a key
// under it, and a value, are counted from one.
func TestTOMLDepthCountsThePrefix(t *testing.T) {
	const under = "service.x.vars"
	key := func(part string, n int) string { return strings.Repeat(part+".", n-1) + part }
	header := "[" + under + "." + key("a", platform.MaxTOMLDepth-3) + "]\n"
	dotted := key("b", platform.MaxTOMLDepth) + " = "
	deep := strings.Repeat("[", platform.MaxTOMLDepth/2) + strings.Repeat("{a=", platform.MaxTOMLDepth/2) + "1" +
		strings.Repeat("}", platform.MaxTOMLDepth/2) + strings.Repeat("]", platform.MaxTOMLDepth/2)
	if err := platform.CheckTOML([]byte(header + dotted + deep + "\n")); err != nil {
		t.Errorf("each at the limit: %v", err)
	}
	for _, doc := range []string{
		"[" + under + "." + key("a", platform.MaxTOMLDepth-2) + "]\n",
		header + "b." + dotted + "1\n",
		header + "x = [" + deep + "]\n",
		header + "x = [{" + dotted + "1, b." + dotted + "1}]\n",
	} {
		if err := platform.CheckTOML([]byte(doc)); err == nil || strings.Contains(err.Error(), "a.a") || len(err.Error()) > 80 {
			t.Errorf("%.80q: %v", doc, err)
		}
	}
}

// TestTOMLDepthSkipsStringsAndComments: brackets, dots and quotes in them are
// text.
func TestTOMLDepthSkipsStringsAndComments(t *testing.T) {
	deep := strings.Repeat("[{a.", 100)
	for _, doc := range []string{
		`x = "` + deep + `"`,
		`x = '` + deep + `'`,
		`x = "\"` + deep + `\\"`,
		`x = '\'` + "\ny = 1\n# " + deep,
		"x = \"\"\"\n" + deep + "\n\"\\\"\"\" " + deep + "\"\"\"\ny = [1]",
		"x = '''\n" + deep + "\n'' " + deep + "'''\ny = [1]",
		`x = """a"""""` + "\n" + `y = "` + deep + `"`,
		`x = ''''a'''''` + "\n" + `y = '` + deep + `'`,
		`"` + deep + `" = 1`,
		`'` + deep + `'."` + deep + `" = 1`,
		`[a."` + deep + `"]`,
		`x = {"` + deep + `" = "` + deep + `"}`,
		"# " + deep,
		"x = [ # " + deep + "\n1]\n",
		"x = 1 # " + deep + "\n[a] # " + deep,
		`x = "` + deep + "\ny = 1\n",
	} {
		if err := platform.CheckTOML([]byte(doc)); err != nil {
			t.Errorf("%.60q: %v", doc, err)
		}
	}
	// What follows a string still counts.
	for _, before := range []string{`""`, `''`, `""""""`, `''''''`, `"\\"`, `"""a"""""`, `'''a''''`, "\"\"\"\\\"\"\"\""} {
		doc := "x = [" + before + ", " + strings.Repeat("[", platform.MaxTOMLDepth)
		if err := platform.CheckTOML([]byte(doc)); err == nil {
			t.Errorf("%q: what follows the string was not counted", before)
		}
	}
}

// TestTOMLVeryDeep: two hundred thousand levels, closed and not, are refused
// without memory to speak of; three million are past the size limit.
func TestTOMLVeryDeep(t *testing.T) {
	const n = 200_000
	docs := fake.DeepTOML("", n)
	docs["array, not closed"] = "x = " + strings.Repeat("[", n)
	docs["inline table, not closed"] = "x = " + strings.Repeat("{a=", n)
	docs["table, not closed"] = "[" + strings.Repeat("a.", n)
	docs["array table, not closed"] = "[[" + strings.Repeat("a.", n)
	for shape, doc := range docs {
		raw := []byte(doc)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err := platform.CheckTOML(raw)
		runtime.ReadMemStats(&after)
		if err == nil || !strings.HasPrefix(err.Error(), "line 1: ") {
			t.Errorf("%s: %v", shape, err)
		}
		if used := after.TotalAlloc - before.TotalAlloc; used > 1<<20 {
			t.Errorf("%s: took %d bytes", shape, used)
		}
	}
	for shape, doc := range fake.DeepTOML("", 3_000_000) {
		err := platform.CheckTOML([]byte(doc))
		if want := fmt.Sprintf("%d bytes, more than the 1048576 allowed", len(doc)); fmt.Sprint(err) != want {
			t.Errorf("%s, three million: %v", shape, err)
		}
	}
}

// TestTakeoverRecordTooDeep: a record nested very deep is an error as any
// other that does not parse, and nothing writes over it.
func TestTakeoverRecordTooDeep(t *testing.T) {
	for shape, doc := range fake.DeepTOML("", 200_000) {
		l := platform.NewTakeoverLog(t.TempDir())
		if err := os.WriteFile(l.Path(), []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := l.Load(); err == nil || !strings.HasPrefix(err.Error(), l.Path()+": line 1: ") {
			t.Errorf("%s: Load: %v", shape, err)
		}
		if err := l.Unit("networking.service", platform.UnitMasked); err == nil {
			t.Errorf("%s: recorded into it", shape)
		}
		if got, err := os.ReadFile(l.Path()); err != nil || string(got) != doc {
			t.Errorf("%s: the record changed (%v)", shape, err)
		}
	}
}

// FuzzTOMLDepth holds the check against go-toml's own parser: of a document
// the parser takes, the check refuses exactly those that go past the limit,
// and of one it does not, it refuses any that went past the limit before the
// parser gave up.
func FuzzTOMLDepth(f *testing.F) {
	for _, n := range []int{1, platform.MaxTOMLDepth, platform.MaxTOMLDepth + 1} {
		for _, doc := range fake.DeepTOML("", n) {
			f.Add(doc)
		}
	}
	for _, doc := range []string{
		"a.\"b.c\".'d]' = {x.y = [1, {z = \"\"\"\\\"[{\"\"\"}], w = '''[''''} # [[\n[[q . \"r\"]]\nt = 1979-05-27T07:32:00.5Z\n",
		"a = [\n  1.5, # ]\n  \"x\\\\\",\n]\r\n[b]\r\nc = {\n d = 1, # }\n}\n",
		"x = \"abc\ny = [[[[",
		"x = [1, 2\n[t]\ny = {a = 1\nz = 3\n",
	} {
		f.Add(doc)
		f.Add(strings.Repeat("[", platform.MaxTOMLDepth) + doc)
		f.Add("k = " + strings.Repeat("[", platform.MaxTOMLDepth-1) + doc)
		f.Add("k = " + strings.Repeat("{"+strings.Repeat("a.", 20)+"b=", platform.MaxTOMLDepth) + "\n" + doc)
	}
	f.Fuzz(func(t *testing.T, doc string) {
		if len(doc) > 1<<16 {
			return
		}
		levels, depth, perr := measureTOML([]byte(doc))
		deep := levels > platform.MaxTOMLDepth || depth > platform.MaxTOMLDepth
		err := platform.CheckTOML([]byte(doc))
		switch {
		case deep && err == nil:
			t.Errorf("a key of %d levels, values %d deep, let through: %q", levels, depth, doc)
		case perr == nil && !deep && err != nil:
			t.Errorf("a key of %d levels, values %d deep, refused: %v: %q", levels, depth, err, doc)
		}
	})
}

// measureTOML is how deep the expressions go-toml's parser takes are, and
// the parser's error, if it gives up.
func measureTOML(raw []byte) (levels, depth int, err error) {
	var value func(n *unstable.Node, at int)
	key := func(it unstable.Iterator) {
		n := 0
		for it.Next() {
			n++
		}
		levels = max(levels, n)
	}
	value = func(n *unstable.Node, at int) {
		switch n.Kind {
		case unstable.Array:
			depth = max(depth, at+1)
			for it := n.Children(); it.Next(); {
				value(it.Node(), at+1)
			}
		case unstable.InlineTable:
			depth = max(depth, at+1)
			for it := n.Children(); it.Next(); {
				key(it.Node().Key())
				value(it.Node().Value(), at+1)
			}
		}
	}
	p := unstable.Parser{}
	p.Reset(raw)
	for p.NextExpression() {
		e := p.Expression()
		key(e.Key())
		if e.Kind == unstable.KeyValue {
			value(e.Value(), 0)
		}
	}
	if perr := p.Error(); perr != nil {
		return levels, depth, errors.New(perr.Error())
	}
	return levels, depth, nil
}
