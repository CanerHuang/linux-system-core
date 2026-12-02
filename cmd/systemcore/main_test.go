package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"systemcore/internal/platform/fake"
)

// TestMain runs the daemon itself when the test binary is started with
// SYSTEMCORE_MAIN set to its arguments.
func TestMain(m *testing.M) {
	if args := os.Getenv("SYSTEMCORE_MAIN"); args != "" {
		os.Args = append([]string{"systemcore"}, strings.Fields(args)...)
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// runDaemon starts the daemon with a params file and a setting path in a
// temporary directory, from the project root, and returns its output and exit
// code. A load that fails exits before anything touches the host.
func runDaemon(t *testing.T, params string) (string, int) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "systemcore.toml")
	if err := os.WriteFile(path, []byte(params), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0])
	cmd.Dir = "../.."
	cmd.Env = append(os.Environ(), "SYSTEMCORE_MAIN=-config "+path+" -setting "+filepath.Join(dir, "setting.toml"))
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), code
}

func shippedWith(t *testing.T, edit func(string) string) string {
	t.Helper()
	raw, err := os.ReadFile("../../conf/systemcore.toml")
	if err != nil {
		t.Fatal(err)
	}
	return edit(string(raw))
}

// TestLoadProblemsAreLinesOfTheirOwn: every problem is an ERROR line, and the
// last line is the FTL with how many there were.
func TestLoadProblemsAreLinesOfTheirOwn(t *testing.T) {
	params := shippedWith(t, func(s string) string {
		s = regexp.MustCompile(`(?m)^listen\s*=.*$`).ReplaceAllString(s, `listen = ""`)
		s = regexp.MustCompile(`(?m)^unix_socket\s*=.*$`).ReplaceAllString(s, `unix_socket = ""`)
		return strings.Replace(s, "[server.grpc]\n", "[server.grpc]\nlisen = \":30051\"\n", 1)
	})
	out, code := runDaemon(t, params)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var errs []string
	for _, l := range lines {
		if strings.Contains(l, " ERR ") {
			errs = append(errs, l)
		}
	}
	last := lines[len(lines)-1]
	if code != 1 || len(errs) != 2 || !strings.Contains(last, " FTL load configuration") || !strings.Contains(last, "problems=2") ||
		!strings.Contains(errs[0], `unknown key \"server.grpc.lisen\"`) ||
		!strings.Contains(errs[1], "server.grpc.listen and server.grpc.unix_socket are both empty") {
		t.Errorf("exit %d:\n%s", code, out)
	}
}

// TestOneLoadProblemIsTheFatalLineAlone: as before, one problem is the FTL
// line with it, and no ERROR line.
func TestOneLoadProblemIsTheFatalLineAlone(t *testing.T) {
	params := shippedWith(t, func(s string) string {
		return regexp.MustCompile(`(?m)^listen\s*=.*$`).ReplaceAllString(s, `listen = "nowhere"`)
	})
	out, code := runDaemon(t, params)
	if code != 1 || strings.Contains(out, " ERR ") || !strings.Contains(out, " FTL load configuration") ||
		!strings.Contains(out, `server.grpc.listen \"nowhere\" must be host:port`) || strings.Contains(out, "problems=") {
		t.Errorf("exit %d:\n%s", code, out)
	}
}

// TestTooDeepFilesAreLoadProblems: a file nested millions deep is a load
// problem as any other, at startup and for -check: one line on it, exit 1.
func TestTooDeepFilesAreLoadProblems(t *testing.T) {
	params := checkParams(t, nil)
	raw, err := os.ReadFile(params)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, doc string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	try := func(what, args string) {
		t.Helper()
		out, code := runMain(t, args)
		if code != 1 || !strings.Contains(out, ": line ") || len(out) > 2000 ||
			strings.Contains(out, "stack overflow") || strings.Contains(out, "a.a.a") {
			t.Errorf("%s: exit %d, %d bytes: %.500s", what, code, len(out), out)
		}
	}
	none := filepath.Join(dir, "none.toml")
	for shape, doc := range fake.DeepTOML("service.snmp.vars", 3_000_000) {
		setting := write("setting.toml", doc)
		try(shape+" setting -check", "-check -config "+params+" -setting "+setting)
		try(shape+" setting", "-config "+params+" -setting "+setting)
		top := write("setting-top.toml", fake.DeepTOML("", 3_000_000)[shape])
		try(shape+" setting at the top -check", "-check -config "+params+" -setting "+top)
	}
	for shape, doc := range fake.DeepTOML("default_setting.service.snmp.vars", 3_000_000) {
		deep := write("params.toml", string(raw)+"\n"+doc)
		try(shape+" params -check", "-check -config "+deep+" -setting "+none)
		try(shape+" params", "-config "+deep+" -setting "+none)
	}
}
