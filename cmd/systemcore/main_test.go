package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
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
