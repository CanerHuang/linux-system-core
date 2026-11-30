// Command systemcorectl talks to the systemcore daemon over gRPC: it shows
// what the daemon manages and makes the everyday changes.
//
// It connects to the daemon's unix socket unless told to use TCP, where it can
// speak TLS and present a client certificate for mTLS. Output is a table, or
// with --json the response as the API returns it.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	api "systemcore/pkg/api/v1"
)

// defaultSocket is where the daemon's unix socket goes when
// [server.grpc].unix_socket puts it in the unit's RuntimeDirectory.
const defaultSocket = "/run/systemcore/systemcore.sock"

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, isTerminal(os.Stdin))) }

// isTerminal reports whether f is a terminal someone can type an answer at.
func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

// options are the global flags, given before the command.
type options struct {
	unix       string
	addr       string
	tls        bool
	caCert     string
	cert       string
	key        string
	serverName string
	timeout    time.Duration
	json       bool
}

// usageError is a mistake in how the command was called, which exits 2
// rather than 1.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, args ...any) error { return usageError{fmt.Sprintf(format, args...)} }

// run is main without the exit, so tests can drive it. terminal says whether
// stdin is one, which is where a confirmation is answered.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer, terminal bool) int {
	fs := flag.NewFlagSet("systemcorectl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o options
	fs.StringVar(&o.unix, "unix", defaultSocket, "the daemon's unix socket")
	fs.StringVar(&o.addr, "addr", "", "connect over TCP to `host:port` instead of the unix socket")
	fs.BoolVar(&o.tls, "tls", false, "use TLS on the TCP connection")
	fs.StringVar(&o.caCert, "cacert", "", "PEM `file` of the CA that signed the daemon's certificate (default: the system's)")
	fs.StringVar(&o.cert, "cert", "", "client certificate PEM `file`, for mTLS")
	fs.StringVar(&o.key, "key", "", "client key PEM `file`, for mTLS")
	fs.StringVar(&o.serverName, "server-name", "", "`name` to verify the daemon's certificate against (default: the host in --addr)")
	fs.DurationVar(&o.timeout, "timeout", 30*time.Second, "how long one call may take")
	fs.BoolVar(&o.json, "json", false, "print the response as JSON")
	fs.Usage = func() { usage(stderr, fs) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 || rest[0] == "help" {
		usage(stderr, fs)
		if len(rest) == 0 {
			return 2
		}
		return 0
	}
	cmd, cmdArgs, ok := lookup(rest)
	if !ok {
		fmt.Fprintf(stderr, "systemcorectl: unknown command %q\n\n", strings.Join(rest, " "))
		usage(stderr, fs)
		return 2
	}

	conn, err := dial(o)
	if err != nil {
		fmt.Fprintf(stderr, "systemcorectl: %v\n", err)
		if errors.As(err, new(usageError)) {
			return 2
		}
		return 1
	}
	defer conn.Close()
	c := &cli{api: api.NewSystemCoreAPIClient(conn), health: healthpb.NewHealthClient(conn), out: stdout, o: o, in: stdin, prompt: stderr, terminal: terminal}
	if err := cmd.run(c, cmdArgs); err != nil {
		if errors.As(err, new(usageError)) {
			fmt.Fprintf(stderr, "systemcorectl: %v\n", err)
			commandUsage(stderr, cmd)
			return 2
		}
		if st, ok := status.FromError(err); ok {
			fmt.Fprintf(stderr, "systemcorectl: %s: %s\n", st.Code(), st.Message())
		} else {
			fmt.Fprintf(stderr, "systemcorectl: %v\n", err)
		}
		return 1
	}
	return 0
}

// commandUsage shows how cmd is called, and every command under it: a word
// that is not one of "service"'s gets the list of what is.
func commandUsage(w io.Writer, cmd command) {
	fmt.Fprintf(w, "usage:\n")
	for _, other := range commands {
		if other.name == cmd.name || strings.HasPrefix(other.name, cmd.name+" ") {
			fmt.Fprintf(w, "  systemcorectl [flags] %-28s %s\n", strings.TrimSpace(other.name+" "+other.args), other.help)
		}
	}
}

func usage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintf(w, "usage: systemcorectl [flags] <command> [arguments]\n\ncommands:\n")
	for _, cmd := range commands {
		fmt.Fprintf(w, "  %-32s %s\n", strings.TrimSpace(cmd.name+" "+cmd.args), cmd.help)
	}
	fmt.Fprintf(w, "\nflags:\n")
	fs.PrintDefaults()
}

// dial connects to the unix socket, or to --addr over TCP. The unix socket is
// plaintext: whoever can open the socket file is trusted, and TLS settings
// for it are refused rather than ignored.
func dial(o options) (*grpc.ClientConn, error) {
	if !o.tls && (o.caCert != "" || o.cert != "" || o.key != "" || o.serverName != "") {
		return nil, usagef("--cacert, --cert, --key and --server-name need --tls")
	}
	if o.addr == "" {
		if o.tls {
			return nil, usagef("--tls applies to --addr; the unix socket is plaintext")
		}
		if _, err := os.Stat(o.unix); err != nil {
			return nil, fmt.Errorf("no socket at %s: the daemon is not running, or [server.grpc].unix_socket "+
				"is not set to it; give --unix the right path, or --addr to use TCP", o.unix)
		}
		// Connecting takes write permission on the socket file.
		if err := accessSocket(o.unix); errors.Is(err, unix.EACCES) {
			return nil, fmt.Errorf("no permission to connect to %s: run as root, or as a member of its group %s; "+
				"[server.grpc].unix_socket_group and unix_socket_mode decide who may", o.unix, socketGroup(o.unix))
		}
		return grpc.NewClient("unix://"+o.unix, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}
	creds := insecure.NewCredentials()
	if o.tls {
		cfg, err := tlsConfig(o)
		if err != nil {
			return nil, err
		}
		creds = credentials.NewTLS(cfg)
	}
	return grpc.NewClient(o.addr, grpc.WithTransportCredentials(creds))
}

// accessSocket checks write permission on the socket for the user running
// this; tests replace it.
var accessSocket = func(path string) error { return unix.Access(path, unix.W_OK) }

// socketGroup names the group the socket file belongs to.
func socketGroup(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return "(unknown)"
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "(unknown)"
	}
	gid := strconv.FormatUint(uint64(st.Gid), 10)
	if g, err := user.LookupGroupId(gid); err == nil {
		return g.Name
	}
	return gid
}

func tlsConfig(o options) (*tls.Config, error) {
	cfg := &tls.Config{ServerName: o.serverName, MinVersion: tls.VersionTLS12}
	if o.caCert != "" {
		pem, err := os.ReadFile(o.caCert)
		if err != nil {
			return nil, fmt.Errorf("--cacert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("--cacert %s holds no PEM certificate", o.caCert)
		}
		cfg.RootCAs = pool
	}
	if (o.cert == "") != (o.key == "") {
		return nil, usagef("--cert and --key go together")
	}
	if o.cert != "" {
		pair, err := tls.LoadX509KeyPair(o.cert, o.key)
		if err != nil {
			return nil, fmt.Errorf("--cert / --key: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}
