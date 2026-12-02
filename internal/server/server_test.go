package server_test

import (
	"context"
	"io/fs"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	"systemcore/internal/config"
	"systemcore/internal/server"
)

// params is a TCP + unix socket configuration on a loopback port and a socket
// under dir. Port 0 is refused by config validation but is what a test needs.
func params(dir string) config.GRPCParams {
	return config.GRPCParams{
		Listen:         "127.0.0.1:0",
		UnixSocket:     filepath.Join(dir, "grpc.sock"),
		UnixSocketMode: "0660",
		Keepalive: config.KeepaliveParams{
			Time:    config.NewDuration(10 * time.Second),
			Timeout: config.NewDuration(3 * time.Second),
			MinTime: config.NewDuration(5 * time.Second),
		},
	}
}

// registerHealth stands in for the real service set and counts its calls.
func registerHealth(calls *int) func(*grpc.Server) {
	return func(s *grpc.Server) {
		*calls++
		healthpb.RegisterHealthServer(s, health.NewServer())
	}
}

// start builds and serves, and shuts down at the end of the test.
func start(t *testing.T, p config.GRPCParams, register func(*grpc.Server)) *server.Server {
	t.Helper()
	srv, err := server.New(p, register)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	go srv.Serve()
	t.Cleanup(func() { srv.Shutdown(context.Background()) })
	return srv
}

func dialUnix(t *testing.T, path string) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient("unix://"+path, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func dialTCP(t *testing.T, addr net.Addr) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient(addr.String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func healthCheck(conn *grpc.ClientConn) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	return err
}

func TestBothListenersServeTheSameServices(t *testing.T) {
	p := params(t.TempDir())
	var calls int
	srv := start(t, p, registerHealth(&calls))

	if calls != 2 {
		t.Errorf("register was called %d times, want once per server (2)", calls)
	}
	if err := healthCheck(dialTCP(t, srv.TCPAddr())); err != nil {
		t.Errorf("TCP: %v", err)
	}
	if err := healthCheck(dialUnix(t, p.UnixSocket)); err != nil {
		t.Errorf("unix socket: %v", err)
	}
}

func TestEitherListenerAlone(t *testing.T) {
	p := params(t.TempDir())
	p.UnixSocket = ""
	var calls int
	srv := start(t, p, registerHealth(&calls))
	if calls != 1 || srv.TCPAddr() == nil {
		t.Errorf("TCP only: register called %d times, TCPAddr %v", calls, srv.TCPAddr())
	}

	p = params(t.TempDir())
	p.Listen = ""
	calls = 0
	srv = start(t, p, registerHealth(&calls))
	if calls != 1 || srv.TCPAddr() != nil {
		t.Errorf("socket only: register called %d times, TCPAddr %v", calls, srv.TCPAddr())
	}
	if err := healthCheck(dialUnix(t, p.UnixSocket)); err != nil {
		t.Errorf("socket only: %v", err)
	}
}

// TestUnixSocketIsUnencryptedWhileTCPIsTLS: TLS belongs to the TCP listener
// only, which is why each listener has its own grpc.Server.
func TestUnixSocketIsUnencryptedWhileTCPIsTLS(t *testing.T) {
	pki := newPKI(t)
	p := params(t.TempDir())
	p.TLS = config.TLSParams{Mode: config.TLSModeTLS, Cert: pki.serverCert, Key: pki.serverKey}
	var calls int
	srv := start(t, p, registerHealth(&calls))

	if code := status.Code(healthCheck(dialTCP(t, srv.TCPAddr()))); code != codes.Unavailable {
		t.Errorf("plaintext client on the TLS listener: got %s, want %s", code, codes.Unavailable)
	}
	if err := healthCheck(dialUnix(t, p.UnixSocket)); err != nil {
		t.Errorf("plaintext client on the unix socket: %v", err)
	}
}

func TestUnixSocketPermissions(t *testing.T) {
	dir := t.TempDir()
	p := params(dir)
	p.Listen = ""
	p.UnixSocketMode = "0640"
	p.UnixSocketGroup = ownGroupName(t)
	var calls int
	start(t, p, registerHealth(&calls))

	info, err := os.Lstat(p.UnixSocket)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Type() != fs.ModeSocket {
		t.Errorf("%s is %s, want a socket", p.UnixSocket, info.Mode())
	}
	if got := info.Mode().Perm(); got != 0o640 {
		t.Errorf("mode = %#o, want 0640", got)
	}
	if gid := info.Sys().(*syscall.Stat_t).Gid; int(gid) != os.Getgid() {
		t.Errorf("gid = %d, want %d", gid, os.Getgid())
	}
	// The temporary name it was bound under must not be left behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("socket directory holds %d entries, want only the socket: %v", len(entries), entries)
	}
}

func TestStaleSocketIsReplaced(t *testing.T) {
	p := params(t.TempDir())
	p.Listen = ""
	// A socket file nobody is listening on, as a crashed run leaves it.
	lis, err := net.Listen("unix", p.UnixSocket)
	if err != nil {
		t.Fatal(err)
	}
	lis.(*net.UnixListener).SetUnlinkOnClose(false)
	lis.Close()

	var calls int
	start(t, p, registerHealth(&calls))
	if err := healthCheck(dialUnix(t, p.UnixSocket)); err != nil {
		t.Errorf("after replacing a stale socket: %v", err)
	}
}

// TestNonSocketIsNotRemoved: the daemon only deletes what it could have
// created. A file or directory at the socket path is somebody else's.
// TestMissingSocketDirectoryIsExplained: run by hand, the daemon has no
// RuntimeDirectory made for it, and the error has to say what to do.
func TestMissingSocketDirectoryIsExplained(t *testing.T) {
	p := params(t.TempDir())
	p.UnixSocket = filepath.Join(t.TempDir(), "systemcore", "systemcore.sock")
	var calls int
	srv, err := server.New(p, registerHealth(&calls))
	if err == nil {
		srv.Shutdown(context.Background())
		t.Fatal("New succeeded without the socket's directory")
	}
	if !strings.Contains(err.Error(), "does not exist; systemd creates it from the unit's RuntimeDirectory") {
		t.Errorf("err = %v", err)
	}
}

func TestNonSocketIsNotRemoved(t *testing.T) {
	for _, tc := range []struct {
		name   string
		create func(path string) error
	}{
		{"regular file", func(path string) error { return os.WriteFile(path, []byte("keep me"), 0o644) }},
		{"directory", func(path string) error { return os.Mkdir(path, 0o755) }},
	} {
		p := params(t.TempDir())
		if err := tc.create(p.UnixSocket); err != nil {
			t.Fatal(err)
		}
		var calls int
		srv, err := server.New(p, registerHealth(&calls))
		if err == nil {
			srv.Shutdown(context.Background())
			t.Errorf("%s at the socket path: New succeeded, want an error", tc.name)
			continue
		}
		if _, serr := os.Lstat(p.UnixSocket); serr != nil {
			t.Errorf("%s at the socket path was removed: %v", tc.name, serr)
		}
	}
}

func TestShutdownRemovesOnlyItsOwnSocket(t *testing.T) {
	p := params(t.TempDir())
	var calls int
	srv, err := server.New(p, registerHealth(&calls))
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	srv.Shutdown(context.Background())
	if _, err := os.Lstat(p.UnixSocket); err == nil {
		t.Error("socket file is still there after Shutdown")
	}

	// Something that replaced the socket after bind is not ours to remove.
	p = params(t.TempDir())
	if srv, err = server.New(p, registerHealth(&calls)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p.UnixSocket); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.UnixSocket, []byte("someone else's"), 0o644); err != nil {
		t.Fatal(err)
	}
	srv.Shutdown(context.Background()) // never served: must still close and clean up
	if _, err := os.Lstat(p.UnixSocket); err != nil {
		t.Errorf("a file that replaced the socket was removed: %v", err)
	}
}

// TestShutdownStopsAtDeadline: an open stream holds GracefulStop until it
// ends, so Shutdown has to fall back to a hard stop when its context does.
func TestShutdownStopsAtDeadline(t *testing.T) {
	p := params(t.TempDir())
	p.Listen = ""
	var calls int
	srv, err := server.New(p, registerHealth(&calls))
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()

	stream, err := healthpb.NewHealthClient(dialUnix(t, p.UnixSocket)).
		Watch(context.Background(), &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil { // the stream is now open server-side
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() { srv.Shutdown(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown did not return after its context ended")
	}
	if _, err := stream.Recv(); err == nil {
		t.Error("the open stream survived Shutdown")
	}
}

func ownGroupName(t *testing.T) string {
	t.Helper()
	g, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Fatal(err)
	}
	return g.Name
}
