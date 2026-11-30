package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"

	"systemcore/internal/config"
)

// Server owns the gRPC listeners: TCP, a unix socket, or both.
//
// Each listener gets a grpc.Server of its own, because transport credentials
// are a server-wide option and the two need different ones — TCP carries
// whatever [server.grpc.tls] asks for, the socket never carries any. Both are
// filled in by one register function, so they cannot drift apart in what they
// serve.
type Server struct {
	tcp, unix       *grpc.Server
	tcpLis, unixLis net.Listener

	// socketPath and socketInfo identify the socket file this process created,
	// so shutdown removes that file and nothing that replaced it.
	socketPath string
	socketInfo fs.FileInfo
}

// New builds a server per configured listener and binds it. register is
// called once per server and must register every service — the API, and any
// extras such as health or reflection — so both listeners serve the same set.
//
// Binding here rather than in Serve means everything that can keep the daemon
// from serving — a certificate that does not parse, a port already taken, a
// socket path occupied by something that is not a socket — is reported before
// the caller has started anything it would have to unwind.
func New(p config.GRPCParams, register func(*grpc.Server)) (_ *Server, err error) {
	common := []grpc.ServerOption{
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    p.Keepalive.Time.AsDuration(),
			Timeout: p.Keepalive.Timeout.AsDuration(),
		}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime: p.Keepalive.MinTime.AsDuration(),
			// A client watching nothing may still ping to keep its connection
			// warm; that is not abuse, only pinging faster than MinTime is.
			PermitWithoutStream: true,
		}),
	}

	s := &Server{}
	defer func() {
		if err != nil {
			s.closeListeners()
			s.removeSocket()
		}
	}()

	if p.Listen != "" {
		creds, err := TCPCredentials(p.TLS)
		if err != nil {
			return nil, err
		}
		if s.tcpLis, err = net.Listen("tcp", p.Listen); err != nil {
			return nil, fmt.Errorf("server.grpc.listen %q: %w", p.Listen, err)
		}
		s.tcp = grpc.NewServer(slices.Concat(common, creds)...)
		register(s.tcp)
	}
	if p.UnixSocket != "" {
		if err := s.listenUnix(p); err != nil {
			return nil, fmt.Errorf("server.grpc.unix_socket %q: %w", p.UnixSocket, err)
		}
		s.unix = grpc.NewServer(common...)
		register(s.unix)
	}
	return s, nil
}

// TCPAddr is the bound TCP address, or nil when there is no TCP listener.
func (s *Server) TCPAddr() net.Addr {
	if s.tcpLis == nil {
		return nil
	}
	return s.tcpLis.Addr()
}

// Serve serves every listener and returns once all of them have stopped. If
// one fails, the rest are stopped too: a daemon reachable on only some of the
// listeners it was configured with is not a state worth staying in.
func (s *Server) Serve() error {
	type pair struct {
		srv *grpc.Server
		lis net.Listener
	}
	var pairs []pair
	if s.tcp != nil {
		pairs = append(pairs, pair{s.tcp, s.tcpLis})
	}
	if s.unix != nil {
		pairs = append(pairs, pair{s.unix, s.unixLis})
	}

	errc := make(chan error, len(pairs))
	for _, p := range pairs {
		go func() { errc <- p.srv.Serve(p.lis) }()
	}
	var first error
	for range pairs {
		err := <-errc
		// Shutdown racing ahead of Serve is a stop, not a failure.
		if err == nil || errors.Is(err, grpc.ErrServerStopped) {
			continue
		}
		if first == nil {
			first = err
			for _, srv := range s.servers() {
				srv.Stop()
			}
		}
	}
	return first
}

// Shutdown stops every server gracefully — in-flight RPCs finish, new ones are
// refused — and falls back to a hard stop when ctx ends first, because a
// long-lived stream would otherwise hold GracefulStop open indefinitely. The
// socket file is removed afterwards.
func (s *Server) Shutdown(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		for _, srv := range s.servers() {
			wg.Go(srv.GracefulStop)
		}
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		for _, srv := range s.servers() {
			srv.Stop()
		}
		<-done
	}
	// A server stops only the listeners it was serving, so these are still
	// open if Serve never ran.
	s.closeListeners()
	s.removeSocket()
}

func (s *Server) servers() []*grpc.Server {
	var out []*grpc.Server
	for _, srv := range []*grpc.Server{s.tcp, s.unix} {
		if srv != nil {
			out = append(out, srv)
		}
	}
	return out
}

func (s *Server) closeListeners() {
	for _, lis := range []net.Listener{s.tcpLis, s.unixLis} {
		if lis != nil {
			lis.Close()
		}
	}
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// listenUnix binds the unix socket with its final mode and group already in
// place.
//
// bind creates the socket file with whatever mode the umask leaves, and chmod
// and chown can only follow it. So that the configured path never shows that
// intermediate state, the socket is bound under a temporary name in the same
// directory, given its permissions there, and renamed into place — rename is
// atomic, so a client finds either no socket or the finished one.
func (s *Server) listenUnix(p config.GRPCParams) error {
	path := p.UnixSocket
	mode, err := p.UnixSocketFileMode()
	if err != nil {
		return err
	}
	gid := -1
	if p.UnixSocketGroup != "" {
		g, err := user.LookupGroup(p.UnixSocketGroup)
		if err != nil {
			return err
		}
		if gid, err = strconv.Atoi(g.Gid); err != nil {
			return fmt.Errorf("group %q has non-numeric gid %q", g.Name, g.Gid)
		}
	}

	// Its directory is the unit's RuntimeDirectory, which systemd makes. Run
	// by hand there is nobody to make it, and bind would only say "no such
	// file or directory".
	if dir := filepath.Dir(path); !isDir(dir) {
		return fmt.Errorf("unix socket %s: directory %s does not exist; systemd creates it from the unit's "+
			"RuntimeDirectory, and a daemon started by hand needs it created first", path, dir)
	}
	tmp := tempSocketPath(path)
	for _, f := range []string{path, tmp} {
		if err := clearStaleSocket(f); err != nil {
			return err
		}
	}
	lis, err := net.Listen("unix", tmp)
	if err != nil {
		return err
	}
	ul := lis.(*net.UnixListener)
	// The listener would unlink the name it was bound under on Close, which
	// after the rename is no longer this socket. Removal is done by path and
	// identity in removeSocket instead.
	ul.SetUnlinkOnClose(false)
	fail := func(err error) error {
		ul.Close()
		os.Remove(tmp)
		return err
	}
	if gid >= 0 {
		if err := os.Lchown(tmp, -1, gid); err != nil {
			return fail(err)
		}
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return fail(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fail(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		ul.Close()
		return err
	}
	s.unixLis, s.socketPath, s.socketInfo = ul, path, info
	return nil
}

// tempSocketPath is path with its last character changed. Keeping the length
// means the temporary name fits in sun_path whenever the configured one does,
// which a suffix would not.
func tempSocketPath(path string) string {
	marker := byte('~')
	if path[len(path)-1] == marker {
		marker = '#'
	}
	return path[:len(path)-1] + string(marker)
}

// clearStaleSocket removes a socket an earlier run left at path, which would
// otherwise make bind fail with "address already in use". Anything that is not
// a socket is refused rather than removed: the daemon only deletes what it
// could have created itself.
func clearStaleSocket(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("%q exists and is not a socket (mode %s); not removing it",
			path, info.Mode())
	}
	return os.Remove(path)
}

// removeSocket deletes the socket file this process created, if it is still
// the one at that path.
func (s *Server) removeSocket() {
	if s.socketInfo == nil {
		return
	}
	if info, err := os.Lstat(s.socketPath); err == nil && os.SameFile(info, s.socketInfo) {
		os.Remove(s.socketPath)
	}
	s.socketInfo = nil
}
