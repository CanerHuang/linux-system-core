// Package server is the gRPC front end: listeners, server options, and the
// translation between protobuf messages and the domain types.
package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"systemcore/internal/config"
)

// TCPCredentials returns the server options that secure the TCP listener as
// [server.grpc.tls] asks. Plaintext returns none.
//
// It belongs to the TCP server only. The unix socket's trust boundary is the
// socket file's permissions, and credentials are a grpc.Server-wide option, so
// the socket gets a server of its own that never carries these.
//
// The files are loaded here once, and a certificate that does not parse is an
// error the caller is expected to treat as fatal: it is returned before
// anything listens, and a daemon that came up in plaintext because its
// certificate was broken would be the silent downgrade the explicit mode
// exists to prevent. After that each handshake picks up a cert, key or
// client_ca that has been replaced (see certSource), so a renewed certificate
// needs no restart.
func TCPCredentials(t config.TLSParams) ([]grpc.ServerOption, error) {
	var cfg *tls.Config
	switch mode := t.EffectiveMode(); mode {
	case config.TLSModePlaintext:
		return nil, nil
	case config.TLSModeTLS:
		src, err := newCertSource(t, false)
		if err != nil {
			return nil, err
		}
		cfg = &tls.Config{GetCertificate: src.certificate}
	case config.TLSModeMTLS:
		src, err := newCertSource(t, true)
		if err != nil {
			return nil, err
		}
		cfg = &tls.Config{
			GetCertificate:     src.certificate,
			ClientAuth:         tls.RequireAndVerifyClientCert,
			ClientCAs:          src.pool,
			GetConfigForClient: src.configForClient,
		}
	default:
		// Validate refuses any other value at load time, so this is only
		// reachable with params that skipped it.
		return nil, fmt.Errorf("server.grpc.tls.mode %q is not a known mode", mode)
	}
	return []grpc.ServerOption{grpc.Creds(credentials.NewTLS(cfg))}, nil
}

// stamp is what a file's stat says about which file it is: a file replaced
// in place gets a new mtime or size, one swapped in by rename or by a new
// symbolic link a new inode. A file that cannot be stat'ed has only the
// error.
type stamp struct {
	dev, ino uint64
	mtime    int64
	size     int64
	err      string
}

// settle is how long after its last change a file's stamp is trusted. File
// times come from a coarse clock, so a file rewritten within one tick of the
// last load can look unchanged: the cert written, loaded, and the key
// written a few milliseconds later. Until its files are this old, each
// handshake loads them again.
const settle = 2 * time.Second

// recent reports a stamp of a file changed within settle.
func (s stamp) recent() bool { return s.err == "" && time.Since(time.Unix(0, s.mtime)) < settle }

// stampOf stats path through any symbolic link, so a link ACME points at a
// new file counts as a change.
func stampOf(path string) stamp {
	info, err := os.Stat(path)
	if err != nil {
		return stamp{err: err.Error()}
	}
	st := stamp{mtime: info.ModTime().UnixNano(), size: info.Size()}
	if sys, ok := info.Sys().(*syscall.Stat_t); ok {
		st.dev, st.ino = uint64(sys.Dev), sys.Ino
	}
	return st
}

// certSource holds the TLS files as last loaded, and loads them again when a
// handshake finds them changed — or changed so lately that their stamp
// cannot yet be trusted (settle). Something that does not load — a cert
// renewed before its key, a file half written — leaves the last good one in
// use; the next handshake tries again, and the ERROR is logged once per state
// of the files rather than once per handshake.
type certSource struct {
	t  config.TLSParams
	mu sync.Mutex

	cert         *tls.Certificate
	certAt       [2]stamp // cert and key as loaded
	certFailedAt [2]stamp // cert and key as the last failed load found them

	pool       *x509.CertPool
	poolAt     stamp
	poolFailed stamp
}

func newCertSource(t config.TLSParams, mtls bool) (*certSource, error) {
	s := &certSource{t: t}
	at := [2]stamp{stampOf(t.Cert), stampOf(t.Key)}
	cert, err := tls.LoadX509KeyPair(t.Cert, t.Key)
	if err != nil {
		return nil, fmt.Errorf("server.grpc.tls: load cert %q / key %q: %w", t.Cert, t.Key, err)
	}
	s.cert, s.certAt = &cert, at
	if mtls {
		poolAt := stampOf(t.ClientCA)
		if s.pool, err = loadCAPool(t.ClientCA); err != nil {
			return nil, err
		}
		s.poolAt = poolAt
	}
	return s, nil
}

// certificate is tls.Config.GetCertificate: the server certificate, loaded
// again first when cert or key has changed.
func (s *certSource) certificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	at := [2]stamp{stampOf(s.t.Cert), stampOf(s.t.Key)}
	if at == s.certAt && !at[0].recent() && !at[1].recent() {
		return s.cert, nil
	}
	cert, err := tls.LoadX509KeyPair(s.t.Cert, s.t.Key)
	if err != nil {
		if at != s.certFailedAt {
			s.certFailedAt = at
			log.Error().Err(err).Str("cert", s.t.Cert).Str("key", s.t.Key).
				Msg("server: the TLS certificate changed but does not load; serving the previous one until it does")
		}
		return s.cert, nil
	}
	if !bytes.Equal(cert.Certificate[0], s.cert.Certificate[0]) {
		log.Info().Str("cert", s.t.Cert).Msg("server: TLS certificate reloaded")
	}
	s.cert, s.certAt, s.certFailedAt = &cert, at, [2]stamp{}
	return s.cert, nil
}

// clientCAs is the client CA pool, loaded again first when client_ca has
// changed.
func (s *certSource) clientCAs() *x509.CertPool {
	s.mu.Lock()
	defer s.mu.Unlock()
	at := stampOf(s.t.ClientCA)
	if at == s.poolAt && !at.recent() {
		return s.pool
	}
	pool, err := loadCAPool(s.t.ClientCA)
	if err != nil {
		if at != s.poolFailed {
			s.poolFailed = at
			log.Error().Err(err).Msg("server: the TLS client CA changed but does not load; trusting the previous one until it does")
		}
		return s.pool
	}
	if !pool.Equal(s.pool) {
		log.Info().Str("client_ca", s.t.ClientCA).Msg("server: TLS client CA reloaded")
	}
	s.pool, s.poolAt, s.poolFailed = pool, at, stamp{}
	return s.pool
}

// configForClient is tls.Config.GetConfigForClient for mtls: the client CA
// pool is a field of the config, not a callback, so each handshake gets a
// config with the current one. It offers h2 itself: the config the gRPC
// credentials adjusted is not the one this handshake uses.
func (s *certSource) configForClient(*tls.ClientHelloInfo) (*tls.Config, error) {
	return &tls.Config{
		GetCertificate: s.certificate,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		ClientCAs:      s.clientCAs(),
		NextProtos:     []string{"h2"},
	}, nil
}

// loadCAPool reads the client CA bundle.
//
// AppendCertsFromPEM skips blocks it cannot parse and only reports whether it
// kept at least one, so an empty result is the one failure it can tell us
// about. That is the case that matters: an empty pool would reject every client
// certificate, which looks like a network problem from the client's side
// rather than a configuration one.
func loadCAPool(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("server.grpc.tls.client_ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("server.grpc.tls.client_ca %q holds no PEM certificate", path)
	}
	return pool, nil
}
