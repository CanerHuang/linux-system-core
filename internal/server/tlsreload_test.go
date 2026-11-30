package server_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"

	"systemcore/internal/config"
)

// authority is a CA that issues server and client certificates for the
// reload tests.
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
	pool *x509.CertPool
}

func newAuthority(t *testing.T, name string) *authority {
	t.Helper()
	cert, key, pemBytes := newCA(t, name)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &authority{cert: cert, key: key, pem: pemBytes, pool: pool}
}

func (a *authority) server(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	return issue(t, a.cert, a.key, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "systemcore"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
}

func (a *authority) client(t *testing.T) tls.Certificate {
	t.Helper()
	c, k := issue(t, a.cert, a.key, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "client"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	pair, err := tls.X509KeyPair(c, k)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

// trusting is a client that trusts a and presents cert, if any.
func trusting(a *authority, cert *tls.Certificate) credentials.TransportCredentials {
	cfg := &tls.Config{RootCAs: a.pool}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return credentials.NewTLS(cfg)
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var out bytes.Buffer
	saved := log.Logger
	log.Logger = zerolog.New(&out)
	t.Cleanup(func() { log.Logger = saved })
	return &out
}

// TestCertificateReloadsInPlace: cert and key overwritten in place are
// served from the next handshake on; renewed one file at a time, the old
// pair stays in use until the second lands, with one ERROR in between
// however many handshakes come.
func TestCertificateReloadsInPlace(t *testing.T) {
	logs := captureLog(t)
	dir := t.TempDir()
	one, two := newAuthority(t, "one"), newAuthority(t, "two")
	p := config.TLSParams{Mode: config.TLSModeTLS, Cert: filepath.Join(dir, "cert.pem"), Key: filepath.Join(dir, "key.pem")}
	c, k := one.server(t)
	write(t, p.Cert, c)
	write(t, p.Key, k)
	addr := serve(t, p)
	if got := call(t, addr, trusting(one, nil)); got != codes.Unimplemented {
		t.Fatalf("first certificate: %v", got)
	}

	c, k = two.server(t)
	write(t, p.Cert, c)
	for range 3 {
		if got := call(t, addr, trusting(one, nil)); got != codes.Unimplemented {
			t.Errorf("cert renewed, key not yet: %v, want the old pair still served", got)
		}
	}
	if n := strings.Count(logs.String(), "does not load"); n != 1 {
		t.Errorf("%d ERROR lines for one half-renewed state, want 1:\n%s", n, logs)
	}
	write(t, p.Key, k)
	if got := call(t, addr, trusting(two, nil)); got != codes.Unimplemented {
		t.Errorf("both renewed: %v", got)
	}
	if got := call(t, addr, trusting(one, nil)); got != codes.Unavailable {
		t.Errorf("the old CA still accepted: %v", got)
	}
}

// TestCertificateReloadsThroughLink: ACME-style, the configured paths are
// symbolic links swapped to new files.
func TestCertificateReloadsThroughLink(t *testing.T) {
	dir := t.TempDir()
	one, two := newAuthority(t, "one"), newAuthority(t, "two")
	link := func(name, target string) {
		tmp := filepath.Join(dir, name+".new")
		if err := os.Symlink(target, tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	for i, a := range []*authority{one, two} {
		c, k := a.server(t)
		write(t, filepath.Join(dir, "cert"+string(rune('1'+i))), c)
		write(t, filepath.Join(dir, "key"+string(rune('1'+i))), k)
	}
	link("cert.pem", filepath.Join(dir, "cert1"))
	link("key.pem", filepath.Join(dir, "key1"))
	p := config.TLSParams{Mode: config.TLSModeTLS, Cert: filepath.Join(dir, "cert.pem"), Key: filepath.Join(dir, "key.pem")}
	addr := serve(t, p)
	if got := call(t, addr, trusting(one, nil)); got != codes.Unimplemented {
		t.Fatalf("first certificate: %v", got)
	}
	link("cert.pem", filepath.Join(dir, "cert2"))
	link("key.pem", filepath.Join(dir, "key2"))
	if got := call(t, addr, trusting(two, nil)); got != codes.Unimplemented {
		t.Errorf("after the links moved: %v", got)
	}
}

// TestClientCAReloads: with mtls, a new client_ca takes effect on the next
// handshake: the old CA's clients are refused, the new one's let in.
func TestClientCAReloads(t *testing.T) {
	dir := t.TempDir()
	srvCA, oldCA, newCA := newAuthority(t, "server"), newAuthority(t, "old clients"), newAuthority(t, "new clients")
	c, k := srvCA.server(t)
	p := config.TLSParams{Mode: config.TLSModeMTLS, Cert: filepath.Join(dir, "cert.pem"), Key: filepath.Join(dir, "key.pem"),
		ClientCA: filepath.Join(dir, "ca.pem")}
	write(t, p.Cert, c)
	write(t, p.Key, k)
	write(t, p.ClientCA, oldCA.pem)
	addr := serve(t, p)
	oldClient, newClient := oldCA.client(t), newCA.client(t)
	if got := call(t, addr, trusting(srvCA, &oldClient)); got != codes.Unimplemented {
		t.Fatalf("old client before the change: %v", got)
	}
	write(t, p.ClientCA, append(newCA.pem, '\n'))
	if got := call(t, addr, trusting(srvCA, &oldClient)); got != codes.Unavailable {
		t.Errorf("old client after the change: %v", got)
	}
	if got := call(t, addr, trusting(srvCA, &newClient)); got != codes.Unimplemented {
		t.Errorf("new client after the change: %v", got)
	}
	// A client_ca that does not load keeps the last good one.
	write(t, p.ClientCA, []byte("not a certificate"))
	if got := call(t, addr, trusting(srvCA, &newClient)); got != codes.Unimplemented {
		t.Errorf("after a broken client_ca: %v", got)
	}
}
