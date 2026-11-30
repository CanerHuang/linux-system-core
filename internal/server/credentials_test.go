package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"systemcore/internal/config"
	"systemcore/internal/server"
)

// The tests below do real handshakes against a grpc.Server built from
// TCPCredentials, with no service registered. A call that gets through the
// handshake reaches method dispatch and comes back Unimplemented; a call whose
// handshake is refused never gets that far and comes back Unavailable. The
// difference between the two codes is the whole assertion.

func TestPlaintextHasNoCredentials(t *testing.T) {
	// Paths a plaintext mode does not use are not opened, so pointing them
	// nowhere must not matter.
	for _, mode := range []string{"", config.TLSModePlaintext} {
		opts, err := server.TCPCredentials(config.TLSParams{
			Mode: mode, Cert: "/nowhere/c.pem", Key: "/nowhere/k.pem", ClientCA: "/nowhere/ca.pem",
		})
		if err != nil {
			t.Errorf("mode %q: %v", mode, err)
		}
		if len(opts) != 0 {
			t.Errorf("mode %q: got %d server options, want none", mode, len(opts))
		}
	}
}

func TestTLSAcceptsAnyClient(t *testing.T) {
	pki := newPKI(t)
	addr := serve(t, config.TLSParams{
		Mode: config.TLSModeTLS, Cert: pki.serverCert, Key: pki.serverKey,
		ClientCA: "/nowhere/ca.pem", // unused under tls
	})

	if got := call(t, addr, pki.clientCreds(nil)); got != codes.Unimplemented {
		t.Errorf("TLS client without a certificate: got %s, want %s", got, codes.Unimplemented)
	}
	if got := call(t, addr, insecure.NewCredentials()); got != codes.Unavailable {
		t.Errorf("plaintext client against a TLS listener: got %s, want %s", got, codes.Unavailable)
	}
}

func TestMTLSRequiresTrustedClientCert(t *testing.T) {
	pki := newPKI(t)
	addr := serve(t, config.TLSParams{
		Mode: config.TLSModeMTLS, Cert: pki.serverCert, Key: pki.serverKey, ClientCA: pki.caFile,
	})

	for _, tc := range []struct {
		name   string
		client *tls.Certificate
		want   codes.Code
	}{
		{"trusted client certificate", &pki.client, codes.Unimplemented},
		{"no client certificate", nil, codes.Unavailable},
		{"certificate from another CA", &pki.stranger, codes.Unavailable},
	} {
		if got := call(t, addr, pki.clientCreds(tc.client)); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}

// TestBrokenFilesAreRefused: Validate only stats the files, so a file that
// exists but does not parse has to be caught here, before anything listens.
func TestBrokenFilesAreRefused(t *testing.T) {
	pki := newPKI(t)
	garbage := filepath.Join(t.TempDir(), "garbage.pem")
	if err := os.WriteFile(garbage, []byte("not a certificate\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		tls  config.TLSParams
		want string
	}{
		{"tls, cert not PEM",
			config.TLSParams{Mode: "tls", Cert: garbage, Key: pki.serverKey}, "server.grpc.tls"},
		{"tls, key not PEM",
			config.TLSParams{Mode: "tls", Cert: pki.serverCert, Key: garbage}, "server.grpc.tls"},
		{"mtls, cert not PEM",
			config.TLSParams{Mode: "mtls", Cert: garbage, Key: pki.serverKey, ClientCA: pki.caFile},
			"server.grpc.tls"},
		{"mtls, client_ca not PEM",
			config.TLSParams{Mode: "mtls", Cert: pki.serverCert, Key: pki.serverKey, ClientCA: garbage},
			"server.grpc.tls.client_ca"},
		{"mtls, client_ca missing",
			config.TLSParams{Mode: "mtls", Cert: pki.serverCert, Key: pki.serverKey, ClientCA: "/nowhere/ca.pem"},
			"server.grpc.tls.client_ca"},
		{"unknown mode",
			config.TLSParams{Mode: "ssl", Cert: pki.serverCert, Key: pki.serverKey}, "server.grpc.tls.mode"},
	} {
		opts, err := server.TCPCredentials(tc.tls)
		switch {
		case err == nil:
			t.Errorf("%s: got %d server options, want an error", tc.name, len(opts))
		case !strings.Contains(err.Error(), tc.want):
			t.Errorf("%s\n got: %v\nwant it to contain: %s", tc.name, err, tc.want)
		}
	}
}

// serve starts a grpc.Server with no services on a loopback port and returns
// its address.
func serve(t *testing.T, p config.TLSParams) string {
	t.Helper()
	opts, err := server.TCPCredentials(p)
	if err != nil {
		t.Fatalf("TCPCredentials: %v", err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(opts...)
	go srv.Serve(lis)
	t.Cleanup(srv.Stop)
	return lis.Addr().String()
}

// call makes one unary call to a method nobody registered and returns its code.
func call(t *testing.T, addr string, creds credentials.TransportCredentials) codes.Code {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = conn.Invoke(ctx, "/systemcore.test.Probe/Ping", &emptypb.Empty{}, &emptypb.Empty{})
	return status.Code(err)
}

// pki is a throwaway CA with a server certificate for 127.0.0.1 and a client
// certificate, plus a client certificate from a second CA the server does not
// trust.
type pki struct {
	caFile, serverCert, serverKey string
	caPool                        *x509.CertPool
	client, stranger              tls.Certificate
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	dir := t.TempDir()
	ca, caKey, caPEM := newCA(t, "test CA")
	other, otherKey, _ := newCA(t, "stranger CA")

	serverTmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "systemcore"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	clientTmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "client"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	serverCert, serverKey := issue(t, ca, caKey, serverTmpl)
	clientCert, clientKey := issue(t, ca, caKey, clientTmpl)
	strangerCert, strangerKey := issue(t, other, otherKey, clientTmpl)

	p := &pki{
		caFile:     filepath.Join(dir, "ca.pem"),
		serverCert: filepath.Join(dir, "server.pem"),
		serverKey:  filepath.Join(dir, "server-key.pem"),
		caPool:     x509.NewCertPool(),
	}
	p.caPool.AddCert(ca)
	for path, data := range map[string][]byte{
		p.caFile: caPEM, p.serverCert: serverCert, p.serverKey: serverKey,
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var err error
	if p.client, err = tls.X509KeyPair(clientCert, clientKey); err != nil {
		t.Fatal(err)
	}
	if p.stranger, err = tls.X509KeyPair(strangerCert, strangerKey); err != nil {
		t.Fatal(err)
	}
	return p
}

// clientCreds trusts the test CA and presents cert, or no certificate if nil.
func (p *pki) clientCreds(cert *tls.Certificate) credentials.TransportCredentials {
	cfg := &tls.Config{RootCAs: p.caPool}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	return credentials.NewTLS(cfg)
}

func newCA(t *testing.T, name string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// issue signs tmpl with the CA and returns the certificate and key as PEM.
func issue(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, tmpl *x509.Certificate) (certPEM, keyPEM []byte) {
	t.Helper()
	key := newKey(t)
	leaf := *tmpl
	leaf.SerialNumber = big.NewInt(time.Now().UnixNano())
	leaf.NotBefore = time.Now().Add(-time.Hour)
	leaf.NotAfter = time.Now().Add(time.Hour)
	leaf.KeyUsage = x509.KeyUsageDigitalSignature
	der, err := x509.CreateCertificate(rand.Reader, &leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
