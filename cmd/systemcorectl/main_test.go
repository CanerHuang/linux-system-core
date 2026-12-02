package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"systemcore/internal/config"
	"systemcore/internal/server"
	api "systemcore/pkg/api/v1"
	"systemcore/pkg/version"
)

// fakeAPI answers the calls systemcorectl makes with fixed data, and records
// what was imported.
type fakeAPI struct {
	api.UnimplementedSystemCoreAPIServer

	mu       sync.Mutex
	imported [][]byte
	// notConverged makes the health service say systemcore.converge is
	// NOT_SERVING.
	notConverged bool
	// firewall, when set, is what FirewallGet answers.
	firewall *api.FirewallState
}

func (f *fakeAPI) SystemStateGet(context.Context, *emptypb.Empty) (*api.SystemState, error) {
	return &api.SystemState{Hostname: &api.HostnameState{Hostname: "box"}, Timezone: &api.TimezoneState{Timezone: "Asia/Taipei"},
		Firewall: &api.FirewallState{State: "in_place"}}, nil
}

func (f *fakeAPI) MonitorResource(context.Context, *emptypb.Empty) (*api.ResourceSnapshot, error) {
	return &api.ResourceSnapshot{
		Cpu:           &api.CPUUsage{AvgPercent: 12.5},
		Memory:        &api.MemoryUsage{TotalBytes: 4 << 30, UsedBytes: 1 << 30, AvailableBytes: 3 << 30, UsedPercent: 25},
		UptimeSeconds: 3700,
		Disks:         []*api.DiskUsage{{Alias: "system", Mount: "/", TotalBytes: 10 << 30, UsedBytes: 5 << 30, UsedPercent: 50}},
		Interfaces: []*api.InterfaceUsage{
			{Name: "mgmt", RxBytes: 3 << 30, TxBytes: 2 << 20, RxPackets: 9, TxPackets: 8, RxErrors: 1, TxErrors: 2,
				RxDropped: 3, TxDropped: 4, RxBytesPerSec: 1.5 * (1 << 20), TxBytesPerSec: 512, RxPacketsPerSec: 830.4, TxPacketsPerSec: 2,
				Carrier: true, DeviceKind: "physical", SpeedMbps: 1000},
			{Name: "br0"},
			{Name: "ogstun0", Carrier: true, DeviceKind: "tun", MonitorOnly: true},
		},
	}, nil
}

func (f *fakeAPI) NetworkGet(context.Context, *emptypb.Empty) (*api.NetworkState, error) {
	zero, two, gig, full, yes := uint32(0), uint32(2), uint32(1000), "full", true
	return &api.NetworkState{
		Interfaces: []*api.NetworkInterface{
			{Name: "mgmt", Ips: []string{"10.0.1.41/24"}, Mtu: 1500, OperStatus: "up", Control: true,
				AdminUp: true, Carrier: true, Managed: true, DeviceKind: "physical", Enabled: true,
				IpForward: &zero, AcceptRa: &two, Mac: "08:35:71:34:c7:d5",
				Autoneg: &yes, Speed: &gig, Duplex: &full, LinkSpeedMbps: 1000, LinkDuplex: "full", LinkModes: []string{"100/full", "1000/full"}},
			{Name: "v100", Device: "v100", Kind: "vlan", Parent: "mgmt", VlanId: 100, Mtu: 1400, MtuSetting: 1400, OperStatus: "up",
				Control: true, AdminUp: true, Carrier: true, Managed: true, DeviceKind: "vlan", Enabled: true},
			{Name: "eth2", Device: "eth2", Mtu: 1500, OperStatus: "down", Control: true, DeviceKind: "physical", Enabled: true},
		},
		Limits: &api.NetworkLimits{Vlan: &api.NetworkKindLimit{Max: 16, Control: true}, Bridge: &api.NetworkKindLimit{}},
	}, nil
}

func (f *fakeAPI) RouteList(context.Context, *emptypb.Empty) (*api.RouteListResponse, error) {
	return &api.RouteListResponse{Routes: []*api.Route{
		{Destination: "0.0.0.0/0", Gateway: "10.0.1.1", Interface: "mgmt", Metric: 10},
		{Destination: "10.9.0.0/16", Gateway: "10.0.1.254", Interface: "mgmt"},
	}}, nil
}

func (f *fakeAPI) ServiceStart(_ context.Context, ref *api.ServiceRef) (*api.ServiceStatus, error) {
	return &api.ServiceStatus{Name: ref.GetName(), Unit: ref.GetName() + ".service", Enabled: true, Active: true, Control: true}, nil
}

func (f *fakeAPI) FirewallGet(context.Context, *emptypb.Empty) (*api.FirewallState, error) {
	if f.firewall != nil {
		return f.firewall, nil
	}
	return &api.FirewallState{
		Enabled: true, Control: true,
		Rules: []*api.FirewallRule{
			{Name: "ssh", Protocol: "tcp", Port: 22, Enabled: true, Control: true, Interfaces: []string{"mgmt"}},
			{Name: "app", Protocol: "tcp", Port: 8080, PortEnd: 8089, Enabled: true, Sources: []string{"10.0.0.0/8"},
				AllowedInterfaces: []string{"lan*"}, AllowedPorts: []*api.PortRange{{Start: 8000, End: 8999}}},
		},
		Forwards:     []*api.FirewallForward{{Name: "lan-out", Enabled: true, InInterface: "lan", OutInterface: "wan1", Sources: []string{"192.168.10.0/24"}}},
		Dnats:        []*api.FirewallDnat{{Name: "web", Enabled: true, Protocol: "tcp", Port: 8080, To: "192.168.10.20", ToPort: 80}},
		Snats:        []*api.FirewallSnat{{Name: "lan", Enabled: true, OutInterface: "wan1"}},
		ForwardLimit: &api.FirewallRuleLimit{Max: 32, Control: true},
		DnatLimit:    &api.FirewallRuleLimit{Max: 32, Control: true, Ports: []*api.PortRange{{Start: 80, End: 80}, {Start: 8000, End: 8100}}},
		SnatLimit:    &api.FirewallRuleLimit{Max: 8},
	}, nil
}

func (f *fakeAPI) ServiceList(context.Context, *emptypb.Empty) (*api.ServiceListResponse, error) {
	return &api.ServiceListResponse{Services: []*api.ServiceStatus{
		{Name: "ntp", Unit: "systemd-timesyncd.service", Enabled: false, Active: false, Control: true},
		{Name: "ssh", Unit: "ssh.service", Active: true},
	}}, nil
}

func (f *fakeAPI) ServiceRestart(_ context.Context, ref *api.ServiceRef) (*api.ServiceStatus, error) {
	return nil, status.Errorf(codes.NotFound, "service %q is not declared in systemcore.toml", ref.GetName())
}

func (f *fakeAPI) ConfigExport(context.Context, *emptypb.Empty) (*api.ConfigBlob, error) {
	return &api.ConfigBlob{Content: []byte("[hostname]\nhostname = \"box\"\n")}, nil
}

func (f *fakeAPI) ConfigValidate(_ context.Context, b *api.ConfigBlob) (*emptypb.Empty, error) {
	if bytes.Contains(b.GetContent(), []byte("bad")) {
		return nil, status.Error(codes.InvalidArgument, "parse: bad is not a setting")
	}
	return &emptypb.Empty{}, nil
}

func (f *fakeAPI) ConfigImport(_ context.Context, b *api.ConfigBlob) (*emptypb.Empty, error) {
	f.mu.Lock()
	f.imported = append(f.imported, b.GetContent())
	f.mu.Unlock()
	return &emptypb.Empty{}, nil
}

func (f *fakeAPI) VersionGet(context.Context, *emptypb.Empty) (*api.VersionInfo, error) {
	return &api.VersionInfo{Version: "1.2.3", Commit: "abc", Date: "today"}, nil
}

// serveUnix runs f on a unix socket and returns its path.
func serveUnix(t *testing.T, f *fakeAPI) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "s.sock")
	lis, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	api.RegisterSystemCoreAPIServer(srv, f)
	hs := health.NewServer()
	if f.notConverged {
		hs.SetServingStatus("systemcore.converge", healthpb.HealthCheckResponse_NOT_SERVING)
	} else {
		hs.SetServingStatus("systemcore.converge", healthpb.HealthCheckResponse_SERVING)
	}
	healthpb.RegisterHealthServer(srv, hs)
	go srv.Serve(lis)
	t.Cleanup(srv.Stop)
	return sock
}

type result struct {
	code           int
	stdout, stderr string
}

func runCtl(t *testing.T, stdin string, terminal bool, args ...string) result {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errOut, terminal)
	return result{code, out.String(), errOut.String()}
}

func TestNetworkTables(t *testing.T) {
	sock := serveUnix(t, &fakeAPI{})
	r := runCtl(t, "", false, "--unix", sock, "network")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	for _, want := range []string{"NAME", "TYPE", "ENABLED", "TOPOLOGY", "vlan 100 on mgmt", "10.0.1.41/24",
		"KERNEL", "ip_forward=0 accept_ra=2",
		"vlan: up to 16; bridge: not available", "devices listed: every kind"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("network lacks %q:\n%s", want, r.stdout)
		}
	}
	wide := runCtl(t, "", false, "--unix", sock, "network", "-o", "wide")
	if !strings.Contains(wide.stdout, "DEVICE KIND") || !strings.Contains(wide.stdout, "PORTS") ||
		!strings.Contains(wide.stdout, "DISABLE IPV6") || !strings.Contains(wide.stdout, " MAC ") ||
		!regexp.MustCompile(`mgmt .* 1500 +- +08:35:71:34:c7:d5  10\.0\.1\.41/24`).MatchString(wide.stdout) ||
		!regexp.MustCompile(`v100 .* 1400 +1400 `).MatchString(wide.stdout) || !strings.Contains(wide.stdout, "MTU SETTING") ||
		!strings.Contains(wide.stdout, "LINK SETTING") || !strings.Contains(wide.stdout, "auto 1000/full  1000/full  100/full, 1000/full") {
		t.Errorf("network -o wide:\n%s", wide.stdout)
	}
	if r := runCtl(t, "", false, "--unix", sock, "network", "-o", "tall"); r.code != 2 {
		t.Errorf("an unknown format: exit %d", r.code)
	}

	routes := runCtl(t, "", false, "--unix", sock, "route")
	if !strings.Contains(routes.stdout, "METRIC") || !strings.Contains(routes.stdout, "mgmt       10") {
		t.Errorf("route:\n%s", routes.stdout)
	}
}

// TestMonitorTable: the interfaces come after the disks, a line each.
func TestMonitorTable(t *testing.T) {
	sock := serveUnix(t, &fakeAPI{})
	r := runCtl(t, "", false, "--unix", sock, "monitor")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	disks, ifcs := strings.Index(r.stdout, "DISK "), strings.Index(r.stdout, "INTERFACE ")
	if disks < 0 || ifcs < disks {
		t.Errorf("the interfaces are not after the disks:\n%s", r.stdout)
	}
	for _, want := range []string{"RX RATE", "TX RATE", "RX TOTAL", "TX TOTAL", "ERRORS RX/TX", "DROPPED RX/TX",
		"1.5 MiB/s 830 p/s", "512 B/s 2 p/s", "3.0 GiB", "2.0 MiB", "1/2", "3/4", "0 B/s 0 p/s",
		"KIND", "SPEED", "1000 Mb/s", "physical  up", "ogstun0 (traffic only)  tun"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("monitor lacks %q:\n%s", want, r.stdout)
		}
	}
}

// TestJSONIsTheResponse: --json prints the message with the proto's field
// names and its zero values, so a script sees every field. protojson varies
// the spacing on purpose, so it is collapsed before comparing.
func TestJSONIsTheResponse(t *testing.T) {
	sock := serveUnix(t, &fakeAPI{})
	r := runCtl(t, "", false, "--unix", sock, "--json", "network")
	out := strings.Join(strings.Fields(r.stdout), " ")
	for _, want := range []string{`"device_kind": "physical"`, `"vlan_id": 100`, `"managed": false`, `"limits"`,
		`"ip_forward": 0`} {
		if !strings.Contains(out, want) {
			t.Errorf("--json network lacks %s:\n%s", want, r.stdout)
		}
	}
}

func TestServiceChangesAndErrors(t *testing.T) {
	sock := serveUnix(t, &fakeAPI{})
	r := runCtl(t, "", false, "--unix", sock, "service", "start", "ssh")
	if r.code != 0 || !strings.Contains(r.stdout, "ssh.service") {
		t.Errorf("service start: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r = runCtl(t, "", false, "--unix", sock, "service", "restart", "httpd")
	if r.code != 1 || !strings.Contains(r.stderr, `NotFound: service "httpd" is not declared`) {
		t.Errorf("service restart of an unknown name: exit %d, %q", r.code, r.stderr)
	}
	if r := runCtl(t, "", false, "--unix", sock, "service", "start"); r.code != 2 {
		t.Errorf("service start without a name: exit %d", r.code)
	}
	if r := runCtl(t, "", false, "--unix", sock, "servce"); r.code != 2 || !strings.Contains(r.stderr, "unknown command") {
		t.Errorf("a misspelt command: exit %d, %q", r.code, r.stderr)
	}
	// An action that is not one lists the ones there are (topic 11 lab).
	r = runCtl(t, "", false, "--unix", sock, "service", "bogus")
	for _, want := range []string{`unexpected "bogus"`, "service config <name>", "service start <name>", "service restart <name>"} {
		if r.code != 2 || !strings.Contains(r.stderr, want) {
			t.Errorf("service bogus: exit %d, stderr lacks %q:\n%s", r.code, want, r.stderr)
		}
	}
}

// TestServiceTable: ENABLED is the setting's, and a service with control =
// false has none: it shows "-", not "no" (topic 11 lab).
func TestServiceTable(t *testing.T) {
	sock := serveUnix(t, &fakeAPI{})
	r := runCtl(t, "", false, "--unix", sock, "service")
	lines := strings.Split(r.stdout, "\n")
	if r.code != 0 || len(lines) < 3 {
		t.Fatalf("exit %d:\n%s", r.code, r.stdout)
	}
	if f := strings.Fields(lines[1]); f[0] != "ntp" || f[2] != "no" {
		t.Errorf("ntp row %q, want ENABLED no", lines[1])
	}
	if f := strings.Fields(lines[2]); f[0] != "ssh" || f[2] != "-" {
		t.Errorf("ssh row %q, want ENABLED -", lines[2])
	}
}

func TestConfigImportIsConfirmed(t *testing.T) {
	f := &fakeAPI{}
	sock := serveUnix(t, f)
	dir := t.TempDir()
	good := filepath.Join(dir, "good.toml")
	bad := filepath.Join(dir, "bad.toml")
	_ = os.WriteFile(good, []byte("[hostname]\nhostname = \"box2\"\n"), 0o600)
	_ = os.WriteFile(bad, []byte("bad"), 0o600)

	for _, tc := range []struct {
		name     string
		stdin    string
		terminal bool
		args     []string
		code     int
		imports  int
	}{
		{"no terminal, no --yes", "", false, []string{"config", "import", good}, 2, 0},
		{"the setting on stdin needs --yes", "x", true, []string{"config", "import", "-"}, 2, 0},
		{"a file that does not validate is not sent", "", false, []string{"config", "import", "--yes", bad}, 1, 0},
		{"answered no", "no\n", true, []string{"config", "import", good}, 1, 0},
		{"answered yes", "yes\n", true, []string{"config", "import", good}, 0, 1},
		{"--yes", "", false, []string{"config", "import", "--yes", good}, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.mu.Lock()
			f.imported = nil
			f.mu.Unlock()
			r := runCtl(t, tc.stdin, tc.terminal, append([]string{"--unix", sock}, tc.args...)...)
			f.mu.Lock()
			imports := len(f.imported)
			f.mu.Unlock()
			if r.code != tc.code || imports != tc.imports {
				t.Errorf("exit %d (want %d), %d imports (want %d)\nstdout %q\nstderr %q",
					r.code, tc.code, imports, tc.imports, r.stdout, r.stderr)
			}
		})
	}
	// The refusal is said once, not wrapped in a second gRPC status (topic
	// 11 lab).
	r := runCtl(t, "", false, "--unix", sock, "config", "import", "--yes", bad)
	if want := "systemcorectl: InvalidArgument: " + bad + " was not sent: parse: bad is not a setting\n"; r.stderr != want {
		t.Errorf("stderr %q, want %q", r.stderr, want)
	}
}

// TestConfigExportFileIsPrivate: the file is 0600 whether it is new or was
// there with a wider mode (topic 11 lab), and nothing else is left in its
// directory.
func TestConfigExportFileIsPrivate(t *testing.T) {
	sock := serveUnix(t, &fakeAPI{})
	dir := t.TempDir()
	existing := filepath.Join(dir, "old.toml")
	if err := os.WriteFile(existing, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(existing, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{filepath.Join(dir, "backup.toml"), existing} {
		if r := runCtl(t, "", false, "--unix", sock, "config", "export", "-o", file); r.code != 0 {
			t.Fatalf("exit %d: %s", r.code, r.stderr)
		}
		info, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %#o, want 0600: a setting can hold secrets", filepath.Base(file), info.Mode().Perm())
		}
		if b, _ := os.ReadFile(file); !strings.Contains(string(b), `hostname = "box"`) {
			t.Errorf("%s holds %q", filepath.Base(file), b)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("directory holds %d entries, want the two files alone", len(entries))
	}
	if r := runCtl(t, "", false, "--unix", sock, "config", "export"); !strings.Contains(r.stdout, `hostname = "box"`) {
		t.Errorf("export to stdout: %q", r.stdout)
	}
}

func TestConnectionErrors(t *testing.T) {
	r := runCtl(t, "", false, "--unix", filepath.Join(t.TempDir(), "none.sock"), "version")
	if r.code != 1 || !strings.Contains(r.stderr, "[server.grpc].unix_socket") {
		t.Errorf("no socket: exit %d, %q", r.code, r.stderr)
	}
	if r := runCtl(t, "", false, "--addr", "127.0.0.1:1", "--cacert", "ca.pem", "version"); r.code != 2 {
		t.Errorf("--cacert without --tls: exit %d", r.code)
	}
	if r := runCtl(t, "", false, "--tls", "version"); r.code != 2 {
		t.Errorf("--tls on the unix socket: exit %d", r.code)
	}

	// A user the socket's mode keeps out is told what decides that (topic
	// 11 lab). Tests run as root, whom no mode keeps out, so the check is
	// made to say no.
	sock := serveUnix(t, &fakeAPI{})
	saved := accessSocket
	accessSocket = func(string) error { return unix.EACCES }
	defer func() { accessSocket = saved }()
	r = runCtl(t, "", false, "--unix", sock, "version")
	if r.code != 1 || !strings.Contains(r.stderr, "no permission to connect to "+sock) ||
		!strings.Contains(r.stderr, "[server.grpc].unix_socket_group") {
		t.Errorf("permission denied: exit %d, %q", r.code, r.stderr)
	}
}

// TestJSONVersion: --json version has both programs' versions (topic 11
// lab).
func TestJSONVersion(t *testing.T) {
	sock := serveUnix(t, &fakeAPI{})
	r := runCtl(t, "", false, "--unix", sock, "--json", "version")
	var got struct {
		Client map[string]string `json:"client"`
		Daemon map[string]string `json:"daemon"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &got); err != nil {
		t.Fatalf("%v:\n%s", err, r.stdout)
	}
	if got.Daemon["version"] != "1.2.3" || got.Daemon["commit"] != "abc" || got.Client["version"] != version.Version ||
		got.Client["date"] != version.Date {
		t.Errorf("got %+v", got)
	}
}

// TestMutualTLS runs the daemon's own TCP credentials in mTLS mode and
// connects with and without a client certificate.
func TestMutualTLS(t *testing.T) {
	dir := t.TempDir()
	ca, caKey := newCert(t, nil, nil, "test ca", true)
	srvCert, srvKey := newCert(t, ca, caKey, "localhost", false)
	cliCert, cliKey := newCert(t, ca, caKey, "operator", false)
	files := map[string][]byte{
		"ca.pem":  pemBlock("CERTIFICATE", ca.Raw),
		"srv.pem": pemBlock("CERTIFICATE", srvCert.Raw), "srv.key": keyPEM(t, srvKey),
		"cli.pem": pemBlock("CERTIFICATE", cliCert.Raw), "cli.key": keyPEM(t, cliKey),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	opts, err := server.TCPCredentials(config.TLSParams{Mode: config.TLSModeMTLS,
		Cert: filepath.Join(dir, "srv.pem"), Key: filepath.Join(dir, "srv.key"), ClientCA: filepath.Join(dir, "ca.pem")})
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(opts...)
	api.RegisterSystemCoreAPIServer(srv, &fakeAPI{})
	go srv.Serve(lis)
	defer srv.Stop()

	base := []string{"--addr", lis.Addr().String(), "--tls", "--server-name", "localhost", "--cacert", filepath.Join(dir, "ca.pem")}
	r := runCtl(t, "", false, append(base, "--cert", filepath.Join(dir, "cli.pem"), "--key", filepath.Join(dir, "cli.key"), "version")...)
	if r.code != 0 || !strings.Contains(r.stdout, "1.2.3") {
		t.Errorf("with a client certificate: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if r := runCtl(t, "", false, append(base, "--timeout", "3s", "version")...); r.code != 1 {
		t.Errorf("without a client certificate: exit %d, want refused", r.code)
	}
}

func newCert(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, cn string, ca bool) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              []string{cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IsCA:                  ca,
		BasicConstraintsValid: true,
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func pemBlock(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func keyPEM(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pemBlock("EC PRIVATE KEY", der)
}

// TestFirewallTable: input rules with their interfaces and ranges, then each
// rule kind with its limit.
func TestFirewallTable(t *testing.T) {
	sock := serveUnix(t, &fakeAPI{})
	r := runCtl(t, "", false, "--unix", sock, "firewall")
	out := strings.Join(strings.Fields(r.stdout), " ")
	for _, want := range []string{
		"ssh tcp 22 yes any mgmt yes",
		"app tcp 8080-8089 (of 8000-8999) yes 10.0.0.0/8 any of lan* no",
		"== forward (up to 32)", "lan-out yes lan wan1 192.168.10.0/24 any any -",
		"== dnat (up to 32; ports 80, 8000-8100)", "web yes any tcp 8080 192.168.10.20:80 any",
		"== snat (up to 8, not changeable over the API)", "lan yes wan1 any the interface's own address",
	} {
		if r.code != 0 || !strings.Contains(out, want) {
			t.Errorf("firewall lacks %q:\n%s", want, r.stdout)
		}
	}
}

// TestStatusShowsConverge: status starts with how the last converge of the
// whole setting came out, and --json carries it beside the state.
func TestStatusShowsConverge(t *testing.T) {
	r := runCtl(t, "", false, "--unix", serveUnix(t, &fakeAPI{}), "status")
	if r.code != 0 || !strings.HasPrefix(r.stdout, "converged yes\nhostname  box\ntimezone  Asia/Taipei\nfirewall  yes: ") {
		t.Errorf("status: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r = runCtl(t, "", false, "--unix", serveUnix(t, &fakeAPI{notConverged: true}), "status")
	if !strings.HasPrefix(r.stdout, "converged no: ") {
		t.Errorf("status when not converged:\n%s", r.stdout)
	}
	r = runCtl(t, "", false, "--unix", serveUnix(t, &fakeAPI{notConverged: true}), "--json", "status")
	var got struct {
		Converge string `json:"converge"`
		State    struct {
			Hostname struct {
				Hostname string `json:"hostname"`
			} `json:"hostname"`
		} `json:"state"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &got); err != nil || got.Converge != "NOT_SERVING" || got.State.Hostname.Hostname != "box" {
		t.Errorf("--json status: %v, %+v\n%s", err, got, r.stdout)
	}
}

// TestFirewallInForce: what the filter on the host is, beside the switch of
// the setting, with the rules that are not installed and the last error.
func TestFirewallInForce(t *testing.T) {
	for _, tc := range []struct {
		fw   *api.FirewallState
		want []string
		not  []string
	}{
		{&api.FirewallState{Enabled: true, State: "in_place"},
			[]string{"firewall on ", "in force yes: policies DROP, every rule"}, []string{"last error", "NOT INSTALLED"}},
		{&api.FirewallState{Enabled: true, State: "in_place", LastError: "ipv4: set INPUT policy DROP: x"},
			[]string{"in force yes: policies DROP, but the last apply was not carried through; the chains it did not get to are as they were",
				"last error: ipv4: set INPUT policy DROP: x"}, []string{"every rule of the setting"}},
		{&api.FirewallState{Enabled: true, State: "partial", LastError: "ipv4: firewall.input.ngap is not installed: no module",
			Skipped: []*api.FirewallSkippedRule{{Kind: "input", Name: "ngap", Family: "ipv4", Reason: "no module"}}},
			[]string{"in force partly: policies DROP, 1 of", "NOT INSTALLED NAME FAMILY REASON", "input ngap ipv4 no module"}, []string{"last error"}},
		// A step failing too: the rules' lines are in the table, the step's
		// error is not lost.
		{&api.FirewallState{Enabled: true, State: "partial",
			LastError: "ipv4: rebuild SYSTEMCORE-FORWARD chain: x\nipv4: firewall.input.ngap is not installed: no module",
			Skipped:   []*api.FirewallSkippedRule{{Kind: "input", Name: "ngap", Family: "ipv4", Reason: "no module"}}},
			[]string{"in force partly: policies DROP, 1 of the setting's rules not installed, and the last apply was not carried through",
				"input ngap ipv4 no module", "last error: ipv4: rebuild SYSTEMCORE-FORWARD chain: x RULE"}, []string{"last error: ipv4: firewall.input"}},
		{&api.FirewallState{Enabled: true, LastError: "ipv4: iptables: no answer"},
			[]string{"in force cannot be confirmed: ", "last error: ipv4: iptables: no answer"}, nil},
		{&api.FirewallState{Enabled: true, State: "unprotected", LastError: "ipv4: create chain SYSTEMCORE: x\nipv6: y"},
			[]string{"in force NO: ", "last error: ipv4: create chain SYSTEMCORE: x ipv6: y"}, nil},
		{&api.FirewallState{State: "off"}, []string{"firewall off ", "in force off in the setting"}, nil},
		{&api.FirewallState{Enabled: true}, []string{"in force not known"}, nil},
	} {
		r := runCtl(t, "", false, "--unix", serveUnix(t, &fakeAPI{firewall: tc.fw}), "firewall")
		out := strings.Join(strings.Fields(r.stdout), " ")
		for _, want := range tc.want {
			if r.code != 0 || !strings.Contains(out, want) {
				t.Errorf("%s: lacks %q:\n%s", tc.fw.GetState(), want, r.stdout)
			}
		}
		for _, not := range tc.not {
			if strings.Contains(out, not) {
				t.Errorf("%s: has %q:\n%s", tc.fw.GetState(), not, r.stdout)
			}
		}
	}
}
