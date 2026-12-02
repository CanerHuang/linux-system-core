package config

import (
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"systemcore/internal/platform"
)

// SyntheticFirewallService is the setting-side service name for the firewall
// itself. It has no systemd unit, so it is never declared in [service.*], but
// it does carry an enabled flag.
const SyntheticFirewallService = "firewall"

// protectedPaths may never be a reset target. The guard is hardcoded on
// purpose: the list is the same on every Linux box, and making it settable
// would only provide a way to switch the guard off.
//
// Comparison is by equality, not prefix — /var/lib/app is a fine target,
// /var is not.
var protectedPaths = map[string]bool{
	"/": true, "/bin": true, "/boot": true, "/dev": true, "/etc": true,
	"/home": true, "/lib": true, "/lib32": true, "/lib64": true,
	"/media": true, "/mnt": true, "/opt": true, "/proc": true, "/root": true,
	"/run": true, "/sbin": true, "/srv": true, "/sys": true, "/tmp": true,
	"/usr": true, "/var": true,
}

var hostnameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// maxSocketPathLen is the longest path a unix socket can be bound to: sun_path
// is 108 bytes, including the terminating NUL. A longer one fails at bind with
// a bare "invalid argument".
const maxSocketPathLen = 107

// diskAliasRE is the alias rule for [monitor.disk.<alias>]. The character set
// is exactly what diskHeaderRE can see; an alias outside it would still load
// (as a quoted key) but would fall to the end of the reported order.
var diskAliasRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// minKeepaliveTime is grpc-go's own floor for a server ping interval
// (internal.KeepaliveMinServerPingTime). Anything below it is silently raised,
// so it is the smallest value this file can honestly accept.
const minKeepaliveTime = time.Second

// minMonitorInterval is the floor for every monitor interval. Sampling faster
// than a second buys nothing — /proc counters do not move meaningfully inside
// one — while a value of a few milliseconds would spin the sampler and the
// systemctl checks hot for no extra information. Zero is the worst case: it
// turns each loop into a busy wait.
const minMonitorInterval = time.Second

// MTU bounds. The floor is IPv4's minimum; anything lower cannot carry a
// datagram. The ceiling is what the kernel accepts for jumbo frames.
const (
	minMTU = 68
	maxMTU = 65536
)

// maxNameservers caps dns.nameservers (INV-16). glibc reads only the first
// three (RES_MAXNS); the cap is five so that an imported backup carrying five
// still loads.
const maxNameservers = 5

// DNS name limits, from RFC 1035: a label is at most 63 octets and a whole
// name at most 253 once the length bytes are accounted for.
const (
	maxLabelLen  = 63
	maxDomainLen = 253
)

// maxUnitLen is systemd's own limit: a unit name is a filename.
const maxUnitLen = 255

// maxDeviceLen is IFNAMSIZ - 1. The kernel's buffer is 16 bytes including the
// terminator, so 15 characters is the longest name it will accept.
const maxDeviceLen = 15

// unitSuffixes are the unit types a service block may name. All three are
// start/stop-able and belong to a single service, which is what this daemon
// acts on. Types like .target are deliberately absent — "reboot.target" is a
// perfectly addressable unit name, and accepting it would turn the service
// enable/disable RPC into a reboot button.
var unitSuffixes = []string{".service", ".socket", ".timer"}

// Validate checks the read-only file on its own terms. Anything wrong here is
// fatal at startup: these are deploy-time facts, and a daemon that guesses at
// them is worse than one that refuses to start.
//
// Every section is checked whatever the ones before it found, and within a
// section every entry, so one load lists everything wrong (see Problems).
// An entry stops at its first problem: the checks after it mostly build on
// it. Checks across entries — a device or a port used twice — take only the
// entries that passed their own.
func (p *Params) Validate() error {
	var ps problems
	ps.add(p.validateListen())
	ps.add(p.validateUnixSocket())
	ps.add(p.validateTLS())
	ps.add(p.validateKeepalive())
	if p.System.Cmd.Timeout.AsDuration() <= 0 {
		ps.addf("system.cmd.timeout must be positive")
	}
	if p.System.Power.Delay.AsDuration() <= 0 {
		ps.addf("system.power.delay must be positive")
	}
	ps.add(p.validatePaths())
	ps.add(p.validateMonitor())
	ps.add(p.validateNetwork())
	ps.add(p.validateServices())
	ps.add(p.validateFirewall())
	ps.add(p.validateReset())
	// The params file is the same on every box, and so would a mac in it be.
	// Each box gives the seed's bridges one of its own when it writes the
	// setting file.
	for _, name := range sortedKeys(p.DefaultSetting.Network.Interface) {
		if p.DefaultSetting.Network.Interface[name].MAC != "" {
			ps.addf("default_setting.network.interface.%s.mac: the params file cannot give a mac; "+
				"every box would get the same one. Leave it out: each box gives the bridge a random one of its own", name)
		}
	}
	// The seed has to satisfy the same rules as any other setting, or first
	// boot would write a file the daemon then refuses to load. It is checked
	// whatever else is wrong.
	ps.add(within("default_setting", p.DefaultSetting.Validate(p)))
	return ps.err()
}

// validateListen checks that the bind address is one net.Listen can actually
// use. Everything else in Validate is strict about deploy-time facts — the TLS
// files are stat'd, zoneinfo_dir is checked to be a directory — and listen has the
// strongest claim to the same treatment: it is the single value that decides
// whether the daemon comes up at all, and a bad one is otherwise only found at
// bind time, after every other subsystem has already started.
//
// Empty means no TCP listener, which is fine as long as the unix socket is
// there instead. With neither, the daemon would start and be unreachable.
func (p *Params) validateListen() error {
	const where = "server.grpc.listen"
	addr := p.Server.GRPC.Listen
	if addr == "" {
		if p.Server.GRPC.UnixSocket == "" {
			return fmt.Errorf("%s and server.grpc.unix_socket are both empty; "+
				"at least one listener has to be configured", where)
		}
		return nil
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%s %q must be host:port, where the host may be empty "+
			"to bind every interface (e.g. \":30051\"): %w", where, addr, err)
	}

	n, cerr := strconv.Atoi(port)
	if cerr != nil {
		return fmt.Errorf("%s %q: port %q is not a number", where, addr, port)
	}
	// Port 0 binds successfully but picks a random port. For a service whose
	// clients are configured to dial a fixed one that is a misconfiguration,
	// not a mode, so it is rejected along with the out-of-range values.
	if n < 1 || n > 65535 {
		return fmt.Errorf("%s %q: port %d is outside 1..65535", where, addr, n)
	}

	// An empty host is the usual form and means every interface.
	if host == "" {
		return nil
	}
	// The host must be a literal address, never a name — not even localhost.
	// A name would have to be resolved to be bound, which makes whether the
	// daemon comes up depend on DNS, and makes which interface it ends up
	// listening on depend on an answer that can change between boots. Neither
	// belongs in a deploy-time fact.
	if _, perr := netip.ParseAddr(host); perr != nil {
		return fmt.Errorf("%s %q: host %q must be an IPv4 or IPv6 address, "+
			"or empty to bind every interface", where, addr, host)
	}
	return nil
}

// validateUnixSocket checks the unix socket listener, when there is one. Like
// listen, a bad value here would otherwise surface only at bind time.
//
// The path gets the shape rules of every other configured path and no stat:
// the daemon creates the socket, and systemd creates its directory. The length
// limit is the one rule specific to sockets.
//
// Mode and group are the socket's whole access control, so neither is allowed
// to be approximately right. A group that does not exist is a deploy-time fact
// like zoneinfo_dir, and is checked as one. With no socket configured both are
// ignored, set or not.
func (p *Params) validateUnixSocket() error {
	g := p.Server.GRPC
	if g.UnixSocket == "" {
		return nil
	}
	const where = "server.grpc.unix_socket"
	var ps problems
	if err := checkAbsConfiguredPath(where, g.UnixSocket); err != nil {
		ps.add(err)
	} else if n := len(g.UnixSocket); n > maxSocketPathLen {
		ps.addf("%s %q is %d bytes; a unix socket path can be at most %d",
			where, g.UnixSocket, n, maxSocketPathLen)
	}
	if _, err := parseSocketMode(g.UnixSocketMode); err != nil {
		ps.addf("%s_mode %q: %w", where, g.UnixSocketMode, err)
	}
	if g.UnixSocketGroup != "" {
		if _, err := user.LookupGroup(g.UnixSocketGroup); err != nil {
			ps.addf("%s_group %q: %w", where, g.UnixSocketGroup, err)
		}
	}
	return ps.err()
}

// parseSocketMode reads a socket permission mode written as 3 or 4 octal
// digits, "660" or "0660". The special bits are refused rather than masked:
// setuid, setgid and sticky mean nothing on a socket, so a value carrying them
// is a typo for something else.
func parseSocketMode(s string) (fs.FileMode, error) {
	if (len(s) != 3 && len(s) != 4) || strings.Trim(s, "01234567") != "" {
		return 0, fmt.Errorf("must be 3 or 4 octal digits, like \"0660\"")
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, err
	}
	if v > 0o777 {
		return 0, fmt.Errorf("setuid, setgid and sticky bits mean nothing on a socket; use at most 0777")
	}
	return fs.FileMode(v), nil
}

// validateTLS checks [server.grpc.tls] against its mode. A path the mode uses
// must be set and must stat as a regular file; a path it does not use is not
// looked at at all, so one left pointing at a file that no longer exists does
// not stop a plaintext daemon from starting.
//
// Stat rather than the Lstat used for service templates: certificates are
// commonly rotated by ACME clients swapping a symlink, and following it is the
// point. The regular-file rule is still needed on the target, because a
// directory stats fine and would otherwise only fail when the server is built.
// Only existence is checked here — a file that is not valid PEM is still
// refused, by the server at startup, before anything listens.
func (p *Params) validateTLS() error {
	// With no TCP listener the block has nothing to secure, so none of it is
	// read — the same rule that leaves a mode's unused paths alone.
	if p.Server.GRPC.Listen == "" {
		return nil
	}
	t := p.Server.GRPC.TLS
	type field struct{ name, path string }
	var used []field
	switch mode := t.EffectiveMode(); mode {
	case TLSModePlaintext:
		return nil
	case TLSModeTLS:
		used = []field{{"cert", t.Cert}, {"key", t.Key}}
	case TLSModeMTLS:
		used = []field{{"cert", t.Cert}, {"key", t.Key}, {"client_ca", t.ClientCA}}
	default:
		return fmt.Errorf("server.grpc.tls.mode %q must be one of %q, %q or %q "+
			"(case-sensitive; empty means %q)", t.Mode,
			TLSModePlaintext, TLSModeTLS, TLSModeMTLS, TLSModePlaintext)
	}
	var ps problems
	for _, f := range used {
		ps.add(func() error {
			where := "server.grpc.tls." + f.name
			if f.path == "" {
				return fmt.Errorf("%s is required when mode is %q", where, t.Mode)
			}
			info, err := os.Stat(f.path)
			if err != nil {
				return fmt.Errorf("%s %q not readable: %w", where, f.path, err)
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("%s %q is not a regular file (mode %s)", where, f.path, info.Mode())
			}
			return nil
		}())
	}
	return ps.err()
}

// validateKeepalive checks the three durations handed to grpc.KeepaliveParams
// and grpc.KeepaliveEnforcementPolicy.
//
// Zero is refused rather than treated as "off", because that is not what
// grpc-go does with it. A zero field is replaced by grpc's own default —
// 2 hours for Time, 20s for Timeout, 5 minutes for MinTime — so leaving one out
// does not disable keepalive, it silently swaps in a value three orders of
// magnitude away from everything else in this block. Same objection as a listen
// port of 0: a value that quietly means something else is worse than an error.
func (p *Params) validateKeepalive() error {
	ka := p.Server.GRPC.Keepalive
	var ps problems
	for _, f := range []struct {
		name string
		d    Duration
	}{
		{"time", ka.Time},
		{"timeout", ka.Timeout},
		{"min_time", ka.MinTime},
	} {
		switch {
		case f.d.AsDuration() <= 0:
			ps.addf("server.grpc.keepalive.%s is %s; it must be positive "+
				"(zero is not \"off\" — grpc substitutes its own default)", f.name, f.d)
		// grpc-go clamps a server ping interval below one second up to one
		// second and logs a warning (server.go, KeepaliveMinServerPingTime). A
		// value under that would therefore not be the value that runs.
		case f.name == "time" && f.d.AsDuration() < minKeepaliveTime:
			ps.addf("server.grpc.keepalive.time is %s; grpc raises anything "+
				"below %s to %s, so the configured value would not be the one in effect",
				ka.Time, minKeepaliveTime, minKeepaliveTime)
		}
	}
	return ps.err()
}

func (p *Params) validatePaths() error {
	required := map[string]string{
		"systemctl":      p.Paths.Systemctl,
		"resolv_conf":    p.Paths.ResolvConf,
		"hostname_file":  p.Paths.HostnameFile,
		"hosts_file":     p.Paths.HostsFile,
		"zoneinfo_dir":   p.Paths.ZoneinfoDir,
		"timezone_file":  p.Paths.TimezoneFile,
		"localtime_file": p.Paths.LocaltimeFile,
	}
	var ps problems
	ok := map[string]bool{}
	for _, k := range sortedKeys(required) {
		switch {
		case required[k] == "":
			ps.addf("paths.%s is required", k)
		case !ps.add(checkAbsConfiguredPath("paths."+k, required[k])):
			ok[k] = true
		}
	}
	if ok["zoneinfo_dir"] {
		if info, err := os.Stat(p.Paths.ZoneinfoDir); err != nil {
			ps.addf("paths.zoneinfo_dir %q not readable: %w", p.Paths.ZoneinfoDir, err)
		} else if !info.IsDir() {
			ps.addf("paths.zoneinfo_dir %q is not a directory", p.Paths.ZoneinfoDir)
		}
	}
	// The files themselves may not exist yet (we create them), but their
	// directory must, or every write will fail at runtime instead of now.
	for _, k := range []string{"resolv_conf", "hostname_file", "hosts_file", "timezone_file", "localtime_file"} {
		if !ok[k] {
			continue
		}
		f := required[k]
		if dir := filepath.Dir(f); dir != "" {
			if _, err := os.Stat(dir); err != nil {
				ps.addf("directory %q for %q is not present: %w", dir, f, err)
			}
		}
	}
	// The daemon makes state_dir, parents and all, when it first needs it.
	// Loading the file fills it in when it is left out.
	if p.Paths.StateDir != "" {
		ps.add(checkAbsConfiguredPath("paths.state_dir", p.Paths.StateDir))
	}
	return ps.err()
}

func (p *Params) validateMonitor() error {
	var ps problems
	ps.add(checkDevicePatterns("monitor.extra_interfaces", p.Monitor.ExtraInterfaces))
	for _, f := range []struct {
		name string
		d    Duration
	}{
		{"cpu_sample_interval", p.Monitor.CPUSampleInterval},
		{"service_check_interval", p.Monitor.ServiceCheckInterval},
	} {
		if f.d.AsDuration() < minMonitorInterval {
			ps.addf("monitor.%s is %s; it must be at least %s", f.name, f.d, minMonitorInterval)
		}
	}
	// No disks at all is a choice, not an omission: it means this box reports
	// no disk usage, the same way empty ip6tables paths mean "do not manage
	// IPv6".
	//
	// Each mount is handed to statfs, which makes the path rules matter in ways
	// an error would not show. A relative path resolves against the daemon's
	// working directory and then succeeds, reporting whatever filesystem it
	// landed on — "../.." answers for / — so the reading is wrong rather than
	// missing. And "/", "//" and "/." are one filesystem under three names,
	// which would reach the caller as several rows for one disk.
	//
	// A bad mount does not drop out either: the sampler logs the statfs failure
	// at debug level and still emits a row, so the visible symptom is a disk
	// reporting zero bytes rather than anything that looks like an error.
	//
	// Walked in declaration order, so a repeated mount is reported against the
	// alias the operator wrote second.
	seenMounts := map[string]string{}
	for _, alias := range p.DiskNames() {
		where := "monitor.disk." + alias
		mount := p.Monitor.Disk[alias].Mount
		if ps.add(func() error {
			if !diskAliasRE.MatchString(alias) {
				return fmt.Errorf("%s: alias %q must be 1-32 characters of A-Z a-z 0-9 _ -", where, alias)
			}
			if mount == "" {
				return fmt.Errorf("%s.mount is required", where)
			}
			return checkAbsConfiguredPath(where+".mount", mount)
		}()) {
			continue
		}
		// Canonical form is required above, so a repeat is always an exact
		// repeat.
		if prev, dup := seenMounts[mount]; dup {
			ps.addf("%s.mount %q is already used by monitor.disk.%s", where, mount, prev)
			continue
		}
		seenMounts[mount] = alias
	}
	return ps.err()
}

func (p *Params) validateNetwork() error {
	// Two alternative names on one NIC are not just confusing, they defeat the
	// control flag: a name with control = false is how you stop gRPC from
	// changing the management interface out from under the caller, and a
	// second name for the same device with control = true reaches the same
	// NIC anyway. Even with matching flags they would fight, each reconcile
	// pass applying its own ips list to the one link and deleting the other's
	// addresses.
	seenDevices := map[string]string{}
	var ps problems
	for _, name := range sortedKeys(p.Network.Physical) {
		where := "network.physical." + name
		device := p.Network.Physical[name].Device
		if ps.add(func() error {
			// The alternative name stands in for a device name everywhere —
			// setting keys, routes, a VLAN's parent — so it follows the same
			// rule.
			if err := checkDeviceName("network.physical key", name); err != nil {
				return err
			}
			if device == "" {
				return fmt.Errorf("%s.device is required", where)
			}
			return checkDeviceName(where+".device", device)
		}()) {
			continue
		}
		if prev, dup := seenDevices[device]; dup {
			ps.addf("%s.device %q is also used by network.physical.%s — "+
				"two names for one NIC would fight, and the stricter control flag "+
				"could be bypassed through the other name", where, device, prev)
			continue
		}
		seenDevices[device] = name
	}
	for _, kind := range []struct {
		where string
		limit KindLimit
	}{{"network.vlan", p.Network.Vlan}, {"network.bridge", p.Network.Bridge}} {
		if kind.limit.Max < 0 {
			ps.addf("%s.max %d is negative; 0 turns the feature off", kind.where, kind.limit.Max)
		}
	}
	ps.add(p.Network.Discover.validate())
	ps.add(p.Network.Kernel.validate())
	ps.add(p.validateTakeover())
	return ps.err()
}

func (k KernelParams) validate() error {
	var ps problems
	for _, f := range []struct {
		name string
		v    *int
		max  int
	}{
		{"ipv6_forwarding", k.IPv6Forwarding, 1},
		{"rp_filter", k.RPFilter, 2},
		{"ignore_routes_with_linkdown", k.IgnoreRoutesWithLinkdown, 1},
		{"keep_addr_on_down", k.KeepAddrOnDown, 1},
	} {
		ps.add(checkKernelValue("network.kernel."+f.name, f.v, f.max))
	}
	return ps.err()
}

// checkKernelValue keeps a kernel parameter to the values that mean
// something: the kernel itself stores whatever number it is given.
func checkKernelValue(where string, v *int, max int) error {
	if v == nil || *v >= 0 && *v <= max {
		return nil
	}
	if max == 1 {
		return fmt.Errorf("%s %d must be 0 or 1", where, *v)
	}
	return fmt.Errorf("%s %d must be 0, 1 or 2", where, *v)
}

// ipv6Off reports an interface entry whose disable_ipv6 turns IPv6 off.
func ipv6Off(ifc SettingInterface) bool { return ifc.DisableIPv6 != nil && *ifc.DisableIPv6 == 1 }

// takeoverNameRE is the [network.takeover.<name>] rule: what the header scan
// that recovers their order can see.
var takeoverNameRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func (p *Params) validateTakeover() error {
	serviceUnits := map[string]string{}
	for name, svc := range p.Service {
		serviceUnits[svc.Unit] = name
	}
	seen := map[string]string{}
	var ps problems
	for _, name := range p.TakeoverNames() {
		where := "network.takeover." + name
		t := p.Network.Takeover[name]
		if ps.add(func() error {
			if !takeoverNameRE.MatchString(name) {
				return fmt.Errorf("%s: the name must be 1-64 characters of A-Z a-z 0-9 _ -", where)
			}
			if t.Unit == "" {
				return fmt.Errorf("%s.unit is required", where)
			}
			if err := checkUnit(where+".unit", t.Unit, true); err != nil {
				return err
			}
			switch t.Action {
			case TakeoverDisable, TakeoverMask:
			case "":
				return fmt.Errorf("%s.action is required: %q or %q", where, TakeoverDisable, TakeoverMask)
			default:
				return fmt.Errorf("%s.action %q must be %q or %q", where, t.Action, TakeoverDisable, TakeoverMask)
			}
			return nil
		}()) {
			continue
		}
		if prev, dup := seen[t.Unit]; dup {
			ps.addf("%s.unit %q is also network.takeover.%s", where, t.Unit, prev)
			continue
		}
		seen[t.Unit] = name
		// Taking a unit over while managing it as a service would have the
		// two fight over whether it runs.
		if svc, ok := serviceUnits[t.Unit]; ok {
			ps.addf("%s.unit %q is service.%s's unit", where, t.Unit, svc)
		}
	}
	return ps.err()
}

// discoverKindRE is the shape of a [network.discover].kinds entry: "physical",
// "loopback", or a kernel link kind, which are all short lowercase words.
var discoverKindRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

func (d DiscoverParams) validate() error {
	var ps problems
	for i, kind := range d.Kinds {
		if !discoverKindRE.MatchString(kind) {
			ps.addf("network.discover.kinds[%d] %q must be a link kind such as \"physical\", "+
				"\"loopback\" or \"veth\"", i, kind)
			continue
		}
		if j := slices.Index(d.Kinds[:i], kind); j >= 0 {
			ps.addf("network.discover.kinds[%d] %q is the same as [%d]", i, kind, j)
		}
	}
	// "*" alone in hide is the one way to list nothing but the NICs with
	// alternative names.
	ps.add(checkDevicePatterns("network.discover.hide", d.Hide))
	return ps.err()
}

// checkDevicePatterns checks a list of device names and prefixes ending in
// "*", each once; "*" alone is every device.
func checkDevicePatterns(where string, list []string) error {
	var ps problems
	for i, h := range list {
		at := fmt.Sprintf("%s[%d]", where, i)
		if ps.add(func() error {
			stem, prefix := strings.CutSuffix(h, "*")
			if strings.Contains(stem, "*") {
				return fmt.Errorf("%s %q: \"*\" may only end a name", at, h)
			}
			switch {
			case prefix && stem == "":
				return nil
			case prefix:
				return checkDeviceChars(at, stem)
			}
			return checkDeviceName(at, stem)
		}()) {
			continue
		}
		if j := slices.Index(list[:i], h); j >= 0 {
			ps.addf("%s %q is the same as [%d]", at, h, j)
		}
	}
	return ps.err()
}

// refusal says why a name without an alternative name cannot stand for a
// device of its own, or "" when it can: the device behind an alternative
// name has none, and [network.discover].hide keeps others out.
func (n NetworkParams) refusal(name string) string {
	if _, alias := n.Physical[name]; alias {
		return ""
	}
	if n.Hidden(name) {
		return "there is no interface by that name"
	}
	if n.Discover.Hides(name) {
		return "the name is hidden by [network.discover].hide"
	}
	return ""
}

func (p *Params) validateServices() error {
	// Two services driving one unit would fight: enabling the first and
	// disabling the second leaves the unit in whichever state the reconcile
	// engine happened to converge last. Same reasoning as the duplicate
	// protocol/port guard in validateFirewall.
	seenUnits := map[string]string{}
	var ps problems
	for _, name := range sortedKeys(p.Service) {
		svc := p.Service[name]
		where := "service." + name
		if svc.Unit == "" {
			ps.addf("%s.unit is required", where)
			continue
		}
		if ps.add(checkUnitName(where+".unit", svc.Unit)) {
			continue
		}
		if prev, dup := seenUnits[svc.Unit]; dup {
			ps.addf("%s.unit %q is also used by service.%s — "+
				"two services cannot both own one unit", where, svc.Unit, prev)
			continue
		}
		seenUnits[svc.Unit] = name
		if ps.add(svc.validateFiles(where)) {
			continue
		}
		// Each var is an entry of its own.
		for _, key := range sortedKeys(svc.Vars) {
			// The renderer supplies this one itself, on every render; a
			// declared var of the same name could never reach the template.
			if key == ReservedTemplateVar {
				ps.addf("%s.vars.%s: %q is reserved for the render time", where, key, key)
				continue
			}
			ps.add(svc.Vars[key].validateSpec(fmt.Sprintf("%s.vars.%s", where, key)))
		}
	}
	return ps.err()
}

// validateFiles checks a service's template and config, and that vars have a
// template to go into.
func (svc ServiceSpec) validateFiles(where string) error {
	// template and config are a pair: one without the other describes a
	// service that either reads a file nobody writes or writes a file from
	// nothing.
	if (svc.Template == "") != (svc.Config == "") {
		return fmt.Errorf("%s: template and config must both be set or both be empty", where)
	}
	if svc.Template != "" {
		// The template is checked on disk, where a unit name, a device or
		// a mount point is not, and the difference is what the value is
		// about. Those three describe the host, which varies per machine
		// and changes between boots. A template ships inside the project,
		// next to the binary, so its absence is a broken installation
		// rather than a machine that has not been set up yet — and a
		// service whose config can never be rendered is worth refusing to
		// start over.
		//
		// Lstat rather than Stat, so a symlink is refused instead of
		// followed. The renderer reads this file and writes its content
		// into the service's config file, so a link pointing out of the
		// project tree would turn a template into a way to copy any
		// readable file onto the host.
		info, err := os.Lstat(svc.Template)
		if err != nil {
			return fmt.Errorf("%s.template %q: %w", where, svc.Template, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s.template %q is not a regular file (mode %s)",
				where, svc.Template, info.Mode())
		}
		// config gets the value-shape rules instead, and no stat at all:
		// it is the file systemCore generates, so on a fresh box it is
		// legitimately absent. It is also overwritten wholesale, which is
		// why a path that can climb out of where it appears to point
		// matters more here than anywhere else in the file.
		if err := checkAbsConfiguredPath(where+".config", svc.Config); err != nil {
			return err
		}
	}
	// Vars on a service with no template are never read by anything.
	if len(svc.Vars) > 0 && !svc.HasTemplate() {
		return fmt.Errorf("%s: vars are declared but there is no template to render them into", where)
	}
	return nil
}

// ReservedTemplateVar is the variable every template gets from the renderer
// rather than from the setting: the time of the render.
const ReservedTemplateVar = "update_time"

func (p *Params) validateFirewall() error {
	var ps problems
	if p.Firewall.IPTables == "" || p.Firewall.IPTablesRestore == "" {
		ps.addf("firewall.iptables and firewall.iptables_restore are required")
	}
	// Half a configuration is a mistake, not a mode.
	if (p.Firewall.IP6Tables == "") != (p.Firewall.IP6TablesRestore == "") {
		ps.addf("firewall: ip6tables and ip6tables_restore must both be set or both be empty " +
			"(both empty means IPv6 is not managed)")
	}

	// The v6 pair may legitimately be empty — that is how "do not manage IPv6"
	// is spelled — so only the values that are set are checked.
	tools := map[string]string{
		"iptables":          p.Firewall.IPTables,
		"iptables_restore":  p.Firewall.IPTablesRestore,
		"ip6tables":         p.Firewall.IP6Tables,
		"ip6tables_restore": p.Firewall.IP6TablesRestore,
	}
	for _, k := range sortedKeys(tools) {
		if tools[k] != "" {
			ps.add(checkAbsConfiguredPath("firewall."+k, tools[k]))
		}
	}

	// Two rules on the same protocol+port would fight: each rule ends with a
	// DROP for its own port, so whichever is emitted first silently discards
	// the other's sources. The ports a ranged rule picks are checked against
	// the others in the setting.
	seen := map[string]string{}
	for _, name := range p.InputNames() {
		rule := p.Firewall.Input[name]
		where := "firewall.input." + name
		if ps.add(p.validateInputSpec(where, rule)) || rule.Ranged() {
			continue
		}
		key := fmt.Sprintf("%s/%d", rule.Protocol, rule.Port)
		if prev, dup := seen[key]; dup {
			ps.addf("%s: %s already covered by firewall.input.%s — "+
				"two rules on one port cannot both take effect", where, key, prev)
			continue
		}
		seen[key] = name
	}
	ps.add(p.validateFirewallRules())
	return ps.err()
}

// validateInputSpec checks one [firewall.input.<name>] on its own.
func (p *Params) validateInputSpec(where string, rule InputSpec) error {
	switch rule.Protocol {
	case "tcp", "udp", "sctp":
		if (rule.Port == 0) == !rule.Ranged() {
			return fmt.Errorf("%s: protocol %s takes port (a fixed port) or ports (a range the setting "+
				"picks from), one of the two", where, rule.Protocol)
		}
	case "icmp":
		if rule.Port != 0 || rule.Ranged() {
			return fmt.Errorf("%s: icmp takes no port", where)
		}
	case "":
		return fmt.Errorf("%s.protocol is required", where)
	default:
		return fmt.Errorf("%s: unknown protocol %q (expected tcp, udp, sctp or icmp)", where, rule.Protocol)
	}
	if err := p.Network.checkNameList(where+".interfaces", rule.Interfaces); err != nil {
		return err
	}
	_, err := parsePorts(where+".ports", rule.Ports)
	return err
}

func (p *Params) validateReset() error {
	var ps problems
	for _, name := range sortedKeys(p.Reset) {
		action := p.Reset[name]
		where := "reset." + name
		// These are unit names in the same exec-argument position as a
		// service's own unit, so they get the same rules.
		ps.add(checkEach(action.StopServices, func(i int, unit string) error {
			return checkUnitName(fmt.Sprintf("%s.stop_services[%d]", where, i), unit)
		}, func(j, i int) error {
			return fmt.Errorf("%s.stop_services[%d] %q is already listed at [%d]",
				where, j, action.StopServices[j], i)
		}))
		if len(action.Targets) == 0 {
			ps.addf("%s.targets must have at least one entry", where)
			continue
		}
		// Canonical form is required, so a repeat is an exact repeat.
		ps.add(checkEach(action.Targets, func(i int, t string) error {
			return checkDeleteTarget(fmt.Sprintf("%s.targets[%d]", where, i), t)
		}, func(j, i int) error {
			return fmt.Errorf("%s.targets[%d] %q is already listed at [%d]",
				where, j, action.Targets[j], i)
		}))
	}
	return ps.err()
}

// checkEach checks every item of a list with check, and reports a repeat
// among the ones that passed with dup(repeat, first).
func checkEach(items []string, check func(int, string) error, dup func(repeat, first int) error) error {
	var ps problems
	seen := map[string]int{}
	for i, item := range items {
		if ps.add(check(i, item)) {
			continue
		}
		if j, ok := seen[item]; ok {
			ps.add(dup(i, j))
			continue
		}
		seen[item] = i
	}
	return ps.err()
}

// shellMeta are the characters a configured path may never contain.
//
// systemCore runs external tools through exec.Command with an explicit argument
// list, never through a shell, so a metacharacter in a path is not by itself an
// injection — execve would simply look for a file with that literal name. The
// ban is here for two other reasons. It makes "no configured path is ever
// interpreted by a shell" an invariant that a test can hold the code to, so a
// future call site reaching for sh -c fails at load time instead of shipping.
// And it turns a mis-written value like "/bin/systemctl --user" into a clear
// error rather than a puzzling "no such file or directory" at the first call.
const shellMeta = ";|&$`()<>*?'\"\\[]{}~!#"

// checkConfiguredPath applies the two rules every configured path has to
// satisfy: the paths in the params file, and the value of any service var
// declared as type = "path".
//
// It deliberately does not check existence, executability, or location: those
// are deployment decisions that vary per host, while these two rules are about
// the value being a plain path at all.
func checkConfiguredPath(where, path string) error {
	if i := strings.IndexAny(path, shellMeta); i >= 0 {
		return fmt.Errorf("%s %q must not contain %q: a path is used verbatim, as a "+
			"single exec argument or written into a generated file, and is never "+
			"interpreted by a shell", where, path, string(path[i]))
	}
	for _, r := range path {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("%s %q must not contain whitespace or control characters (found %q)",
				where, path, r)
		}
	}
	// Canonical form is also what rejects traversal: Clean resolves ".." away,
	// so "/bin/../tmp/evil" does not survive the comparison. There is no
	// separate substring test for ".." because that would also reject a file
	// legitimately named "foo..bar".
	if clean := filepath.Clean(path); clean != path {
		return fmt.Errorf("%s %q is not in canonical form (did you mean %q?)", where, path, clean)
	}
	return nil
}

// checkAbsConfiguredPath is checkConfiguredPath plus the absolute-path rule.
//
// It applies to every value that names a tool to exec or a file outside the
// project tree. A relative path resolves against the daemon's working
// directory, and a bare name — one with no separator at all — is resolved by
// exec.Command through LookPath, against whatever PATH the systemd unit
// happened to inherit. Both move the decision of which binary runs out of the
// file that is supposed to be making it, which is the same objection that keeps
// a host name out of server.grpc.listen.
//
// The rule is a wrapper rather than part of checkConfiguredPath because
// service.*.template is deliberately relative: it is version-controlled inside
// the project and resolved against WorkingDirectory.
func checkAbsConfiguredPath(where, path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%s %q must be an absolute path", where, path)
	}
	return checkConfiguredPath(where, path)
}

// checkUnitName validates a systemd unit name.
//
// The name never reaches a shell: it goes to exec.Command as one argument,
// after the verb. That rules out shell injection but not the two things
// systemctl and systemd themselves do with an argument in that position.
//
// systemctl parses options wherever they appear, including after the verb, so a
// name beginning with '-' is read as one — "systemctl is-active --version"
// prints a version instead of checking anything, and -H/-M would redirect the
// whole operation to another host or container. And systemd expands
// shell-style globs on its own, against the loaded units: "systemctl stop '*'"
// stops everything, with no shell anywhere in the picture.
//
// Existence is deliberately not checked, for the same reason checkConfiguredPath
// does not check it. Whether a unit is installed is a runtime fact about the
// host, and demanding it here would refuse to start on a machine where the
// service has simply not been deployed yet.
func checkUnitName(where, unit string) error { return checkUnit(where, unit, false) }

// checkUnit is checkUnitName, also accepting a template ("ifup@.service") when
// template is set.
func checkUnit(where, unit string, template bool) error {
	if unit == "" {
		return fmt.Errorf("%s is empty", where)
	}
	if unit[0] == '-' {
		return fmt.Errorf("%s %q must not begin with '-': systemctl would read it "+
			"as an option rather than a unit name", where, unit)
	}
	if len(unit) > maxUnitLen {
		return fmt.Errorf("%s %q is %d characters, longer than the %d a unit name may be",
			where, unit, len(unit), maxUnitLen)
	}
	// The character set is systemd's own, minus '\' — that one exists for the
	// escaped names of device and mount units, which this daemon does not
	// manage. Excluding everything else is what rules out the glob characters,
	// along with whitespace, control characters and anything path-shaped.
	for _, r := range unit {
		if !isUnitChar(r) {
			return fmt.Errorf("%s %q must be letters, digits or one of ':-_.@' (found %q)",
				where, unit, r)
		}
	}

	suffix := ""
	for _, candidate := range unitSuffixes {
		if strings.HasSuffix(unit, candidate) {
			suffix = candidate
			break
		}
	}
	if suffix == "" {
		return fmt.Errorf("%s %q must end in %s: a bare name would be resolved by "+
			"systemctl's own defaulting, and any other suffix names something that "+
			"is not a service", where, unit, strings.Join(unitSuffixes, ", "))
	}
	stem := unit[:len(unit)-len(suffix)]
	if stem == "" {
		return fmt.Errorf("%s %q is a bare suffix with no unit name in front of it", where, unit)
	}

	// prefix@instance is systemd's template syntax. The instantiated form is a
	// real unit and is allowed; the template itself ("getty@.service") is not,
	// because there is nothing there to start.
	if n := strings.Count(stem, "@"); n > 1 {
		return fmt.Errorf("%s %q has %d '@' — a unit name has at most one, "+
			"separating the template from its instance", where, unit, n)
	} else if n == 1 {
		switch i := strings.IndexByte(stem, '@'); {
		case i == 0:
			return fmt.Errorf("%s %q has nothing before its '@'", where, unit)
		case i == len(stem)-1 && !template:
			return fmt.Errorf("%s %q names a template but no instance "+
				"(expected something between '@' and %q)", where, unit, suffix)
		}
	}
	return nil
}

// checkDeviceName validates a kernel network interface name.
//
// Unlike a unit name this one never reaches exec: it is handed to netlink to
// look up a link, so there is no argument parsing or glob expansion to guard
// against. What a wrong value produces instead is silence — netctl reports
// "link not found" at reconcile time, long after startup said everything was
// fine. The same string also lands in log fields and in the DeviceName of a
// gRPC reply.
//
// The rules here are deliberately narrower than the kernel's. dev_valid_name()
// in net/core/dev.c rejects only '/', ':', whitespace, an empty name, "." and
// "..", and anything that fills the IFNAMSIZ buffer; every other byte is fair
// game, and "a;b" or "a|b" really do create a link. But no naming scheme in
// use produces one. The kernel's legacy names (eth0), systemd's predictable
// ones (enp6s18), bridges and bonds (br-lan, bond0), VLAN sub-interfaces
// (eth0.100) and container veths all fit inside letters, digits, '-', '_' and
// '.', with a letter in front.
//
// An allowlist is also the only form of this rule that stays correct. A list
// of forbidden punctuation would have to remember '%', which the kernel reads
// as its auto-numbering format specifier, and would say nothing at all about
// non-ASCII — a fullwidth digit or an emoji makes a perfectly valid interface
// name as far as the kernel is concerned.
//
// ':' is worth calling out, because "eth0:1" looks like an interface and is
// not one. It is an address label, the pre-iproute2 way of hanging a second IP
// off a NIC: the kernel refuses to create a link by that name, /sys/class/net
// never holds one, and a lookup for it answers "no such device". A device set
// to "eth0:1" could therefore only ever fail to resolve. A second address on
// one NIC belongs in that interface's ips list, which is why ips is an array.
//
// Whether the device is actually present is deliberately left to netctl, which
// checks it at startup before it stops anything. That is a fact about the host
// and not about the file: the box this is deployed on may well name its NICs
// enp6s18 rather than eth0, and either way the answer can change between boots.
//
// all and default are refused too: the kernel has a directory by each name
// under /proc/sys/net/ipv4/conf and ipv6/conf, and refuses to make a device
// called that. Nothing that is not an interface is named by them.
func checkDeviceName(where, device string) error {
	if err := checkDeviceChars(where, device); err != nil {
		return err
	}
	if device == "all" || device == "default" {
		return fmt.Errorf("%s %q: the name is the kernel's own and no interface can have it", where, device)
	}
	return nil
}

// checkDeviceChars is checkDeviceName without the reserved names, for what is
// the beginning of a name: "default*" is every interface that begins with
// default.
func checkDeviceChars(where, device string) error {
	if device == "" {
		return fmt.Errorf("%s is empty", where)
	}
	if len(device) > maxDeviceLen {
		return fmt.Errorf("%s %q is %d characters, longer than the %d the kernel accepts",
			where, device, len(device), maxDeviceLen)
	}
	// Requiring a letter first is also what rules out "." and "..", the two
	// names the kernel calls out by name.
	if !isASCIILetter(rune(device[0])) {
		return fmt.Errorf("%s %q must start with a letter", where, device)
	}
	for _, r := range device {
		if !isDeviceChar(r) {
			return fmt.Errorf("%s %q must be letters, digits, '-', '_' or '.' (found %q)",
				where, device, r)
		}
	}
	return nil
}

func isASCIILetter(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

func isDeviceChar(r rune) bool {
	return isASCIILetter(r) || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.'
}

func isUnitChar(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
		r == ':' || r == '-' || r == '_' || r == '.' || r == '@'
}

// checkDeleteTarget is the load-time half of the delete guard. The runtime half
// (refusing a target that is a symlink) lives in resetctl, because a path can
// become a symlink after startup.
//
// A target is used literally: resetctl reads the directory and removes each
// entry, or removes the file. Nothing expands patterns, so '*' here is not a
// wildcard but a path component that will never match anything, and a target
// containing one silently does nothing at all. Refusing it matters for two
// reasons. It reads like "everything under here", so a reset that quietly
// wipes nothing is the likeliest outcome of writing it. And it walks straight
// past the protected-path guard below, which compares by equality: "/etc" is
// refused and "/etc/*" is not. That target matches no file today, so nothing
// is destroyed — but it leaves the guard resting on a coincidence rather than
// on the check.
func checkDeleteTarget(where, target string) error {
	if strings.TrimSpace(target) == "" {
		return fmt.Errorf("%s is empty", where)
	}
	// The protected list is consulted first, and on the cleaned form, so that
	// "/etc/." and "/etc/" get the message that explains the refusal instead
	// of a note about canonical form.
	if clean := filepath.Clean(target); protectedPaths[clean] {
		return fmt.Errorf("%s %q is a system directory and will never be wiped", where, clean)
	}
	// Stricter than the canonical-form rule below, which already rejects
	// "/data/../etc". What this adds is a file whose own name contains "..",
	// and on the one path that deletes recursively that is worth refusing.
	if strings.Contains(target, "..") {
		return fmt.Errorf("%s %q must not contain '..'", where, target)
	}
	// The same value-shape rules every other configured path gets: absolute,
	// canonical, no shell characters, no whitespace or control characters.
	return checkAbsConfiguredPath(where, target)
}

// Validate checks the settable file against the read-only one. Every name it
// uses must have been declared in params, so a typo is a startup error rather
// than a silently ignored block.
//
// Like Params.Validate it lists every problem, section by section and entry
// by entry.
func (s *Setting) Validate(p *Params) error {
	var ps problems
	ps.add(s.validateNetwork(p))
	ps.add(s.validateRoutes(p))
	ps.add(s.validateFirewall(p))
	ps.add(s.validateDNS())
	ps.add(s.validateHostname())
	ps.add(s.validateTimezone(p))
	ps.add(s.validateServices(p))
	return ps.err()
}

func (s *Setting) validateNetwork(p *Params) error {
	ifcs := s.Network.Interface
	var ps problems

	// Ports first: a VLAN's parent is checked against them.
	portOf := map[string]string{}
	for _, name := range sortedKeys(ifcs) {
		if ifcs[name].Kind != KindBridge {
			continue
		}
		for i, port := range ifcs[name].Ports {
			if prev, dup := portOf[port]; dup {
				if prev == name {
					ps.addf("network.interface.%s.ports[%d] %q is listed twice", name, i, port)
				} else {
					ps.addf("network.interface.%s.ports[%d] %q is already a port of %s; "+
						"an interface can be in one bridge only", name, i, port, prev)
				}
				continue
			}
			portOf[port] = name
		}
	}

	var vlans, bridges int
	vlanIDs := map[string]map[int]string{} // parent → id → vlan
	macs := map[string]string{}            // of the bridges that passed: mac → name
	for _, name := range sortedKeys(ifcs) {
		switch ifcs[name].Kind {
		case KindVlan:
			vlans++
		case KindBridge:
			bridges++
		}
		if ps.add(s.checkInterface(p, name, portOf, vlanIDs)) || ifcs[name].MAC == "" {
			continue
		}
		mac := ifcs[name].MAC
		if other, dup := macs[macKey(mac)]; dup {
			ps.addf("network.interface.%s.mac %q and network.interface.%s.mac %q are the same address; two bridges cannot share one",
				other, ifcs[other].MAC, name, mac)
			continue
		}
		macs[macKey(mac)] = name
	}

	for _, kind := range []struct {
		name  string
		count int
		limit KindLimit
	}{{KindVlan, vlans, p.Network.Vlan}, {KindBridge, bridges, p.Network.Bridge}} {
		switch {
		case kind.count > 0 && kind.limit.Max == 0:
			ps.addf("network.interface: %s interfaces are not available on this box "+
				"([network.%s] max is 0)", kind.name, kind.name)
		case kind.count > kind.limit.Max:
			ps.addf("network.interface: %d %s interfaces, more than the %d [network.%s] allows",
				kind.count, kind.name, kind.limit.Max, kind.name)
		}
	}
	return ps.err()
}

// checkInterface checks one [network.interface.<name>], stopping at its first
// problem.
func (s *Setting) checkInterface(p *Params, name string, portOf map[string]string, vlanIDs map[string]map[int]string) error {
	ifc := s.Network.Interface[name]
	where := "network.interface." + name
	if err := checkDeviceName("network.interface key", name); err != nil {
		return err
	}
	switch ifc.Kind {
	case "":
		if why := p.Network.refusal(name); why != "" {
			return fmt.Errorf("%s: %s", where, why)
		}
		if ifc.Parent != "" || ifc.VlanID != 0 || len(ifc.Ports) > 0 {
			return fmt.Errorf("%s: parent, vlan_id and ports belong to a %s or %s, "+
				"and this entry has no kind", where, KindVlan, KindBridge)
		}
		if ifc.MAC != "" {
			return fmt.Errorf("%s.mac: only a %s has a mac here; a device of its own keeps its own address", where, KindBridge)
		}
		if err := checkLink(where, ifc); err != nil {
			return err
		}
	case KindVlan:
		if err := s.validateVlan(p, name, portOf, vlanIDs); err != nil {
			return err
		}
		if ifc.MAC != "" {
			return fmt.Errorf("%s.mac: only a %s has a mac here; a %s has its parent's address", where, KindBridge, KindVlan)
		}
	case KindBridge:
		if err := s.validateBridge(p, name); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%s.kind %q must be %q or %q, or left out for a physical interface",
			where, ifc.Kind, KindVlan, KindBridge)
	}

	if ifc.Kind != "" && (ifc.Autoneg != nil || ifc.Speed != 0 || ifc.Duplex != "") {
		return fmt.Errorf("%s: autoneg, speed and duplex are a NIC's; a %s has none", where, ifc.Kind)
	}

	prefixes := make([]netip.Prefix, len(ifc.IPs))
	for i, cidr := range ifc.IPs {
		pfx, err := netip.ParsePrefix(cidr)
		if err != nil {
			return fmt.Errorf("%s.ips[%d] %q is not a CIDR prefix: %w", where, i, cidr, err)
		}
		// 127.0.0.0/8 and ::1 are lo's own. Configured here they would be
		// this daemon's to remove again, and lo can be listed.
		if pfx.Addr().Unmap().IsLoopback() {
			return fmt.Errorf("%s.ips[%d] %q is a loopback address, which is not configured here", where, i, cidr)
		}
		prefixes[i] = pfx
	}
	// Compared as parsed values, so the two ways of writing one v6 prefix
	// are caught as well as a literal repeat.
	if i, j := firstDuplicate(prefixes); j >= 0 {
		return fmt.Errorf("%s.ips[%d] %q is the same prefix as [%d] %q",
			where, j, ifc.IPs[j], i, ifc.IPs[i])
	}
	if ifc.MTU != 0 && (ifc.MTU < minMTU || ifc.MTU > maxMTU) {
		return fmt.Errorf("%s.mtu %d is outside %d..%d", where, ifc.MTU, minMTU, maxMTU)
	}
	for _, f := range []struct {
		name string
		v    *int
		max  int
	}{{"ip_forward", ifc.IPForward, 1}, {"accept_ra", ifc.AcceptRA, 2}, {"disable_ipv6", ifc.DisableIPv6, 1}} {
		if err := checkKernelValue(where+"."+f.name, f.v, f.max); err != nil {
			return err
		}
	}
	// The kernel refuses an IPv6 address on an interface whose IPv6 is
	// off.
	if ipv6Off(ifc) {
		for i, pfx := range prefixes {
			if pfx.Addr().Is6() {
				return fmt.Errorf("%s.ips[%d] %q is an IPv6 address, and disable_ipv6 = 1 turns IPv6 off on it",
					where, i, ifc.IPs[i])
			}
		}
	}
	// A port is only a member of its bridge's segment: an address on it
	// would answer beside the bridge's, and its MTU is the bridge's.
	if bridge, isPort := portOf[name]; isPort && (len(ifc.IPs) > 0 || ifc.MTU != 0) {
		return fmt.Errorf("%s is a port of %s and takes no ips or mtu; "+
			"the bridge's mtu is applied to its ports", where, bridge)
	}
	return nil
}

// maxVlanID is the top of the 12-bit 802.1Q id; 0 and 4095 are reserved.
const maxVlanID = 4094

// checkCreatedName applies the rules every VLAN and bridge name shares on top
// of the device-name rule. Such a name becomes a device of its own, so it
// cannot also stand for a physical NIC, under its alternative name or its
// device name. [network.discover].hide does not apply: it is about devices
// that exist on their own.
func checkCreatedName(p *Params, where, name string) error {
	if _, ok := p.Network.Physical[name]; ok {
		return fmt.Errorf("%s: the name is taken by [network.physical.%s]", where, name)
	}
	// Saying whose device it is would give away the name the alternative
	// hides.
	if p.Network.Hidden(name) {
		return fmt.Errorf("%s: this name cannot be used", where)
	}
	return nil
}

// checkReference validates a parent or port: a network name, other than the
// device of a NIC known by an alternative name, or one hide keeps out — a
// VLAN or bridge of the setting is never kept out. Whether it exists is the
// host's business and not checked here.
func (s *Setting) checkReference(p *Params, where, ref string) error {
	if err := checkDeviceName(where, ref); err != nil {
		return err
	}
	if kind := s.Network.Interface[ref].Kind; kind == KindVlan || kind == KindBridge {
		return nil
	}
	if why := p.Network.refusal(ref); why != "" {
		return fmt.Errorf("%s %q: %s", where, ref, why)
	}
	return nil
}

func (s *Setting) validateVlan(p *Params, name string, portOf map[string]string, ids map[string]map[int]string) error {
	ifcs := s.Network.Interface
	ifc := ifcs[name]
	where := "network.interface." + name
	if err := checkCreatedName(p, where, name); err != nil {
		return err
	}
	if len(ifc.Ports) > 0 {
		return fmt.Errorf("%s.ports: a %s has no ports", where, KindVlan)
	}
	if ifc.Parent == "" {
		return fmt.Errorf("%s.parent is required for a %s", where, KindVlan)
	}
	if err := s.checkReference(p, where+".parent", ifc.Parent); err != nil {
		return err
	}
	parent := ifcs[ifc.Parent]
	if parent.Kind == KindVlan {
		return fmt.Errorf("%s.parent %q is a %s; a %s cannot be stacked on another",
			where, ifc.Parent, KindVlan, KindVlan)
	}
	if bridge, isPort := portOf[ifc.Parent]; isPort {
		return fmt.Errorf("%s.parent %q is a port of %s; a bridge port carries no %s of its own",
			where, ifc.Parent, bridge, KindVlan)
	}
	if ifc.VlanID < 1 || ifc.VlanID > maxVlanID {
		return fmt.Errorf("%s.vlan_id %d is outside 1..%d", where, ifc.VlanID, maxVlanID)
	}
	if ids[ifc.Parent] == nil {
		ids[ifc.Parent] = map[int]string{}
	}
	if prev, dup := ids[ifc.Parent][ifc.VlanID]; dup {
		return fmt.Errorf("%s.vlan_id %d on %s is already network.interface.%s",
			where, ifc.VlanID, ifc.Parent, prev)
	}
	ids[ifc.Parent][ifc.VlanID] = name
	if ifc.MTU != 0 && parent.MTU != 0 && ifc.MTU > parent.MTU {
		return fmt.Errorf("%s.mtu %d is larger than the mtu %d of its parent %s",
			where, ifc.MTU, parent.MTU, ifc.Parent)
	}
	return nil
}

func (s *Setting) validateBridge(p *Params, name string) error {
	ifcs := s.Network.Interface
	ifc := ifcs[name]
	where := "network.interface." + name
	if err := checkCreatedName(p, where, name); err != nil {
		return err
	}
	if ifc.Parent != "" || ifc.VlanID != 0 {
		return fmt.Errorf("%s: parent and vlan_id belong to a %s, not a %s", where, KindVlan, KindBridge)
	}
	if ifc.MAC != "" {
		if err := checkMAC(where+".mac", ifc.MAC); err != nil {
			return err
		}
	}
	for i, port := range ifc.Ports {
		pw := fmt.Sprintf("%s.ports[%d]", where, i)
		if err := s.checkReference(p, pw, port); err != nil {
			return err
		}
		if spec, alias := p.Network.Physical[port]; alias && !spec.Controlled() {
			return fmt.Errorf("%s %q has control = false and cannot be made a bridge port", pw, port)
		}
		member := ifcs[port]
		switch {
		case member.Kind == KindBridge:
			return fmt.Errorf("%s %q is a %s; a %s cannot be a port of another", pw, port, KindBridge, KindBridge)
		case member.Kind == KindVlan && ifcs[member.Parent].Kind == KindBridge:
			return fmt.Errorf("%s %q is a %s on %s; a %s on a %s cannot be a bridge port",
				pw, port, KindVlan, member.Parent, KindVlan, KindBridge)
		}
		// The bridge's MTU goes onto every port, and a VLAN port cannot be
		// raised above its own parent.
		if member.Kind == KindVlan && ifc.MTU != 0 {
			if parentMTU := ifcs[member.Parent].MTU; parentMTU != 0 && parentMTU < ifc.MTU {
				return fmt.Errorf("%s.mtu %d is larger than the mtu %d of %s, the parent of its port %s",
					where, ifc.MTU, parentMTU, member.Parent, port)
			}
		}
	}
	return nil
}

// routeKey identifies one route. Routes are the one block with no name — the
// fields are the identity — so the duplicate check compares them all, as
// parsed values rather than as text.
type routeKey struct {
	destination netip.Prefix
	gateway     netip.Addr
	iface       string
	metric      int64
}

// maxMetric is the kernel's: a route's priority is 32 bits.
const maxMetric = 1<<32 - 1

func (s *Setting) validateRoutes(p *Params) error {
	var ps problems
	// keys holds the routes that passed their own checks, by index.
	keys := map[int]routeKey{}
	var passed []int
	for i, r := range s.Route {
		k, err := s.checkRoute(p, i, r)
		if ps.add(err) {
			continue
		}
		// Two identical routes are not two entries in the table: the kernel
		// holds one, so the second is a line that can never take effect.
		if j := slices.IndexFunc(passed, func(j int) bool { return keys[j] == k }); j >= 0 {
			ps.addf("route[%d] (%s via %s on %s) is the same route as route[%d]",
				i, r.Destination, r.Gateway, r.Interface, passed[j])
			continue
		}
		keys[i] = k
		passed = append(passed, i)
	}
	// The kernel holds one route per destination and metric: a second one to
	// the same place is refused unless its metric differs, and left out, two
	// metrics are both the default. So once a destination has more than one
	// route, each says where it stands.
	toDst := map[netip.Prefix]int{}
	for _, i := range passed {
		toDst[keys[i].destination.Masked()]++
	}
	// A destination missing metrics is one problem, said once, at its first
	// route without one.
	metricAt := map[netip.Prefix]map[int64]int{}
	unmetered := map[netip.Prefix]bool{}
	for _, i := range passed {
		k := keys[i]
		dst := k.destination.Masked()
		if toDst[dst] < 2 {
			continue
		}
		if k.metric == 0 {
			if !unmetered[dst] {
				unmetered[dst] = true
				ps.addf("route[%d]: %d routes go to %s, so each of them needs a metric",
					i, toDst[dst], dst)
			}
			continue
		}
		if metricAt[dst] == nil {
			metricAt[dst] = map[int64]int{}
		}
		if j, dup := metricAt[dst][k.metric]; dup {
			ps.addf("route[%d].metric %d is route[%d]'s too; routes to %s need different metrics",
				i, k.metric, j, dst)
			continue
		}
		metricAt[dst][k.metric] = i
	}
	return ps.err()
}

// checkRoute checks route[i] on its own and returns what identifies it.
func (s *Setting) checkRoute(p *Params, i int, r SettingRoute) (routeKey, error) {
	where := fmt.Sprintf("route[%d]", i)
	dst, err := netip.ParsePrefix(r.Destination)
	if err != nil {
		return routeKey{}, fmt.Errorf("%s.destination %q is not a CIDR prefix: %w", where, r.Destination, err)
	}
	gw, err := netip.ParseAddr(r.Gateway)
	if err != nil {
		return routeKey{}, fmt.Errorf("%s.gateway %q is not an IP address: %w", where, r.Gateway, err)
	}
	// A v4 destination with a v6 gateway (or the reverse) can never be
	// installed; catching it here beats a netlink error at apply time.
	if dst.Addr().Is4() != gw.Is4() {
		return routeKey{}, fmt.Errorf("%s: destination %q and gateway %q are different address families",
			where, r.Destination, r.Gateway)
	}
	if r.Interface == "" {
		return routeKey{}, fmt.Errorf("%s.interface is required", where)
	}
	_, alias := p.Network.Physical[r.Interface]
	if _, entry := s.Network.Interface[r.Interface]; !alias && !entry {
		return routeKey{}, fmt.Errorf("%s.interface %q is neither an alternative name from the params file "+
			"nor an interface in the setting", where, r.Interface)
	}
	if dst.Addr().Is6() && ipv6Off(s.Network.Interface[r.Interface]) {
		return routeKey{}, fmt.Errorf("%s: %s is an IPv6 route, and network.interface.%s.disable_ipv6 = 1 turns IPv6 off on it",
			where, r.Destination, r.Interface)
	}
	if r.Metric < 0 || r.Metric > maxMetric {
		return routeKey{}, fmt.Errorf("%s.metric %d is outside 1..%d (0, or leaving it out, is the kernel's default)",
			where, r.Metric, int64(maxMetric))
	}
	return routeKey{destination: dst, gateway: gw, iface: r.Interface, metric: r.Metric}, nil
}

// validateFirewall checks the input rules and the forward, dnat and snat
// rules. A repeated source is refused everywhere: it is a repeated iptables
// rule, and the second can never match anything the first did not already.
func (s *Setting) validateFirewall(p *Params) error {
	var ps problems
	ps.add(s.validateInputs(p))
	ps.add(s.validateForward(p))
	ps.add(s.validateDnat(p))
	ps.add(s.validateSnat(p))
	return ps.err()
}

func (s *Setting) validateDNS() error {
	var ps problems
	if n := len(s.DNS.Nameservers); n > maxNameservers {
		ps.addf("dns.nameservers has %d entries; at most %d are allowed", n, maxNameservers)
	}
	// resolv.conf takes at most three nameservers and asks them in order, so a
	// repeat does not add a fallback — it spends one of the three slots asking
	// the same server twice.
	seen := map[netip.Addr]int{}
	for i, ns := range s.DNS.Nameservers {
		addr, err := netip.ParseAddr(ns)
		if err != nil {
			ps.addf("dns.nameservers[%d] %q is not an IP address: %w", i, ns, err)
			continue
		}
		if j, dup := seen[addr]; dup {
			ps.addf("dns.nameservers[%d] %q is the same address as [%d] %q", i, ns, j, s.DNS.Nameservers[j])
			continue
		}
		seen[addr] = i
	}
	// A search entry is a domain name and nothing else: the resolver appends it
	// to an unqualified query, so anything that is not a name can never match.
	// It is also written verbatim onto the search line of resolv.conf, where a
	// value carrying whitespace would silently split into two entries and one
	// carrying a newline could add a directive of its own. Requiring a
	// well-formed name rules out both.
	//
	// DNS names are case-insensitive, so "Example.com" and "example.com" are
	// one search domain. Lowering is exact here rather than merely close:
	// checkDomainName has already restricted every label to ASCII letters,
	// digits and '-', so there is no Unicode folding to get wrong. The
	// resolver walks the search list in order and stops at the first answer,
	// so a repeat is a domain that gets queried twice on every failed lookup
	// and can never produce a result the earlier entry did not.
	folded := map[string]int{}
	for i, d := range s.DNS.Search {
		if ps.add(checkDomainName(fmt.Sprintf("dns.search[%d]", i), d)) {
			continue
		}
		if j, dup := folded[strings.ToLower(d)]; dup {
			ps.addf("dns.search[%d] %q is the same domain as [%d] %q", i, d, j, s.DNS.Search[j])
			continue
		}
		folded[strings.ToLower(d)] = i
	}
	return ps.err()
}

// checkDomainName validates one domain name, label by label. It is the single
// definition of "a domain name" in this package: dns.search uses it, and so do
// the domain and host var types.
//
// A label-by-label check is what a regexp over the whole string cannot be. The
// character set is the easy half; the parts that matter are the per-label
// length, the empty label that "a..b" hides, and the leading or trailing '-'.
// A name that breaks any of them is one no resolver will answer for, so a
// search path built from it can never match and a host built from it can never
// be reached — both better refused here than left to fail silently at every
// lookup.
func checkDomainName(where, name string) error {
	if name == "" {
		return fmt.Errorf("%s is empty", where)
	}
	if len(name) > maxDomainLen {
		return fmt.Errorf("%s %q is %d characters, longer than the %d a domain name may be",
			where, name, len(name), maxDomainLen)
	}
	for _, label := range strings.Split(name, ".") {
		switch {
		case label == "":
			return fmt.Errorf("%s %q has an empty label — a leading, trailing or doubled '.'",
				where, name)
		case len(label) > maxLabelLen:
			return fmt.Errorf("%s %q: label %q is %d characters, longer than the %d a label may be",
				where, name, label, len(label), maxLabelLen)
		case label[0] == '-' || label[len(label)-1] == '-':
			return fmt.Errorf("%s %q: label %q must not start or end with '-'", where, name, label)
		}
		for _, r := range label {
			if !isLabelChar(r) {
				return fmt.Errorf("%s %q: label %q must be letters, digits or '-' (found %q)",
					where, name, label, r)
			}
		}
	}
	return nil
}

func isLabelChar(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-'
}

func (s *Setting) validateHostname() error {
	if s.Hostname.Hostname == "" {
		return fmt.Errorf("hostname.hostname is required")
	}
	if !hostnameRE.MatchString(s.Hostname.Hostname) {
		return fmt.Errorf("hostname.hostname %q is not a valid host name", s.Hostname.Hostname)
	}
	return nil
}

func (s *Setting) validateTimezone(p *Params) error {
	if s.Timezone.Timezone == "" {
		return fmt.Errorf("timezone.timezone is required")
	}
	ok, err := platform.TimezoneExists(p.Paths.ZoneinfoDir, s.Timezone.Timezone)
	if err != nil {
		return fmt.Errorf("validate timezone: %w", err)
	}
	if !ok {
		return fmt.Errorf("timezone.timezone %q is not a zone under %s",
			s.Timezone.Timezone, p.Paths.ZoneinfoDir)
	}
	return nil
}

func (s *Setting) validateServices(p *Params) error {
	var ps problems
	for _, name := range sortedKeys(s.Service) {
		svc := s.Service[name]
		where := "service." + name
		// The firewall is a service in the setting file but has no unit, so it
		// is deliberately absent from the params service list.
		if name == SyntheticFirewallService {
			if len(svc.Vars) > 0 {
				ps.addf("%s: the firewall service takes no vars", where)
			}
			continue
		}
		spec, ok := p.Service[name]
		if !ok {
			ps.addf("%s is not declared in the params file", where)
			continue
		}
		ps.add(validateVars(where, spec, svc, p))
	}
	return ps.err()
}

// validateVars checks one service's values against its declared types, each
// var on its own.
//
// Undeclared keys are rejected outright: a var the params file never declared
// is either a typo or a value nothing will ever read, and both are better
// caught now than discovered when a template renders without it.
func validateVars(where string, spec ServiceSpec, svc SettingService, _ *Params) error {
	var ps problems
	for _, key := range sortedKeys(svc.Vars) {
		if _, ok := spec.Vars[key]; !ok {
			ps.addf("%s.vars.%s is not declared in the params file", where, key)
		}
	}
	for _, key := range sortedKeys(spec.Vars) {
		ps.add(spec.Vars[key].checkValue(fmt.Sprintf("%s.vars.%s", where, key), svc.Vars[key], svc.Enabled))
	}
	return ps.err()
}

// ValidateVars checks a candidate vars map for one service without touching
// any state, so a gRPC handler can reject a bad payload before anything is
// written or restarted.
func (p *Params) ValidateVars(service string, enabled bool, vars map[string]any) error {
	spec, ok := p.Service[service]
	if !ok {
		return fmt.Errorf("service %q is not declared", service)
	}
	return validateVars("service."+service, spec, SettingService{Enabled: enabled, Vars: vars}, p)
}

// firstDuplicate returns the indexes of the first repeated key: repeat is where
// the second occurrence is, first is where that value already appeared. Both
// are -1 when every key is distinct.
//
// Callers pass a key rather than the raw string, so that two spellings of one
// thing count as the repeat they are — "2001:DB8::1/64" and "2001:db8::1/64"
// are one prefix — while the caller still quotes what was actually written.
// (netip does treat 192.168.1.1 and ::ffff:192.168.1.1 as distinct; that is its
// model of the two, and not worth unpicking here.)
//
// Reporting the second occurrence is deliberate: it is the line that was added,
// which is the one an operator wants pointed at.
func firstDuplicate[T comparable](keys []T) (first, repeat int) {
	seen := make(map[T]int, len(keys))
	for i, k := range keys {
		if j, dup := seen[k]; dup {
			return j, i
		}
		seen[k] = i
	}
	return -1, -1
}

func sortedKeys[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// checkLink checks a NIC's autoneg, speed and duplex: none of them, autoneg
// alone, or speed and duplex with autoneg either way.
func checkLink(where string, ifc SettingInterface) error {
	if ifc.Speed < 0 {
		return fmt.Errorf("%s.speed %d must be a number of Mb/s, above 0", where, ifc.Speed)
	}
	if ifc.Duplex != "" && ifc.Duplex != platform.DuplexFull && ifc.Duplex != platform.DuplexHalf {
		return fmt.Errorf("%s.duplex %q must be %q or %q", where, ifc.Duplex, platform.DuplexFull, platform.DuplexHalf)
	}
	speed, duplex := ifc.Speed != 0, ifc.Duplex != ""
	switch {
	case speed != duplex:
		return fmt.Errorf("%s: speed and duplex go together", where)
	case ifc.Autoneg == nil && speed:
		return fmt.Errorf("%s: speed and duplex need autoneg, true to advertise only them or false to force them", where)
	case ifc.Autoneg != nil && !*ifc.Autoneg && !speed:
		return fmt.Errorf("%s: autoneg = false needs the speed and duplex to force", where)
	}
	return nil
}
