// Package config owns the two TOML files and is the only writer of the
// settable one.
//
//	systemcore.toml          read-only. Deploy-time structure: unit names,
//	                         template locations, rule protocol/port, and the
//	                         type declarations for service vars.
//	systemcore-setting.toml  read-write. Runtime state: enabled, ips, sources,
//	                         and the values of service vars.
//
// Params never changes after Load. Setting is replaced wholesale on every
// successful Update, so readers hold an immutable snapshot and never see a
// half-applied change.
package config

import (
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2/unstable"
)

// Duration decodes TOML strings like "5s" / "1500ms", and nothing else. It is
// a struct so that a bare number is refused rather than read as nanoseconds:
// go-toml puts a number straight into an integer type and asks UnmarshalText
// only for other types.
type Duration struct{ d time.Duration }

func NewDuration(d time.Duration) Duration { return Duration{d} }

func (d Duration) AsDuration() time.Duration { return d.d }
func (d Duration) String() string            { return d.d.String() }

// UnmarshalText is called with a string's value, or a number's or boolean's
// text as it is in the document. The error is go-toml's own kind, pointing at
// text, so that tomlProblems can say where it is.
func (d *Duration) UnmarshalText(text []byte) error {
	v, err := time.ParseDuration(string(text))
	if err != nil {
		return unstable.NewParserError(text, "parse duration %q: %v", text, err)
	}
	d.d = v
	return nil
}

func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// Params is the whole read-only file.
type Params struct {
	Server   ServerParams           `toml:"server"`
	System   SystemParams           `toml:"system"`
	Log      LogParams              `toml:"log"`
	Paths    PathsParams            `toml:"paths"`
	Monitor  MonitorParams          `toml:"monitor"`
	Network  NetworkParams          `toml:"network"`
	Service  map[string]ServiceSpec `toml:"service"`
	Firewall FirewallParams         `toml:"firewall"`
	Reset    map[string]ResetSpec   `toml:"reset"`

	// DefaultSetting seeds systemcore-setting.toml when that file is absent
	// (first run, or an operator deleted it). After the first write the setting
	// file is authoritative; gRPC changes never flow back here.
	DefaultSetting Setting `toml:"default_setting"`

	// serviceOrder / inputOrder / diskOrder preserve the order the tables were
	// declared in. TOML tables decode into maps, which lose it — and for
	// firewall rules that order is load-bearing: iptables evaluates a chain top
	// to bottom, and a randomly-ordered chain would also make the rendered
	// payload differ on every run, defeating the "unchanged means don't
	// restart" comparison. For disks it is the order the rows are reported in.
	serviceOrder  []string
	inputOrder    []string
	diskOrder     []string
	takeoverOrder []string
}

type ServerParams struct {
	GRPC GRPCParams `toml:"grpc"`
}

// GRPCParams describes up to two listeners, each "empty = not opened", with at
// least one required: TCP for remote callers, a unix socket for local ones.
type GRPCParams struct {
	Listen string `toml:"listen"`
	// UnixSocket is the socket file's path. The daemon creates it, so it is
	// not expected to exist; its directory is systemd's RuntimeDirectory.
	UnixSocket string `toml:"unix_socket"`
	// UnixSocketMode and UnixSocketGroup are the socket's whole trust
	// boundary — whoever can write the file can connect, and TLS does not
	// apply to it. Both are ignored when UnixSocket is empty.
	UnixSocketMode string `toml:"unix_socket_mode"`
	// UnixSocketGroup empty means the socket keeps the daemon's own group.
	UnixSocketGroup string `toml:"unix_socket_group"`

	TLS       TLSParams       `toml:"tls"`
	Keepalive KeepaliveParams `toml:"keepalive"`
	// Reflection turns on gRPC server reflection on both listeners, so a
	// client such as grpcurl can list and call the API without the proto.
	Reflection bool `toml:"reflection"`
}

// UnixSocketFileMode is UnixSocketMode as a permission mode. Validate has
// already refused any value this rejects.
func (g GRPCParams) UnixSocketFileMode() (fs.FileMode, error) {
	return parseSocketMode(g.UnixSocketMode)
}

// TLS modes for [server.grpc.tls].mode. Matching is case-sensitive.
const (
	TLSModePlaintext = "plaintext"
	TLSModeTLS       = "tls"
	TLSModeMTLS      = "mtls"
)

// TLSParams is the TCP listener's transport security. It does not apply to the
// unix socket, whose trust boundary is the socket file's permissions.
//
// The mode is stated outright rather than inferred from which paths are filled
// in, so a security posture cannot be downgraded by deleting a line: clearing
// client_ca under mode = "mtls" is a load error, where inference would have
// quietly turned it into one-way TLS that accepts any client. In return the
// three paths may keep their values across mode changes — only the ones the
// mode uses are read, and the rest are ignored without so much as a stat.
type TLSParams struct {
	// Mode is one of the TLSMode* constants, or empty for plaintext. Read it
	// through EffectiveMode, never directly.
	Mode string `toml:"mode"`
	Cert string `toml:"cert"`
	Key  string `toml:"key"`
	// ClientCA is the PEM bundle client certificates are verified against
	// under mtls. Several CAs may be concatenated.
	ClientCA string `toml:"client_ca"`
}

// EffectiveMode is Mode with the empty default resolved, so callers never see
// an empty string.
func (t TLSParams) EffectiveMode() string {
	if t.Mode == "" {
		return TLSModePlaintext
	}
	return t.Mode
}

func (t TLSParams) Enabled() bool { return t.EffectiveMode() != TLSModePlaintext }

// KeepaliveParams are handed to grpc.KeepaliveParams and
// grpc.KeepaliveEnforcementPolicy.
//
// All three have to be written out, because zero does not mean "off" to
// grpc-go — it means "use my default", and those defaults are nothing like the
// values here: 2 hours for Time, 20s for Timeout, 5 minutes for MinTime. A
// field left at zero would silently behave as if this block had not been
// written at all.
type KeepaliveParams struct {
	// Time is how long a connection may be idle before the server pings the
	// client to check it is still there.
	Time Duration `toml:"time"`
	// Timeout is how long the server waits for the ping to be acked before it
	// drops the connection.
	Timeout Duration `toml:"timeout"`
	// MinTime is the enforcement policy in the other direction: a client that
	// pings more often than this collects strikes and is eventually sent
	// GOAWAY. It bounds what clients may do, not what this server does.
	MinTime Duration `toml:"min_time"`
}

type SystemParams struct {
	Cmd   CmdParams   `toml:"cmd"`
	Power PowerParams `toml:"power"`
}

type CmdParams struct {
	// Timeout bounds every external command (systemctl, iptables).
	Timeout Duration `toml:"timeout"`
}

type PowerParams struct {
	// Delay is how long SystemReboot / Poweroff wait before calling systemctl,
	// so the OK response reaches the caller before the connection drops.
	Delay Duration `toml:"delay"`
}

type LogParams struct {
	Level string `toml:"level"`
}

// PathsParams holds only global paths: external tools plus the /etc files
// systemCore owns outright. Per-service template/output paths live in the
// service's own block.
type PathsParams struct {
	Systemctl     string `toml:"systemctl"`
	ResolvConf    string `toml:"resolv_conf"`
	HostnameFile  string `toml:"hostname_file"`
	HostsFile     string `toml:"hosts_file"`
	ZoneinfoDir   string `toml:"zoneinfo_dir"`
	TimezoneFile  string `toml:"timezone_file"`
	LocaltimeFile string `toml:"localtime_file"`
	// StateDir holds what the daemon keeps about the host for itself, such
	// as the takeover record. Left out, it is DefaultStateDir.
	StateDir string `toml:"state_dir"`
}

// DefaultStateDir is [paths] state_dir when the params file leaves it out.
const DefaultStateDir = "/var/lib/systemcore"

type MonitorParams struct {
	// CPUSampleInterval is also the MonitorResourceStream push cadence: every
	// sample is pushed, so there is no separate push interval.
	CPUSampleInterval    Duration `toml:"cpu_sample_interval"`
	ServiceCheckInterval Duration `toml:"service_check_interval"`
	// Disk maps a display alias to the mount it reports on. Empty means the
	// box reports no disk usage.
	Disk map[string]DiskSpec `toml:"disk"`
	// ExtraInterfaces are devices whose traffic the resource samples report
	// besides NetworkGet's interfaces, and nothing else is done with: a full
	// device name, or a prefix ending in "*", as [network.discover] hide.
	ExtraInterfaces []string `toml:"extra_interfaces"`
}

// Extra reports a device ExtraInterfaces lists.
func (m MonitorParams) Extra(name string) bool {
	for _, e := range m.ExtraInterfaces {
		if prefix, ok := strings.CutSuffix(e, "*"); ok && strings.HasPrefix(name, prefix) || e == name {
			return true
		}
	}
	return false
}

// DiskSpec is one [monitor.disk.<alias>] block. The alias is what the caller
// shows, so the mount can move without the front end following it.
type DiskSpec struct {
	Mount string `toml:"mount"`
}

// NetworkParams is the read-only half of the network: alternative names for
// physical NICs, and how many VLAN and bridge interfaces the setting may
// define. Everything else about interfaces lives in the setting.
type NetworkParams struct {
	Physical map[string]PhysicalSpec `toml:"physical"`
	Vlan     KindLimit               `toml:"vlan"`
	Bridge   KindLimit               `toml:"bridge"`
	Discover DiscoverParams          `toml:"discover"`
	// Takeover lists the units that would fight this daemon over the NICs,
	// and what to do about each before configuring anything. Read it in
	// declaration order through Params.TakeoverNames.
	Takeover map[string]TakeoverSpec `toml:"takeover"`
	Kernel   KernelParams            `toml:"kernel"`
}

// KernelParams is [network.kernel]: the kernel network parameters that decide
// what the box does, one value for the whole box. Each is the kernel's number,
// and one left out (nil) is never touched.
type KernelParams struct {
	// IPv6Forwarding is net.ipv6.conf.all.forwarding, the only switch IPv6
	// forwarding has: 0 off, 1 on.
	IPv6Forwarding *int `toml:"ipv6_forwarding"`
	// RPFilter is IPv4 reverse path filtering, 0 off, 1 strict, 2 loose. The
	// kernel uses the larger of all and the device's value, so it is written
	// to all, default and every device.
	RPFilter *int `toml:"rp_filter"`
	// IgnoreRoutesWithLinkdown 1 leaves routes on a link without carrier
	// unused, for IPv4 and IPv6; written to all, default and every device.
	IgnoreRoutesWithLinkdown *int `toml:"ignore_routes_with_linkdown"`
	// KeepAddrOnDown 1 keeps a device's IPv6 addresses when it goes down;
	// written to all, default and every device.
	KeepAddrOnDown *int `toml:"keep_addr_on_down"`
}

// Takeover actions.
const (
	// TakeoverDisable removes the unit's install links: enough for a unit
	// only its own [Install] section starts.
	TakeoverDisable = "disable"
	// TakeoverMask links the unit to /dev/null, which also holds against a
	// generator re-enabling it, a Requires= from another unit and socket
	// activation.
	TakeoverMask = "mask"
)

// TakeoverSpec is one [network.takeover.<name>].
type TakeoverSpec struct {
	// Unit is a systemd unit, or a template ("ifup@.service") meaning one
	// instance per managed NIC.
	Unit   string `toml:"unit"`
	Action string `toml:"action"`
	// Stop stops the unit when it is running, after the action when that is
	// a mask and before it when that is a disable.
	Stop bool `toml:"stop"`
}

// Template reports a template unit, prefix@.suffix, which stands for one
// instance per managed NIC.
func (t TakeoverSpec) Template() bool {
	at := strings.LastIndexByte(t.Unit, '@')
	return at > 0 && at+1 < len(t.Unit) && t.Unit[at+1] == '.'
}

// DiscoverParams decides which devices without an alternative name are
// listed, and so can be configured, used as a VLAN's parent or made a bridge
// port. The VLANs and bridges the setting defines are not subject to it.
type DiscoverParams struct {
	// Kinds are device kinds: "physical" (no link kind, and not the
	// loopback), "loopback", or a link kind as the kernel names it (veth,
	// bond, bridge, ...). Empty, or left out, lists every kind.
	Kinds []string `toml:"kinds"`
	// Hide holds names that are never listed whatever their kind: a whole
	// device name, or a prefix followed by "*". "*" alone hides every device
	// without an alternative name.
	Hide []string `toml:"hide"`
}

// Lists reports whether devices of kind are listed.
func (d DiscoverParams) Lists(kind string) bool {
	return len(d.Kinds) == 0 || slices.Contains(d.Kinds, kind)
}

// Hides reports whether Hide matches name.
func (d DiscoverParams) Hides(name string) bool {
	for _, h := range d.Hide {
		if prefix, ok := strings.CutSuffix(h, "*"); ok && strings.HasPrefix(name, prefix) || h == name {
			return true
		}
	}
	return false
}

// PhysicalSpec gives a physical NIC an alternative name,
// [network.physical.<name>]. A NIC that has one answers to it alone: its
// device name is accepted nowhere, so control = false cannot be got around
// by naming the device instead.
type PhysicalSpec struct {
	Device string `toml:"device"`
	// Control false means gRPC may not change this NIC's ips or mtu, nor make
	// it a bridge port — the guard against locking yourself out through the
	// management NIC. Left out, it is true; read it through Controlled.
	Control *bool `toml:"control"`
}

// Controlled is Control with its default resolved.
func (s PhysicalSpec) Controlled() bool { return s.Control == nil || *s.Control }

// KindLimit is [network.vlan] or [network.bridge]. Max is how many interfaces
// of the kind the setting may define; 0, which is also what leaving the table
// out gives, means none. Control false means gRPC may not add, delete or
// re-plumb interfaces of the kind; the ips and mtu of the ones there are can
// still be set. Left out, it is true; read it through Controlled.
type KindLimit struct {
	Max     int   `toml:"max"`
	Control *bool `toml:"control"`
}

// Controlled is Control with its default resolved.
func (k KindLimit) Controlled() bool { return k.Control == nil || *k.Control }

// NetName is what a network name refers to on this host.
type NetName struct {
	// Device is the kernel's name for the interface.
	Device string
	// Alias is true for an alternative name from [network.physical.*].
	Alias bool
	// Control is false for an alternative name with control = false, and
	// true for every other name.
	Control bool
}

// Resolve maps a network name to the interface it means: an alternative name
// to its device, any other name to itself. ok is false for the device of a
// NIC that has an alternative name, unless the two are the same word: that
// NIC answers to the alternative name alone.
func (n NetworkParams) Resolve(name string) (NetName, bool) {
	if spec, ok := n.Physical[name]; ok {
		return NetName{Device: spec.Device, Alias: true, Control: spec.Controlled()}, true
	}
	if n.Hidden(name) {
		return NetName{}, false
	}
	return NetName{Device: name, Control: true}, true
}

// Hidden reports whether name is the device of a NIC that has a different
// alternative name, and so not a name of its own.
func (n NetworkParams) Hidden(name string) bool {
	for alias, spec := range n.Physical {
		if spec.Device == name && alias != name {
			return true
		}
	}
	return false
}

// ServiceSpec is one [service.<name>] block. Template and Config come as a
// pair: both set means the service has a config file to generate, neither set
// means it has none (ssh is start/stop only).
type ServiceSpec struct {
	Unit     string             `toml:"unit"`
	Control  bool               `toml:"control"`
	Template string             `toml:"template"`
	Config   string             `toml:"config"`
	Vars     map[string]VarSpec `toml:"vars"`
}

// HasTemplate reports whether this service generates a config file.
func (s ServiceSpec) HasTemplate() bool { return s.Template != "" && s.Config != "" }

type FirewallParams struct {
	Control          bool   `toml:"control"`
	IPTables         string `toml:"iptables"`
	IPTablesRestore  string `toml:"iptables_restore"`
	IP6Tables        string `toml:"ip6tables"`
	IP6TablesRestore string `toml:"ip6tables_restore"`

	Input map[string]InputSpec `toml:"input"`
	// Forward, Dnat and Snat limit the rules of each kind the setting may
	// have; the rules themselves are the setting's.
	Forward ForwardLimit `toml:"forward"`
	Dnat    DnatLimit    `toml:"dnat"`
	Snat    SnatLimit    `toml:"snat"`
}

// IPv6Managed reports whether IPv6 rules should be pushed at all. There is no
// separate flag: leaving the ip6tables paths empty is how you say "don't manage
// v6". Whether it is actually usable is decided by probing at startup.
func (f FirewallParams) IPv6Managed() bool {
	return f.IP6Tables != "" && f.IP6TablesRestore != ""
}

// InputSpec is one [firewall.input.<name>]: a port this box serves, over
// tcp, udp or sctp, or icmp. Port fixes it; Ports instead gives the range the
// setting picks one port, or a short run of them, from. icmp has neither.
type InputSpec struct {
	Protocol string `toml:"protocol"`
	Port     uint16 `toml:"port"`
	// Ports holds a port (an integer) or a "start-end" range per item; read
	// it through PortRanges.
	Ports   []any `toml:"ports"`
	Control bool  `toml:"control"`
	// Interfaces are the most the port may be opened on: names, or prefixes
	// ending in *. Empty means any.
	Interfaces []string `toml:"interfaces"`
}

// Ranged reports a rule whose port the setting picks.
func (s InputSpec) Ranged() bool { return len(s.Ports) > 0 }

// PortRanges is Ports parsed; validation has refused a list that does not
// parse.
func (s InputSpec) PortRanges() []PortRange {
	r, _ := parsePorts("", s.Ports)
	return r
}

// ResetSpec is one [reset.<name>] action: stop services, wipe targets, then
// either reboot or restart what was stopped.
type ResetSpec struct {
	StopServices []string `toml:"stop_services"`
	Targets      []string `toml:"targets"`
	Reboot       bool     `toml:"reboot"`
}

// ServiceNames returns service names in declaration order, which is also the
// order the reconcile engine converges them in.
func (p *Params) ServiceNames() []string { return append([]string(nil), p.serviceOrder...) }

// InputNames returns firewall input rule names in declaration order, which is
// the order they are emitted into the chain; rules a params built in code has
// without an order follow, by name.
func (p *Params) InputNames() []string {
	out := make([]string, 0, len(p.Firewall.Input))
	for _, name := range p.inputOrder {
		if _, ok := p.Firewall.Input[name]; ok {
			out = append(out, name)
		}
	}
	for _, name := range sortedKeys(p.Firewall.Input) {
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// DiskNames returns disk aliases in declaration order, which is the order they
// are reported in.
func (p *Params) DiskNames() []string { return append([]string(nil), p.diskOrder...) }

// TakeoverNames returns the [network.takeover.*] names in declaration order,
// which is the order they are taken over in. Names the file did not declare —
// Params built or changed in code — follow, sorted.
func (p *Params) TakeoverNames() []string {
	out := make([]string, 0, len(p.Network.Takeover))
	for _, name := range p.takeoverOrder {
		if _, ok := p.Network.Takeover[name]; ok {
			out = append(out, name)
		}
	}
	for _, name := range sortedKeys(p.Network.Takeover) {
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// ForwardLimit is [firewall.forward]: how many forward rules the setting may
// have, whether gRPC may change them, and the interfaces they may name.
// Leaving the table out gives max 0: none.
type ForwardLimit struct {
	Max     int   `toml:"max"`
	Control *bool `toml:"control"`
	// Interfaces, when set, are the only names a rule's in and out may be,
	// and both have to be given.
	Interfaces []string `toml:"interfaces"`
}

// DnatLimit is [firewall.dnat]. Ports, when set, are the only outside ports
// a rule may forward: a port (an integer) or a "start-end" range per item.
type DnatLimit struct {
	Max     int   `toml:"max"`
	Control *bool `toml:"control"`
	Ports   []any `toml:"ports"`
}

// PortRanges is Ports parsed.
func (d DnatLimit) PortRanges() []PortRange {
	r, _ := parsePorts("", d.Ports)
	return r
}

// SnatLimit is [firewall.snat]. Interfaces, when set, are the only names a
// rule's out may be.
type SnatLimit struct {
	Max        int      `toml:"max"`
	Control    *bool    `toml:"control"`
	Interfaces []string `toml:"interfaces"`
}

func (l ForwardLimit) Controlled() bool { return l.Control == nil || *l.Control }
func (l DnatLimit) Controlled() bool    { return l.Control == nil || *l.Control }
func (l SnatLimit) Controlled() bool    { return l.Control == nil || *l.Control }
