package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/server"
	"systemcore/internal/subsys/fwctl"
	"systemcore/internal/subsys/netctl"
	"systemcore/pkg/version"
)

// runCheck is -check: it loads and validates both files as a start would,
// then checks what on this host would stop a start before it changes
// anything — iptables not running, a NIC with an alternative name not
// there, the TLS certificate and key not loading. It writes nothing and
// changes nothing. Problems are a line each, followed by how many there
// were; with none, the summary below. It returns the exit status: 0 when the
// daemon can start with these files, 1 when it cannot.
//
// The summary is a line per fact, the first word saying what it is, the
// fields separated by single spaces, for scripts to read:
//
//	version <version>
//	config <params file>
//	setting <setting file> existing|missing
//	takeover <unit> mask|disable
//	interface <name> <device> enabled|disabled physical|vlan|bridge
//	address <name> <device> <prefix>
//	route <destination> <gateway>|- <interface> <metric>
//	session local <address> <device>|- kept|removed|unmanaged|unknown
//	session peer <address> onlink|routed|unrouted|unmanaged|unknown
//	note <text>
//	ok
//
// A missing setting file means the start writes [default_setting] there,
// and the lines are that seed's. Every address on an interface listed that
// is not on an address line goes when the daemon starts. The session lines
// are there with conn, an SSH connection to this host: what the start does
// to its local address, and whether a route back to its peer stays
// (netctl.Session).
func runCheck(ctx context.Context, configPath, settingPath string, conn *sshConnection, out io.Writer) int {
	in, err := config.Inspect(configPath, settingPath)
	var problems []string
	var more int
	if err != nil {
		list, n := config.List(err)
		for _, e := range list {
			problems = append(problems, e.Error())
		}
		more = n - len(list)
	}
	var notes []string
	nl, nlErr := platform.NewNetlink()
	if nlErr == nil {
		defer nl.Close()
	}
	if in != nil {
		hp, hn := checkHost(ctx, in.Params, nl, nlErr)
		problems = append(problems, hp...)
		notes = append(notes, hn...)
	}
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(out, p)
		}
		if more > 0 {
			fmt.Fprintf(out, "… and %d more problems\n", more)
		}
		n := len(problems) + more
		fmt.Fprintf(out, "%d %s: systemcore does not start with these files on this host\n", n, plural(n, "problem", "problems"))
		return 1
	}

	p, s := in.Params, in.Setting
	fmt.Fprintf(out, "version %s\n", version.Info())
	fmt.Fprintf(out, "config %s\n", configPath)
	if in.SettingMissing {
		fmt.Fprintf(out, "setting %s missing\n", settingPath)
		notes = append([]string{"the setting file is not there: the first start writes [default_setting] to it, which is what the lines here are"}, notes...)
	} else {
		fmt.Fprintf(out, "setting %s existing\n", settingPath)
	}
	if len(in.Backfill) > 0 {
		notes = append(notes, fmt.Sprintf("the start adds these services from [default_setting] to the setting file: %s", strings.Join(in.Backfill, " ")))
	}
	if len(in.MACs) > 0 {
		notes = append(notes, fmt.Sprintf("the start gives these bridges a random mac and writes it to the setting file: %s", strings.Join(in.MACs, " ")))
	}
	if in.BackfillErr != nil {
		notes = append(notes, fmt.Sprintf("the start uses what it fills in, but cannot write it to the setting file: %v", in.BackfillErr))
	}
	for _, name := range p.TakeoverNames() {
		t := p.Network.Takeover[name]
		fmt.Fprintf(out, "takeover %s %s\n", t.Unit, t.Action)
	}
	for _, ifc := range netctl.Plan(p, s) {
		state, kind := "enabled", ifc.Kind
		if !ifc.Enabled {
			state = "disabled"
		}
		if kind == "" {
			kind = "physical"
		}
		fmt.Fprintf(out, "interface %s %s %s %s\n", ifc.Name, ifc.Device, state, kind)
		for _, ip := range ifc.IPs {
			fmt.Fprintf(out, "address %s %s %s\n", ifc.Name, ifc.Device, canonicalPrefix(ip))
		}
	}
	for _, rt := range s.Route {
		gw := rt.Gateway
		if gw == "" {
			gw = "-"
		}
		fmt.Fprintf(out, "route %s %s %s %d\n", canonicalPrefix(rt.Destination), gw, rt.Interface, rt.Metric)
	}
	if conn != nil {
		device, local, peer := "", netctl.SessionUnknown, netctl.SessionUnknown
		if nlErr == nil {
			device, local, peer = netctl.Session(p, s, nl, conn.local, conn.peer)
		}
		if device == "" {
			device = "-"
		}
		fmt.Fprintf(out, "session local %s %s %s\n", conn.local.Unmap().WithZone(""), device, local)
		fmt.Fprintf(out, "session peer %s %s\n", conn.peer.Unmap().WithZone(""), peer)
	}
	for _, n := range notes {
		fmt.Fprintf(out, "note %s\n", n)
	}
	fmt.Fprintln(out, "ok")
	return 0
}

// checkHost returns what on this host would stop a start with p, a problem
// a line, and what is worth knowing but stops nothing.
func checkHost(ctx context.Context, p *config.Params, nl *platform.Netlink, nlErr error) (problems, notes []string) {
	run := platform.ExecRunner{Timeout: p.System.Cmd.Timeout.AsDuration()}
	fw := fwctl.New(p, run)
	if err := fw.Probe(ctx); err != nil {
		problems = append(problems, fmt.Sprintf("host: %v", err))
	} else if tool := fw.Unusable(); tool != "" {
		notes = append(notes, tool+" does not run: IPv6 is not firewalled")
	}

	if nlErr != nil {
		problems = append(problems, fmt.Sprintf("host: cannot list the network devices: %v", nlErr))
	} else {
		for _, alias := range sortedAliases(p) {
			dev := p.Network.Physical[alias].Device
			switch _, err := nl.LinkByName(dev); {
			case errors.Is(err, platform.ErrLinkNotFound):
				problems = append(problems, fmt.Sprintf("host: network.physical.%s: device %q is not on this host", alias, dev))
			case err != nil:
				problems = append(problems, fmt.Sprintf("host: network.physical.%s: device %q: %v", alias, dev, err))
			}
		}
	}

	if p.Server.GRPC.Listen != "" {
		// Its errors say which key they are about.
		if _, err := server.TCPCredentials(p.Server.GRPC.TLS); err != nil {
			problems = append(problems, fmt.Sprintf("host: %v", err))
		}
	}
	problem, note := checkStateDir(p.Paths.StateDir)
	if problem != "" {
		problems = append(problems, problem)
	}
	if note != "" {
		notes = append(notes, note)
	}
	return problems, notes
}

// checkStateDir checks that the takeover record can be written in dir: the
// nearest part of it that exists is a directory this process may write in,
// asked with access(2), so a read-only file system counts, and nothing is
// made or written. A record there that does not parse is a note: it stops
// only a start that has a unit to take over, and -release.
func checkStateDir(dir string) (problem, note string) {
	at := dir
	for {
		info, err := os.Stat(at)
		if err == nil {
			if !info.IsDir() {
				return fmt.Sprintf("host: paths.state_dir %q: %s is not a directory", dir, at), ""
			}
			break
		}
		// ENOTDIR: a file on the way, which the next round finds.
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, unix.ENOTDIR) {
			return fmt.Sprintf("host: paths.state_dir %q: %v", dir, err), ""
		}
		parent := filepath.Dir(at)
		if parent == at {
			return fmt.Sprintf("host: paths.state_dir %q: no part of it is there", dir), ""
		}
		at = parent
	}
	if err := writable(at); err != nil {
		what := "it"
		if at != dir {
			what = at + ", where it would be made,"
		}
		return fmt.Sprintf("host: paths.state_dir %q: %s cannot be written to (%v), and the takeover record goes there", dir, what, err), ""
	}
	if at == dir {
		if _, err := platform.NewTakeoverLog(dir).Load(); err != nil {
			return "", fmt.Sprintf("the takeover record does not parse (%v): a start that has a unit to take over stops on it, and -release does not run", err)
		}
	}
	return "", ""
}

// writable asks access(2) whether this process may write in path.
var writable = func(path string) error { return unix.Access(path, unix.W_OK) }

// sshConnection is the -ssh-connection value, SSH_CONNECTION as sshd sets it:
// "<peer address> <peer port> <local address> <local port>".
type sshConnection struct{ peer, local netip.Addr }

// parseSSHConnection reads an -ssh-connection value; "" is none.
func parseSSHConnection(s string) (*sshConnection, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	f := strings.Fields(s)
	if len(f) != 4 {
		return nil, fmt.Errorf("-ssh-connection %q: want SSH_CONNECTION's four fields, \"<peer address> <peer port> <local address> <local port>\"", s)
	}
	var c sshConnection
	for i, a := range []*netip.Addr{&c.peer, nil, &c.local, nil} {
		if a == nil {
			if n, err := strconv.Atoi(f[i]); err != nil || n < 0 || n > 65535 {
				return nil, fmt.Errorf("-ssh-connection %q: %q is not a port", s, f[i])
			}
			continue
		}
		addr, err := netip.ParseAddr(f[i])
		if err != nil {
			return nil, fmt.Errorf("-ssh-connection %q: %q is not an address", s, f[i])
		}
		*a = addr
	}
	return &c, nil
}

func sortedAliases(p *config.Params) []string {
	var out []string
	for alias := range p.Network.Physical {
		out = append(out, alias)
	}
	slices.Sort(out)
	return out
}

// canonicalPrefix is s as netip writes it: IPv6 in its shortest form,
// lowercase. The host bits stay.
func canonicalPrefix(s string) string {
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return pfx.String()
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
