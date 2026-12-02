package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"

	api "systemcore/pkg/api/v1"
	"systemcore/pkg/version"
)

// cli is what a command runs with.
type cli struct {
	api    api.SystemCoreAPIClient
	health healthpb.HealthClient
	out    io.Writer
	o      options
	// in and prompt are where a confirmation is asked and read; terminal
	// reports whether in is a terminal someone can answer at.
	in       io.Reader
	prompt   io.Writer
	terminal bool
}

func (c *cli) ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), c.o.timeout)
}

// show prints m as JSON with --json, and as text otherwise.
func (c *cli) show(m proto.Message, text func(io.Writer)) error {
	if c.o.json {
		b, err := protojson.MarshalOptions{Multiline: true, Indent: "  ", UseProtoNames: true, EmitUnpopulated: true}.Marshal(m)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(c.out, "%s\n", b)
		return err
	}
	text(c.out)
	return nil
}

type command struct {
	name string // one or two words
	args string // for usage
	help string
	run  func(c *cli, args []string) error
}

// The first version covers what can be read, and the everyday changes:
// starting and stopping services, and exporting and importing the setting.
var commands = []command{
	{"status", "", "everything the daemon manages, at once", cmdStatus},
	{"network", "[-o wide]", "interfaces, and how many VLANs and bridges may be added", cmdNetwork},
	{"route", "", "the routes", cmdRoute},
	{"firewall", "", "the firewall switch and its rules", cmdFirewall},
	{"dns", "", "nameservers and search domains", cmdDNS},
	{"hostname", "", "the host name", cmdHostname},
	{"timezone", "", "the time zone", cmdTimezone},
	{"timezone list", "", "every time zone the host knows", cmdTimezoneList},
	{"service", "", "the services and their health", cmdServices},
	{"service config", "<name>", "a service's vars and what each accepts", cmdServiceConfig},
	{"service start", "<name>", "enable a service and start it", serviceChange("start")},
	{"service stop", "<name>", "disable a service and stop it", serviceChange("stop")},
	{"service restart", "<name>", "restart a running service", serviceChange("restart")},
	{"monitor", "", "CPU, memory, disks, uptime and network interface traffic", cmdMonitor},
	{"reset list", "", "the reset actions the params file declares", cmdResetList},
	{"config export", "[-o file]", "the setting file as it is on the box", cmdConfigExport},
	{"config validate", "<file|->", "check a setting file without applying it", cmdConfigValidate},
	{"config import", "[--yes] <file|->", "replace the whole setting and apply it", cmdConfigImport},
	{"version", "", "this tool's version and the daemon's", cmdVersion},
}

// lookup finds the command args start with, two words before one.
func lookup(args []string) (command, []string, bool) {
	for _, n := range []int{2, 1} {
		if len(args) < n {
			continue
		}
		name := strings.Join(args[:n], " ")
		for _, cmd := range commands {
			if cmd.name == name {
				return cmd, args[n:], true
			}
		}
	}
	return command{}, nil, false
}

func noArgs(args []string) error {
	if len(args) > 0 {
		return usagef("unexpected %q", strings.Join(args, " "))
	}
	return nil
}

func oneArg(args []string, what string) (string, error) {
	if len(args) != 1 {
		return "", usagef("want one %s", what)
	}
	return args[0], nil
}

// converge asks the health service how the box's last converge of its whole
// setting came out: SERVING, NOT_SERVING, or UNKNOWN when the daemon cannot
// say.
func (c *cli) converge(ctx context.Context) string {
	resp, err := c.health.Check(ctx, &healthpb.HealthCheckRequest{Service: convergeService})
	if err != nil {
		return "UNKNOWN"
	}
	return resp.GetStatus().String()
}

// convergeService is the daemon's health service name for it.
const convergeService = "systemcore.converge"

func convergeText(status string) string {
	switch status {
	case "SERVING":
		return "yes"
	case "NOT_SERVING":
		return "no: a step of the last full converge failed, or a change that failed could not be put back; see the daemon's log"
	}
	return "unknown"
}

func cmdStatus(c *cli, args []string) error {
	if err := noArgs(args); err != nil {
		return err
	}
	ctx, cancel := c.ctx()
	defer cancel()
	st, err := c.api.SystemStateGet(ctx, &emptypb.Empty{})
	if err != nil {
		return err
	}
	converge := c.converge(ctx)
	if c.o.json {
		state, err := protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}.Marshal(st)
		if err != nil {
			return err
		}
		b, err := json.MarshalIndent(struct {
			Converge string          `json:"converge"`
			State    json.RawMessage `json:"state"`
		}{converge, state}, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(c.out, "%s\n", b)
		return err
	}
	return c.show(st, func(w io.Writer) {
		fmt.Fprintf(w, "converged %s\n", convergeText(converge))
		fmt.Fprintf(w, "hostname  %s\ntimezone  %s\n", st.GetHostname().GetHostname(), st.GetTimezone().GetTimezone())
		fmt.Fprintf(w, "firewall  %s\n", firewallStateText(st.GetFirewall()))
		section(w, "network")
		printInterfaces(w, st.GetInterfaces())
		section(w, "routes")
		printRoutes(w, st.GetRoutes())
		section(w, "firewall")
		printFirewall(w, st.GetFirewall())
		section(w, "dns")
		printDNS(w, st.GetDns())
		section(w, "services")
		printServices(w, st.GetServices())
	})
}

// cmdNetwork shows the main columns; -o wide every field the API reports.
func cmdNetwork(c *cli, args []string) error {
	fs := flag.NewFlagSet("network", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	format := fs.String("o", "", "wide: every field")
	if err := fs.Parse(args); err != nil {
		return usagef("%v", err)
	}
	if err := noArgs(fs.Args()); err != nil {
		return err
	}
	if *format != "" && *format != "wide" {
		return usagef("-o %q: the only format is wide", *format)
	}
	ctx, cancel := c.ctx()
	defer cancel()
	st, err := c.api.NetworkGet(ctx, &emptypb.Empty{})
	if err != nil {
		return err
	}
	return c.show(st, func(w io.Writer) {
		if *format == "wide" {
			printInterfacesWide(w, st.GetInterfaces())
		} else {
			printInterfaces(w, st.GetInterfaces())
		}
		printLimits(w, st.GetLimits())
	})
}

func cmdRoute(c *cli, args []string) error {
	if err := noArgs(args); err != nil {
		return err
	}
	ctx, cancel := c.ctx()
	defer cancel()
	rs, err := c.api.RouteList(ctx, &emptypb.Empty{})
	if err != nil {
		return err
	}
	return c.show(rs, func(w io.Writer) { printRoutes(w, rs.GetRoutes()) })
}

func cmdFirewall(c *cli, args []string) error {
	if err := noArgs(args); err != nil {
		return err
	}
	ctx, cancel := c.ctx()
	defer cancel()
	fw, err := c.api.FirewallGet(ctx, &emptypb.Empty{})
	if err != nil {
		return err
	}
	return c.show(fw, func(w io.Writer) { printFirewall(w, fw) })
}

func cmdDNS(c *cli, args []string) error {
	if err := noArgs(args); err != nil {
		return err
	}
	ctx, cancel := c.ctx()
	defer cancel()
	d, err := c.api.DNSGet(ctx, &emptypb.Empty{})
	if err != nil {
		return err
	}
	return c.show(d, func(w io.Writer) { printDNS(w, d) })
}

func cmdHostname(c *cli, args []string) error {
	if err := noArgs(args); err != nil {
		return err
	}
	ctx, cancel := c.ctx()
	defer cancel()
	h, err := c.api.HostnameGet(ctx, &emptypb.Empty{})
	if err != nil {
		return err
	}
	return c.show(h, func(w io.Writer) { fmt.Fprintln(w, h.GetHostname()) })
}

func cmdTimezone(c *cli, args []string) error {
	if err := noArgs(args); err != nil {
		return err
	}
	ctx, cancel := c.ctx()
	defer cancel()
	tz, err := c.api.TimezoneGet(ctx, &emptypb.Empty{})
	if err != nil {
		return err
	}
	return c.show(tz, func(w io.Writer) { fmt.Fprintln(w, tz.GetTimezone()) })
}

func cmdTimezoneList(c *cli, args []string) error {
	if err := noArgs(args); err != nil {
		return err
	}
	ctx, cancel := c.ctx()
	defer cancel()
	l, err := c.api.TimezoneList(ctx, &emptypb.Empty{})
	if err != nil {
		return err
	}
	return c.show(l, func(w io.Writer) {
		for _, tz := range l.GetTimezones() {
			fmt.Fprintln(w, tz)
		}
	})
}

func cmdServices(c *cli, args []string) error {
	if err := noArgs(args); err != nil {
		return err
	}
	ctx, cancel := c.ctx()
	defer cancel()
	l, err := c.api.ServiceList(ctx, &emptypb.Empty{})
	if err != nil {
		return err
	}
	return c.show(l, func(w io.Writer) { printServices(w, l.GetServices()) })
}

func cmdServiceConfig(c *cli, args []string) error {
	name, err := oneArg(args, "service name")
	if err != nil {
		return err
	}
	ctx, cancel := c.ctx()
	defer cancel()
	sc, err := c.api.ServiceConfigGet(ctx, &api.ServiceRef{Name: name})
	if err != nil {
		return err
	}
	return c.show(sc, func(w io.Writer) { printServiceConfig(w, sc) })
}

// serviceChange is service start, stop or restart. Each answers with the
// service's status after the change, which is what is printed.
func serviceChange(verb string) func(c *cli, args []string) error {
	return func(c *cli, args []string) error {
		name, err := oneArg(args, "service name")
		if err != nil {
			return err
		}
		ctx, cancel := c.ctx()
		defer cancel()
		ref := &api.ServiceRef{Name: name}
		var st *api.ServiceStatus
		switch verb {
		case "start":
			st, err = c.api.ServiceStart(ctx, ref)
		case "stop":
			st, err = c.api.ServiceStop(ctx, ref)
		default:
			st, err = c.api.ServiceRestart(ctx, ref)
		}
		if err != nil {
			return err
		}
		return c.show(st, func(w io.Writer) { printServices(w, []*api.ServiceStatus{st}) })
	}
}

func cmdMonitor(c *cli, args []string) error {
	if err := noArgs(args); err != nil {
		return err
	}
	ctx, cancel := c.ctx()
	defer cancel()
	r, err := c.api.MonitorResource(ctx, &emptypb.Empty{})
	if err != nil {
		return err
	}
	return c.show(r, func(w io.Writer) { printResources(w, r) })
}

func cmdResetList(c *cli, args []string) error {
	if err := noArgs(args); err != nil {
		return err
	}
	ctx, cancel := c.ctx()
	defer cancel()
	l, err := c.api.ResetList(ctx, &emptypb.Empty{})
	if err != nil {
		return err
	}
	return c.show(l, func(w io.Writer) { printResets(w, l.GetActions()) })
}

// cmdConfigExport writes the setting file as the daemon has it on disk. It
// can hold secrets — an SNMP community, say — so a file it writes is 0600.
func cmdConfigExport(c *cli, args []string) error {
	fs := flag.NewFlagSet("config export", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := fs.String("o", "", "write to this file instead of standard output")
	if err := fs.Parse(args); err != nil {
		return usagef("%v", err)
	}
	if err := noArgs(fs.Args()); err != nil {
		return err
	}
	ctx, cancel := c.ctx()
	defer cancel()
	blob, err := c.api.ConfigExport(ctx, &emptypb.Empty{})
	if err != nil {
		return err
	}
	if *file == "" {
		if c.o.json {
			return c.show(blob, nil)
		}
		_, err := c.out.Write(blob.GetContent())
		return err
	}
	if err := writePrivate(*file, blob.GetContent()); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "exported to %s\n", *file)
	return nil
}

// writePrivate replaces path with data, readable by its owner alone: the
// setting can hold secrets such as an SNMP community. It writes a temporary
// file next to path and renames it over, so the mode is 0600 whether or not
// path existed and whatever mode it had; a symbolic link at path is
// replaced, not followed.
func writePrivate(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Chmod(0o600), f.Close()); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func (c *cli) readSetting(args []string) ([]byte, string, error) {
	file, err := oneArg(args, "setting file (or - for standard input)")
	if err != nil {
		return nil, "", err
	}
	if file == "-" {
		b, err := io.ReadAll(c.in)
		return b, "standard input", err
	}
	b, err := os.ReadFile(file)
	return b, file, err
}

func cmdConfigValidate(c *cli, args []string) error {
	content, from, err := c.readSetting(args)
	if err != nil {
		return err
	}
	ctx, cancel := c.ctx()
	defer cancel()
	if _, err := c.api.ConfigValidate(ctx, &api.ConfigBlob{Content: content}); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%s is a valid setting\n", from)
	return nil
}

// cmdConfigImport replaces the whole setting and converges every subsystem to
// it. When the daemon cannot apply it, it puts the old setting back and the
// error says why.
//
// It is the one command that can change the whole box at once — the
// management interface's address included — so the file is validated first
// and nothing is sent when it does not pass, and then someone at a terminal
// confirms, unless --yes says it is meant. Without a terminal to ask at, and
// without --yes, it refuses: a script has to say so.
func cmdConfigImport(c *cli, args []string) error {
	fs := flag.NewFlagSet("config import", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	if err := fs.Parse(args); err != nil {
		return usagef("%v", err)
	}
	if !*yes && (!c.terminal || fs.Arg(0) == "-") {
		return usagef("config import changes the whole box and needs confirming; " +
			"without a terminal to answer at, or with the setting on standard input, give --yes")
	}
	content, from, err := c.readSetting(fs.Args())
	if err != nil {
		return err
	}
	ctx, cancel := c.ctx()
	defer cancel()
	if _, err := c.api.ConfigValidate(ctx, &api.ConfigBlob{Content: content}); err != nil {
		if st, ok := status.FromError(err); ok {
			return status.Errorf(st.Code(), "%s was not sent: %s", from, st.Message())
		}
		return fmt.Errorf("%s was not sent: %w", from, err)
	}
	if !*yes {
		fmt.Fprintf(c.prompt, "This replaces the whole setting with %s (%d bytes) and applies it at once;\n"+
			"the management interface's address can change with it. Type yes to go on: ", from, len(content))
		answer, _ := bufio.NewReader(c.in).ReadString('\n')
		if strings.TrimSpace(answer) != "yes" {
			return fmt.Errorf("not imported")
		}
	}
	if _, err := c.api.ConfigImport(ctx, &api.ConfigBlob{Content: content}); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "imported %s\n", from)
	return nil
}

func cmdVersion(c *cli, args []string) error {
	if err := noArgs(args); err != nil {
		return err
	}
	ctx, cancel := c.ctx()
	defer cancel()
	v, err := c.api.VersionGet(ctx, &emptypb.Empty{})
	if err != nil {
		return err
	}
	if c.o.json {
		// Both programs' versions, as the table has them: the client's in
		// the shape of the daemon's message.
		client := &api.VersionInfo{Version: version.Version, Commit: version.Commit, Date: version.Date}
		marshal := protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}
		var parts [2][]byte
		for i, m := range []*api.VersionInfo{client, v} {
			if parts[i], err = marshal.Marshal(m); err != nil {
				return err
			}
		}
		b, err := json.MarshalIndent(struct {
			Client json.RawMessage `json:"client"`
			Daemon json.RawMessage `json:"daemon"`
		}{parts[0], parts[1]}, "", "  ")
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(c.out, "%s\n", b)
		return err
	}
	return c.show(v, func(w io.Writer) {
		fmt.Fprintf(w, "systemcorectl  %s (%s, %s)\n", version.Version, version.Commit, version.Date)
		fmt.Fprintf(w, "systemcore     %s (%s, %s)\n", v.GetVersion(), v.GetCommit(), v.GetDate())
	})
}
