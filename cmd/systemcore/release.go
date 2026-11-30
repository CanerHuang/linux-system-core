package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/subsys/dnsctl"
	"systemcore/internal/subsys/netctl"
)

// runRelease is -release: it gives back what the network takeover took, as
// the takeover record in [paths] state_dir has it (netctl.Release,
// dnsctl.Release), so that at the next boot the network is configured by
// what configured it before systemCore. Nothing is started or stopped, and
// the addresses, routes and firewall rules stay as they are until the
// reboot. It writes a line for each thing it did or found, and removes the
// record when nothing failed. It returns the exit status: 0, or 1 when the
// params file does not load or something could not be done.
func runRelease(ctx context.Context, configPath string, out io.Writer) int {
	p, err := config.LoadParams(configPath)
	if err != nil {
		list, n := config.List(err)
		for _, e := range list {
			fmt.Fprintln(out, e)
		}
		if more := n - len(list); more > 0 {
			fmt.Fprintf(out, "… and %d more problems\n", more)
		}
		fmt.Fprintln(out, "nothing was changed: -release needs the params file the daemon ran with")
		return 1
	}
	run := platform.ExecRunner{Timeout: p.System.Cmd.Timeout.AsDuration()}
	sc := platform.Systemctl{Path: p.Paths.Systemctl, Run: run}
	return release(ctx, p, sc, dnsctl.New(p, sc), "/proc", out)
}

func release(ctx context.Context, p *config.Params, sc platform.Systemctl, dns *dnsctl.Controller, proc string, out io.Writer) int {
	tl := platform.NewTakeoverLog(p.Paths.StateDir)
	rec, err := tl.Load()
	if err != nil {
		fmt.Fprintf(out, "failed %v\n", err)
		fmt.Fprintln(out, "nothing was changed: move the record aside to go by [network.takeover] and what is masked now")
		return 1
	}
	if rec == nil {
		fmt.Fprintf(out, "record none: %s is not there; going by [network.takeover] and what is masked now\n", tl.Path())
	} else {
		fmt.Fprintf(out, "record %s\n", tl.Path())
	}
	for _, pid := range daemonsRunning(proc) {
		fmt.Fprintf(out, "note systemcore is running (pid %d): it takes the network over again when it starts, and from devices it starts managing; stop it first\n", pid)
	}

	r := platform.NewRelease(rec)
	netctl.Release(ctx, p, sc, r)
	dns.Release(ctx, r)
	// What the record has that the params file no longer names.
	for _, unit := range r.Unseen() {
		ch, _ := r.Change(unit)
		platform.ReleaseUnit(ctx, sc, unit, ch, r)
	}
	for _, line := range r.Lines() {
		fmt.Fprintln(out, line)
	}
	if r.Failed() {
		fmt.Fprintln(out, "the record stays: run systemcore -release again once what failed is fixed")
		return 1
	}
	if rec != nil {
		if err := tl.Remove(); err != nil {
			fmt.Fprintf(out, "failed remove %s: %v\n", tl.Path(), err)
			return 1
		}
		fmt.Fprintf(out, "removed %s\n", tl.Path())
	}
	fmt.Fprintln(out, "reboot to hand the network back: until then the addresses, routes and firewall rules systemcore set stay; "+
		"after it, what configured the network before systemcore does so again, from its own files, not from what systemcore last set")
	return 0
}

// daemonsRunning returns the pids of the other systemcore processes running
// a daemon, by their command line under proc: systemcore with no -check,
// -release or -version.
func daemonsRunning(proc string) []int {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return nil
	}
	self := os.Getpid()
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(proc, e.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		if filepath.Base(args[0]) != "systemcore" {
			continue
		}
		daemon := true
		for _, a := range args[1:] {
			switch strings.TrimLeft(a, "-") {
			case "check", "release", "version":
				daemon = false
			}
		}
		if daemon {
			pids = append(pids, pid)
		}
	}
	return pids
}
