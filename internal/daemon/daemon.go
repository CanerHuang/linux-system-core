// Package daemon assembles the components and runs the startup sequence.
//
// The order of Run is deliberate (refactor notes §4) and must not be shuffled:
// everything that can refuse to start does so before the network is taken
// over, because a daemon that dies after stopping the network managers leaves
// a box nobody can reach. From the takeover on, failures are logged and the
// daemon keeps going, so the API is there to fix whatever went wrong.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"systemcore/internal/config"
	"systemcore/internal/monitor"
	"systemcore/internal/platform"
	"systemcore/internal/reconcile"
	"systemcore/internal/resetctl"
	"systemcore/internal/server"
	"systemcore/internal/subsys/dnsctl"
	"systemcore/internal/subsys/fwctl"
	"systemcore/internal/subsys/hostctl"
	"systemcore/internal/subsys/netctl"
	"systemcore/internal/subsys/svcctl"
	"systemcore/internal/subsys/tzctl"
)

// shutdownGrace is how long in-flight RPCs get to finish once the daemon is
// asked to stop. Streams never finish on their own, so this is effectively
// the time a unary call that was mid-apply gets; systemd's own stop timeout
// (90s by default) is far above it.
const shutdownGrace = 5 * time.Second

// Run starts everything and blocks until ctx ends or a listener fails.
func Run(ctx context.Context, store *config.Store) error {
	p := store.Params()
	names, backfillErr := store.Backfilled()
	if len(names) > 0 {
		log.Warn().Strs("services", names).
			Msg("daemon: setting lacked these control = true services; filled them in from [default_setting]")
	}
	if bridges, seeded := store.FilledMACs(); len(bridges) > 0 {
		ev := log.Warn()
		if seeded {
			ev = log.Info()
		}
		ev.Strs("bridges", bridges).Bool("from_default_setting", seeded).
			Msg("daemon: these bridges had no mac in the setting; each got a random one")
	}
	// What was filled in is used all the same; the next start fills it in
	// again, with other macs for the bridges.
	if backfillErr != nil {
		log.Error().Err(backfillErr).Str("file", store.SettingPath()).
			Msg("daemon: what was filled in could not be written to the setting file; it is used, not kept")
	}

	ready := newReadiness(platform.NewNotifier(), processStart)
	defer ready.stop()

	run := platform.ExecRunner{Timeout: p.System.Cmd.Timeout.AsDuration()}
	sc := platform.Systemctl{Path: p.Paths.Systemctl, Run: run}
	nl, err := platform.NewNetlink()
	if err != nil {
		return err
	}
	defer nl.Close()

	power := powerFunc(p.System.Power.Delay.AsDuration(), sc)
	sampler := monitor.NewSampler(p, sc)
	net := netctl.New(p, nl, sc)
	// The setting is read as published, without the writer lock, so a
	// change being applied does not hold a sample up.
	sampler.Interfaces = func() []netctl.Counters { return net.Counters(store.Setting()) }
	fw := fwctl.New(p, run)
	net.ForwardAfter(fw.MayForward4, fw.MayForward6)
	dns := dnsctl.New(p, sc)
	// What the takeover changes is noted for systemcore -release.
	takeover := platform.NewTakeoverLog(p.Paths.StateDir)
	net.RecordTakeover(takeover)
	dns.RecordTakeover(takeover)
	host := hostctl.New(p)
	tz := tzctl.New(p)
	services := svcctl.New(p, sc)
	services.OnResult = sampler.SetApplyResult

	steps := []reconcile.Step{
		// [network.kernel] before anything else, so every device the steps
		// after it create starts from default as the params file has it. It
		// is the params file's and never fatal: at startup a failure is
		// logged and the steps go on, and an import or a reset is not
		// refused over it.
		{Name: "netctl.kernel", Apply: logOnly("netctl.kernel", net.ConvergeKernel), Reconcile: net.ConvergeKernel},
		// The only fatal step: an import or a reset whose interfaces do not
		// go in ends there and the old setting is put back, rather than
		// converging the rest of a box that is not on the network it was
		// told to be. At startup there is nothing to put back, and the rest
		// goes on.
		//
		// Startup is lenient about what the host lacks — a NIC without an
		// alternative name that is not plugged in, a VLAN's parent that is
		// not there yet — and takes it up when it appears. An import or a
		// reset is strict, like every gRPC change: a setting that names a
		// device the host does not have is refused and the old one put back.
		// Swapping Apply to the Reconcile functions makes those lenient too.
		{Name: "netctl.interfaces", Apply: net.ConvergeInterfaces, Reconcile: net.ReconcileInterfaces, Fatal: true},
		// Routes are not fatal: one route with an unreachable gateway must
		// not keep the firewall from going up.
		{Name: "netctl.routes", Apply: net.ConvergeRoutes, Reconcile: net.ReconcileRoutes},
		reconcile.StepOf("fwctl", fw, false),
		// Forwarding goes on only after the firewall step, so it is never on
		// while FORWARD is still open; turning it off is the steps' before
		// it.
		{Name: "netctl.forwarding", Apply: net.ConvergeForwarding, Reconcile: net.ReconcileForwarding},
		reconcile.StepOf("dnsctl", dns, false),
		reconcile.StepOf("hostctl", host, false),
		reconcile.StepOf("tzctl", tz, false),
	}
	for _, svc := range services.Services() {
		steps = append(steps, reconcile.StepOf(servicePrefix+svc.Name(), svc, false))
	}
	engine := reconcile.New(steps...)

	api := server.NewAPI(server.Deps{
		Store:     store,
		Engine:    engine,
		Net:       net,
		Firewall:  fw,
		DNS:       dns,
		Host:      host,
		TZ:        tz,
		Services:  services,
		Reset:     resetctl.New(p, sc, func() { power("reboot") }),
		Sampler:   sampler,
		Systemctl: sc,
		Power:     power,
	})

	// The listeners are bound before anything on the host changes: a socket
	// directory that is not there, a port already taken or a certificate
	// that does not load ends the daemon with the host as it found it. A
	// client that connects during the startup converge waits in the listen
	// queue until serving starts.
	srv, err := server.New(p.Server.GRPC, api.Register)
	if err != nil {
		return err
	}
	serving := false
	defer func() {
		if !serving {
			srv.Shutdown(context.Background())
		}
	}()

	// ---- startup sequence ----

	// 1. A box without a working iptables cannot be protected; refuse.
	ready.step("checking iptables")
	if err := fw.Probe(ctx); err != nil {
		return fmt.Errorf("firewall probe: %w", err)
	}
	// 2. Units that are not installed, are masked, or are named by an
	//    alias. Reported, not fatal: a service whose package is not
	//    installed yet should not keep the rest of the box from being
	//    managed. It shows up in ServiceList with the reason.
	if err := services.Verify(ctx, store.Setting()); err != nil {
		log.Error().Err(err).Msg("daemon: some enabled services have a unit systemctl cannot drive on this host")
	}
	// 3. A setting that has come to another machine gives its bridges new
	//    macs before any of them is converged.
	checkMachine(nl.LinkList, store, platform.NewNICRecord(p.Paths.StateDir))
	ready.step("taking over the network")
	// 4. Every declared NIC must exist before any network manager is
	//    stopped; TakeOver checks that first.
	if err := net.TakeOver(ctx); err != nil {
		return fmt.Errorf("network takeover: %w", err)
	}
	// From here on nothing is fatal.
	ready.step("taking over resolv.conf")
	if err := dns.TakeOver(ctx); err != nil {
		log.Error().Err(err).Msg("daemon: resolv.conf takeover failed")
	}
	unfollow := ready.follow(engine)
	err = engine.Startup(ctx, store.Setting())
	unfollow()
	ready.finished()
	api.Converged(err == nil)
	if err != nil {
		log.Error().Err(err).Msg("daemon: startup converge finished with errors; serving anyway so they can be fixed")
	} else {
		log.Info().Strs("steps", engine.Steps()).Msg("daemon: startup converge done")
	}

	// ---- serve ----

	serving = true
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	wg.Go(func() { sampler.Run(ctx) })
	wg.Go(func() { api.WatchNetwork(ctx) })
	// A watch of its own rather than a hook in WatchNetwork: the API only
	// reports link state, and converging is not its business.
	wg.Go(func() { relink(ctx, store, net) })

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve() }()
	log.Info().Str("listen", p.Server.GRPC.Listen).Str("unix_socket", p.Server.GRPC.UnixSocket).
		Str("tls", p.Server.GRPC.TLS.EffectiveMode()).Msg("daemon: serving")

	var result error
	select {
	case <-ctx.Done():
		log.Info().Msg("daemon: shutting down")
	case err := <-serveErr:
		result = fmt.Errorf("grpc server: %w", err)
		log.Error().Err(err).Msg("daemon: a listener failed; shutting down")
	}
	cancel()
	// Health checks see the daemon going before the listeners close.
	api.ShutdownHealth()
	sctx, scancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer scancel()
	srv.Shutdown(sctx)
	wg.Wait()
	return result
}

// logOnly runs fn and logs what it returns rather than failing the converge
// with it.
func logOnly(step string, fn func(context.Context, *config.Setting) error) func(context.Context, *config.Setting) error {
	return func(ctx context.Context, s *config.Setting) error {
		if err := fn(ctx, s); err != nil {
			log.Error().Err(err).Str("step", step).Msg("daemon: step failed; continuing")
		}
		return nil
	}
}

// powerFunc returns the function that reboots or powers off after delay, on
// a goroutine of its own and a context of its own (INV-19): the RPC that asked
// has long returned by the time it runs, and the reply had delay to reach the
// caller before the connection goes down.
func powerFunc(delay time.Duration, sc platform.Systemctl) func(action string) {
	// One action at a time: a ResetRun and a SystemReboot arriving together
	// must not queue two reboots. A failed one clears the flag so it can be
	// asked for again.
	var mu sync.Mutex
	pending := false
	return func(action string) {
		mu.Lock()
		defer mu.Unlock()
		if pending {
			log.Warn().Str("action", action).Msg("daemon: a power action is already pending; ignoring")
			return
		}
		pending = true
		go func() {
			time.Sleep(delay)
			ctx := context.Background()
			var err error
			switch action {
			case "reboot":
				err = sc.Reboot(ctx)
			case "poweroff":
				err = sc.Poweroff(ctx)
			default:
				err = errors.New("unknown power action")
			}
			if err != nil {
				log.Error().Err(err).Str("action", action).Msg("daemon: power action failed")
				mu.Lock()
				pending = false
				mu.Unlock()
			}
		}()
	}
}
