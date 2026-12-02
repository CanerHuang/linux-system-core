package server

import (
	"context"
	"errors"

	"github.com/rs/zerolog/log"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"
	"google.golang.org/grpc/status"

	"systemcore/internal/config"
	"systemcore/internal/monitor"
	"systemcore/internal/platform"
	"systemcore/internal/reconcile"
	"systemcore/internal/resetctl"
	"systemcore/internal/subsys/dnsctl"
	"systemcore/internal/subsys/fwctl"
	"systemcore/internal/subsys/hostctl"
	"systemcore/internal/subsys/netctl"
	"systemcore/internal/subsys/svcctl"
	"systemcore/internal/subsys/tzctl"
	api "systemcore/pkg/api/v1"
)

// Deps is everything the API calls into. The daemon builds it; the API only
// translates between protobuf and these, which is why no reconcile logic
// lives in this package.
type Deps struct {
	Store    *config.Store
	Engine   *reconcile.Engine
	Net      *netctl.Controller
	Firewall *fwctl.Controller
	DNS      *dnsctl.Controller
	Host     *hostctl.Controller
	TZ       *tzctl.Controller
	Services *svcctl.Manager
	Reset    *resetctl.Controller
	Sampler  *monitor.Sampler
	// Systemctl answers the one-off "is it running now" after a service
	// change, which should not wait for the next health sample.
	Systemctl platform.Systemctl

	// Power runs "reboot" or "poweroff" after [system.power].delay, detached
	// from the RPC (INV-19). It returns at once.
	Power func(action string)
}

// API implements SystemCoreAPI.
type API struct {
	api.UnimplementedSystemCoreAPIServer
	d Deps
	p *config.Params

	network *monitor.Hub[[]netctl.InterfaceState]
	// health is the one health service both listeners serve, so they
	// answer alike.
	health *health.Server
}

// ConvergeService is the health service name that reports whether the box
// is on its setting. The overall service, "", reports only that the API is
// up: a failed converge must not make a load balancer or a monitor turn
// away the one thing that can fix it.
const ConvergeService = "systemcore.converge"

func NewAPI(d Deps) *API {
	a := &API{d: d, p: d.Store.Params(), network: monitor.NewHub[[]netctl.InterfaceState]("network"),
		health: health.NewServer()}
	// Nothing has converged yet.
	a.health.SetServingStatus(ConvergeService, healthpb.HealthCheckResponse_NOT_SERVING)
	return a
}

// Converged records how a converge of the whole setting came out: the
// startup converge, an import or a reset. A change to one item never sets
// it; one that leaves the host half on either setting clears it (change).
func (a *API) Converged(ok bool) {
	st := healthpb.HealthCheckResponse_NOT_SERVING
	if ok {
		st = healthpb.HealthCheckResponse_SERVING
	}
	a.health.SetServingStatus(ConvergeService, st)
}

// ShutdownHealth sets every health service NOT_SERVING, for good: the
// daemon is going.
func (a *API) ShutdownHealth() { a.health.Shutdown() }

// Register adds the API, the standard health service and, when
// [server.grpc].reflection is on, server reflection to s. The daemon passes
// it to server.New, which calls it once per listener, so TCP and the unix
// socket serve the same set and the same health (R-17).
func (a *API) Register(s *grpc.Server) {
	api.RegisterSystemCoreAPIServer(s, a)
	healthpb.RegisterHealthServer(s, a.health)
	if a.p.Server.GRPC.Reflection {
		reflection.Register(s)
	}
}

// mutate runs one setting change through config.Update.
//
// apply gets a context detached from the caller's: once the host is being
// changed, a client that hangs up must not cut a systemctl restart or an
// iptables rebuild off halfway. Each command is still bounded by
// [system.cmd].timeout.
func (a *API) mutate(ctx context.Context, rpc string, edit func(*config.Setting) error,
	apply func(context.Context, *config.Setting) error) error {
	return a.change(context.WithoutCancel(ctx), rpc, apply, func(applyFn func(*config.Setting) error) error {
		return a.d.Store.Update(edit, applyFn)
	})
}

// change runs a store operation whose apply step converges the host.
//
// The store keeps memory and file on the old setting when apply fails, but
// the host may already be half way to the new one — two of three addresses
// changed, a chain rebuilt without its last rule. So a failed apply is
// followed by applying the old setting again, which puts the host back where
// the file says it is (INV-23). Every subsystem's apply is a converge, so
// running it on the setting the host was already on is safe. The network
// converge is told it is putting the host back (platform.Restoring): what the
// old setting names and the host lacks was already missing, and a NIC the
// failed change had just taken on gets its own addresses back.
//
// Every failure is logged with the RPC's name. It is the only trail that
// leads from "the unit runs a config the toml does not have" back to the call
// that caused it.
func (a *API) change(ctx context.Context, rpc string, apply func(context.Context, *config.Setting) error,
	op func(applyFn func(*config.Setting) error) error) error {
	var applyFn func(*config.Setting) error
	applyFailed := false
	if apply != nil {
		applyFn = func(s *config.Setting) error {
			err := apply(ctx, s)
			applyFailed = err != nil
			return err
		}
	}
	err := op(applyFn)
	if err == nil {
		log.Info().Str("rpc", rpc).Msg("server: change applied")
		return nil
	}
	logFailure(rpc, err)
	if applyFailed {
		if rerr := apply(platform.Restoring(ctx), a.d.Store.Setting()); rerr != nil {
			// The host is now partly on the new setting and partly on the
			// old: it is on neither.
			a.Converged(false)
			log.Error().Err(rerr).Str("rpc", rpc).Msg("server: could not put the host back on the previous setting")
		} else {
			log.Warn().Str("rpc", rpc).Msg("server: host put back on the previous setting")
		}
	}
	return toStatus(err)
}

// logFailure keeps a caller's mistake out of the error log: a rejected
// payload, an unknown name or a busy store is routine, a failed apply is not.
func logFailure(rpc string, err error) {
	switch status.Code(toStatus(err)) {
	case codes.InvalidArgument, codes.NotFound, codes.PermissionDenied, codes.Aborted, codes.Canceled:
		log.Warn().Err(err).Str("rpc", rpc).Msg("server: request refused")
	default:
		log.Error().Err(err).Str("rpc", rpc).Msg("server: change failed")
	}
}

// toStatus maps an error to the codes listed at the top of the proto file.
func toStatus(err error) error {
	if err == nil {
		return nil
	}
	if s, ok := status.FromError(err); ok {
		return s.Err()
	}
	code := codes.Internal
	switch {
	case errors.Is(err, config.ErrBusy):
		code = codes.Aborted
	case errors.Is(err, config.ErrInvalid):
		code = codes.InvalidArgument
	case errors.Is(err, resetctl.ErrNotFound):
		code = codes.NotFound
	case errors.Is(err, resetctl.ErrStopFailed):
		code = codes.FailedPrecondition
	case errors.Is(err, context.DeadlineExceeded):
		code = codes.DeadlineExceeded
	case errors.Is(err, context.Canceled):
		code = codes.Canceled
	case errors.Is(err, platform.ErrLinkNotFound), errors.Is(err, netctl.ErrNotPresent),
		errors.Is(err, netctl.ErrNotListed), errors.Is(err, netctl.ErrNameTaken), errors.Is(err, netctl.ErrMTU),
		errors.Is(err, netctl.ErrRefused):
		code = codes.FailedPrecondition
	case errors.Is(err, dnsctl.ErrNotRecorded):
		// The takeover record has to be fixed or moved first; the message
		// says which file.
		code = codes.FailedPrecondition
	case errors.Is(err, svcctl.ErrUnitNotFound), errors.Is(err, svcctl.ErrUnitMasked),
		errors.Is(err, svcctl.ErrUnitAlias), errors.Is(err, svcctl.ErrUnitConditionFailed):
		// The host or the params file has to change first; the message says
		// which unit and what.
		code = codes.FailedPrecondition
	}
	return status.Error(code, err.Error())
}

func notFound(what, name string) error {
	return status.Errorf(codes.NotFound, "%s %q is not declared in systemcore.toml", what, name)
}

func denied(what string) error {
	return status.Errorf(codes.PermissionDenied, "%s has control = false and does not accept remote changes", what)
}
