package server

import (
	"context"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"systemcore/internal/config"
	"systemcore/internal/monitor"
	"systemcore/internal/subsys/svcctl"
	api "systemcore/pkg/api/v1"
)

func (a *API) ServiceList(context.Context, *emptypb.Empty) (*api.ServiceListResponse, error) {
	health, _ := a.d.Sampler.Services.Latest()
	return &api.ServiceListResponse{Services: servicesToPB(a.p, a.d.Store.Setting(), health)}, nil
}

// ServiceListStream sends the list after every health sample.
func (a *API) ServiceListStream(_ *emptypb.Empty, stream grpc.ServerStreamingServer[api.ServiceListResponse]) error {
	updates, cancel := a.d.Sampler.Services.Subscribe()
	defer cancel()
	for {
		select {
		case <-stream.Context().Done():
			return nil
		case health := <-updates:
			resp := &api.ServiceListResponse{Services: servicesToPB(a.p, a.d.Store.Setting(), health)}
			if err := stream.Send(resp); err != nil {
				return err
			}
		}
	}
}

// controllable resolves a service an RPC wants to act on.
func (a *API) controllable(name string) (*svcctl.Service, error) {
	spec, ok := a.p.Service[name]
	if !ok {
		return nil, notFound("service", name)
	}
	if !spec.Control {
		return nil, denied("service." + name)
	}
	svc, ok := a.d.Services.Service(name)
	if !ok {
		return nil, notFound("service", name)
	}
	return svc, nil
}

// ServiceStart and ServiceStop change the desired state and converge to it.
// Converging is diff-aware: starting a service that is already running with
// the right config leaves it running rather than restarting it.
func (a *API) ServiceStart(ctx context.Context, req *api.ServiceRef) (*api.ServiceStatus, error) {
	return a.setEnabled(ctx, "ServiceStart", req.GetName(), true)
}

func (a *API) ServiceStop(ctx context.Context, req *api.ServiceRef) (*api.ServiceStatus, error) {
	return a.setEnabled(ctx, "ServiceStop", req.GetName(), false)
}

func (a *API) setEnabled(ctx context.Context, rpc, name string, enabled bool) (*api.ServiceStatus, error) {
	svc, err := a.controllable(name)
	if err != nil {
		return nil, err
	}
	err = a.mutate(ctx, rpc, func(s *config.Setting) error {
		cur := s.Service[name]
		cur.Enabled = enabled
		if s.Service == nil {
			s.Service = map[string]config.SettingService{}
		}
		s.Service[name] = cur
		return nil
	}, svc.Reconcile)
	a.d.Sampler.CheckNow()
	if err != nil {
		return nil, err
	}
	return a.serviceStatus(ctx, name), nil
}

// ServiceRestart restarts the unit without touching the setting. A disabled
// service is refused: restarting it would start a unit the setting says
// should be off, and the next converge would stop it again.
func (a *API) ServiceRestart(ctx context.Context, req *api.ServiceRef) (*api.ServiceStatus, error) {
	name := req.GetName()
	svc, err := a.controllable(name)
	if err != nil {
		return nil, err
	}
	if !a.d.Store.Setting().Service[name].Enabled {
		return nil, status.Errorf(codes.FailedPrecondition, "service %q is disabled; start it instead of restarting it", name)
	}
	err = svc.Restart(context.WithoutCancel(ctx))
	a.d.Sampler.CheckNow()
	if err != nil {
		logFailure("ServiceRestart", err)
		return nil, toStatus(err)
	}
	return a.serviceStatus(ctx, name), nil
}

// serviceStatus checks one unit now, rather than handing back a health
// sample taken before the change. LastError is what the next sample will
// say: the check itself failing, or else the outcome of the change just made.
func (a *API) serviceStatus(ctx context.Context, name string) *api.ServiceStatus {
	unit := a.p.Service[name].Unit
	h := monitor.ServiceHealth{Name: name, Unit: unit, At: time.Now(), LastError: a.d.Sampler.ApplyResult(name)}
	active, err := a.d.Systemctl.IsActive(ctx, unit)
	h.Active = active
	if err != nil {
		h.LastError = err.Error()
	}
	return serviceToPB(a.p, a.d.Store.Setting(), name, h)
}

// ServiceConfigGet returns the values together with their declared types, so
// a client can build the form without knowing anything about the service.
func (a *API) ServiceConfigGet(_ context.Context, req *api.ServiceRef) (*api.ServiceConfig, error) {
	name := req.GetName()
	spec, ok := a.p.Service[name]
	if !ok {
		return nil, notFound("service", name)
	}
	return &api.ServiceConfig{
		Name:  name,
		Vars:  config.FormatVars(a.d.Store.Setting().ServiceVars(name)),
		Specs: varSpecsToPB(spec.Vars),
	}, nil
}

// ServiceConfigSet replaces a service's vars. The values are typed by the
// declarations first; a value that does not fit is refused before anything is
// rendered. Converging is diff-aware, so a payload that renders to what is
// already on disk restarts nothing.
func (a *API) ServiceConfigSet(ctx context.Context, req *api.ServiceConfigSetRequest) (*api.ServiceConfig, error) {
	name := req.GetName()
	svc, err := a.controllable(name)
	if err != nil {
		return nil, err
	}
	vars, err := a.p.CoerceVars(name, req.GetVars())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	err = a.mutate(ctx, "ServiceConfigSet", func(s *config.Setting) error {
		cur := s.Service[name]
		cur.Vars = vars
		if s.Service == nil {
			s.Service = map[string]config.SettingService{}
		}
		s.Service[name] = cur
		return nil
	}, svc.Reconcile)
	a.d.Sampler.CheckNow()
	if err != nil {
		return nil, err
	}
	return a.ServiceConfigGet(ctx, &api.ServiceRef{Name: name})
}
