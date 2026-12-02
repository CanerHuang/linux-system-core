package server

import (
	"context"
	"slices"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	api "systemcore/pkg/api/v1"
	"systemcore/pkg/version"
)

// SystemStateGet answers the management UI's first load in one round trip.
// Every part is what the matching Get would return.
func (a *API) SystemStateGet(ctx context.Context, _ *emptypb.Empty) (*api.SystemState, error) {
	s := a.d.Store.Setting()
	health, _ := a.d.Sampler.Services.Latest()
	return &api.SystemState{
		Interfaces: interfacesToPB(a.d.Net.State(s)),
		Routes:     routesToPB(s.Route),
		Firewall:   firewallToPB(a.p, s, a.d.Firewall.Status()),
		Dns:        dnsToPB(s),
		Hostname:   &api.HostnameState{Hostname: s.Hostname.Hostname},
		Timezone:   &api.TimezoneState{Timezone: s.Timezone.Timezone},
		Services:   servicesToPB(a.p, s, health),
	}, nil
}

func (a *API) DNSGet(context.Context, *emptypb.Empty) (*api.DNSState, error) {
	return dnsToPB(a.d.Store.Setting()), nil
}

func (a *API) DNSSet(ctx context.Context, req *api.DNSState) (*api.DNSState, error) {
	if err := a.mutate(ctx, "DNSSet", func(s *config.Setting) error {
		s.DNS.Nameservers = slices.Clone(req.GetNameservers())
		s.DNS.Search = slices.Clone(req.GetSearch())
		return nil
	}, a.d.DNS.Apply); err != nil {
		return nil, err
	}
	return a.DNSGet(ctx, nil)
}

func (a *API) HostnameGet(context.Context, *emptypb.Empty) (*api.HostnameState, error) {
	return &api.HostnameState{Hostname: a.d.Store.Setting().Hostname.Hostname}, nil
}

func (a *API) HostnameSet(ctx context.Context, req *api.HostnameState) (*api.HostnameState, error) {
	if err := a.mutate(ctx, "HostnameSet", func(s *config.Setting) error {
		s.Hostname.Hostname = req.GetHostname()
		return nil
	}, a.d.Host.Apply); err != nil {
		return nil, err
	}
	return a.HostnameGet(ctx, nil)
}

func (a *API) TimezoneGet(context.Context, *emptypb.Empty) (*api.TimezoneState, error) {
	return &api.TimezoneState{Timezone: a.d.Store.Setting().Timezone.Timezone}, nil
}

func (a *API) TimezoneSet(ctx context.Context, req *api.TimezoneState) (*api.TimezoneState, error) {
	if err := a.mutate(ctx, "TimezoneSet", func(s *config.Setting) error {
		s.Timezone.Timezone = req.GetTimezone()
		return nil
	}, a.d.TZ.Apply); err != nil {
		return nil, err
	}
	return a.TimezoneGet(ctx, nil)
}

// TimezoneList reads the same zoneinfo directory TimezoneSet validates
// against, so every name it returns is one TimezoneSet accepts.
func (a *API) TimezoneList(context.Context, *emptypb.Empty) (*api.TimezoneListResponse, error) {
	zones, err := platform.TimezoneList(a.p.Paths.ZoneinfoDir)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list time zones: %v", err)
	}
	return &api.TimezoneListResponse{Timezones: zones}, nil
}

func (a *API) VersionGet(context.Context, *emptypb.Empty) (*api.VersionInfo, error) {
	return &api.VersionInfo{Version: version.Version, Commit: version.Commit, Date: version.Date}, nil
}
