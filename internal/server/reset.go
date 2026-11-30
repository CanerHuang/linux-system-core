package server

import (
	"context"

	"github.com/rs/zerolog/log"
	"google.golang.org/protobuf/types/known/emptypb"

	api "systemcore/pkg/api/v1"
)

func (a *API) ResetList(context.Context, *emptypb.Empty) (*api.ResetListResponse, error) {
	resp := &api.ResetListResponse{}
	for _, name := range a.d.Reset.Names() {
		resp.Actions = append(resp.Actions, resetActionToPB(name, a.p.Reset[name]))
	}
	return resp, nil
}

// ResetRun runs a declared reset action. When the action reboots, the reply
// still goes out first: resetctl hands the reboot to Power, which waits
// [system.power].delay.
func (a *API) ResetRun(ctx context.Context, req *api.ResetRef) (*emptypb.Empty, error) {
	name := req.GetName()
	log.Warn().Str("rpc", "ResetRun").Str("action", name).Msg("server: running reset action")
	if err := a.d.Reset.Run(context.WithoutCancel(ctx), name); err != nil {
		logFailure("ResetRun", err)
		return nil, toStatus(err)
	}
	return &emptypb.Empty{}, nil
}

// SystemReboot and SystemPoweroff answer before acting (INV-19).
func (a *API) SystemReboot(context.Context, *emptypb.Empty) (*emptypb.Empty, error) {
	log.Warn().Str("rpc", "SystemReboot").Msg("server: reboot requested")
	a.d.Power("reboot")
	return &emptypb.Empty{}, nil
}

func (a *API) SystemPoweroff(context.Context, *emptypb.Empty) (*emptypb.Empty, error) {
	log.Warn().Str("rpc", "SystemPoweroff").Msg("server: poweroff requested")
	a.d.Power("poweroff")
	return &emptypb.Empty{}, nil
}
