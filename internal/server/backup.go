package server

import (
	"context"

	"google.golang.org/protobuf/types/known/emptypb"

	"systemcore/internal/config"
	api "systemcore/pkg/api/v1"
)

func (a *API) ConfigExport(context.Context, *emptypb.Empty) (*api.ConfigBlob, error) {
	raw, err := a.d.Store.Export()
	if err != nil {
		return nil, toStatus(err)
	}
	return &api.ConfigBlob{Content: raw}, nil
}

// ConfigValidate waits for its turn when another payload is being parsed (see
// ConfigImport); a caller that goes away meanwhile gets nothing parsed.
func (a *API) ConfigValidate(ctx context.Context, req *api.ConfigBlob) (*emptypb.Empty, error) {
	if err := a.d.Store.ValidateContext(ctx, req.GetContent()); err != nil {
		return nil, toStatus(err)
	}
	return &emptypb.Empty{}, nil
}

// ConfigImport replaces the whole setting and converges every subsystem in
// full (INV-01): restoring a backup means "be exactly this", including
// services whose rendered config happens to be unchanged.
//
// The interface control flags do not apply here. An import is a restore of
// the whole box, and it is what an operator reaches for after locking
// themselves out some other way.
//
// Payloads of ConfigImport and ConfigValidate are parsed one at a time, the
// others waiting their turn; a caller that goes away while its payload waits
// gets nothing done. Once parsed, the import goes on whatever the caller does.
func (a *API) ConfigImport(ctx context.Context, req *api.ConfigBlob) (*emptypb.Empty, error) {
	err := a.change(context.WithoutCancel(ctx), "ConfigImport", a.d.Engine.Full,
		func(applyFn func(*config.Setting) error) error {
			return a.d.Store.ImportContext(ctx, req.GetContent(), applyFn)
		})
	a.afterFullConverge(err)
	if err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (a *API) ConfigResetToDefault(ctx context.Context, _ *emptypb.Empty) (*emptypb.Empty, error) {
	err := a.change(context.WithoutCancel(ctx), "ConfigResetToDefault", a.d.Engine.Full, a.d.Store.ResetToDefault)
	a.afterFullConverge(err)
	if err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

// afterFullConverge follows an import or a reset. It refreshes the two pushed
// views a full converge can change behind their backs, and the converge
// health: one that succeeded put the whole box on the setting, unless there
// are firewall rules the host refused before and still does, which the setting
// has and the host does not; one that failed and was put back leaves the
// health as it was, and one whose put-back failed has cleared it already.
func (a *API) afterFullConverge(err error) {
	if err == nil {
		a.Converged(len(a.d.Firewall.Status().Skipped) == 0)
	}
	a.publishNetwork()
	a.d.Sampler.CheckNow()
}
