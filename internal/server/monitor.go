package server

import (
	"context"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	api "systemcore/pkg/api/v1"
)

// MonitorResource returns the latest sample. CPU usage needs two readings, so
// there is none for the first cpu_sample_interval after start; that window is
// Unavailable, which clients already treat as "retry shortly".
func (a *API) MonitorResource(context.Context, *emptypb.Empty) (*api.ResourceSnapshot, error) {
	snap, ok := a.d.Sampler.Resources.Latest()
	if !ok {
		return nil, status.Error(codes.Unavailable, "no resource sample yet; the first one arrives one cpu_sample_interval after start")
	}
	return resourcesToPB(snap), nil
}

// MonitorResourceStream pushes every sample, so its cadence is
// cpu_sample_interval.
func (a *API) MonitorResourceStream(_ *emptypb.Empty, stream grpc.ServerStreamingServer[api.ResourceSnapshot]) error {
	updates, cancel := a.d.Sampler.Resources.Subscribe()
	defer cancel()
	for {
		select {
		case <-stream.Context().Done():
			return nil
		case snap := <-updates:
			if err := stream.Send(resourcesToPB(snap)); err != nil {
				return err
			}
		}
	}
}
