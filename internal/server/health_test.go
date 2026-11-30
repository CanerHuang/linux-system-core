package server

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"systemcore/internal/config"
	api "systemcore/pkg/api/v1"
)

func (h *harness) converge(t *testing.T) healthpb.HealthCheckResponse_ServingStatus {
	t.Helper()
	resp, err := h.api.health.Check(context.Background(), &healthpb.HealthCheckRequest{Service: ConvergeService})
	if err != nil {
		t.Fatal(err)
	}
	return resp.GetStatus()
}

const (
	serving    = healthpb.HealthCheckResponse_SERVING
	notServing = healthpb.HealthCheckResponse_NOT_SERVING
)

// TestConvergeHealth: systemcore.converge follows the converges of the whole
// setting; a change to one item leaves it, unless the host could not be put
// back after one failed. The overall service stays SERVING through it all.
func TestConvergeHealth(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	if got := h.converge(t); got != notServing {
		t.Errorf("before any converge: %v", got)
	}
	h.api.Converged(false)
	// An import that converges puts it back to SERVING.
	blob, err := h.api.ConfigExport(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.api.ConfigImport(ctx, blob); err != nil {
		t.Fatal(err)
	}
	if got := h.converge(t); got != serving {
		t.Errorf("after an import: %v", got)
	}

	// A change to one item does not set it, either way.
	h.api.Converged(false)
	if _, err := h.api.HostnameSet(ctx, &api.HostnameState{Hostname: "box2"}); err != nil {
		t.Fatal(err)
	}
	if got := h.converge(t); got != notServing {
		t.Errorf("after a Set: %v", got)
	}

	// An import that fails and is put back leaves it as it was.
	h.api.Converged(true)
	h.fail("iptables-restore --noflush", errors.New("restore failed"))
	if _, err := h.api.ConfigImport(ctx, blob); err == nil {
		t.Fatal("the import did not fail")
	}
	if got := h.converge(t); got != serving {
		t.Errorf("after an import put back: %v", got)
	}

	// A change whose put-back fails too leaves the host on neither setting.
	h.failAll = map[string]error{"iptables-restore --noflush": errors.New("restore failed")}
	if _, err := h.api.FirewallRuleSet(ctx, &api.FirewallRuleSetRequest{Name: "ssh", Enabled: true}); err == nil {
		t.Fatal("the change did not fail")
	}
	if got := h.converge(t); got != notServing {
		t.Errorf("after a failed put-back: %v", got)
	}
	resp, err := h.api.health.Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil || resp.GetStatus() != serving {
		t.Errorf("overall: %v, %v; want SERVING whatever the converge", resp, err)
	}

	h.api.ShutdownHealth()
	resp, err = h.api.health.Check(ctx, &healthpb.HealthCheckRequest{})
	if err != nil || resp.GetStatus() != notServing || h.converge(t) != notServing {
		t.Errorf("after shutdown: %v, %v", resp, err)
	}
}

// TestHealthIsOneForBothListeners: TCP and the unix socket answer from one
// health service.
func TestHealthIsOneForBothListeners(t *testing.T) {
	h := newHarness(t, nil)
	p := config.GRPCParams{Listen: "127.0.0.1:0", UnixSocket: filepath.Join(t.TempDir(), "s.sock"), UnixSocketMode: "0600"}
	srv, err := New(p, h.api.Register)
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	t.Cleanup(func() { srv.Shutdown(context.Background()) })
	h.api.Converged(true)
	for _, target := range []string{srv.TCPAddr().String(), "unix://" + p.UnixSocket} {
		conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		resp, err := healthpb.NewHealthClient(conn).Check(context.Background(), &healthpb.HealthCheckRequest{Service: ConvergeService})
		if err != nil || resp.GetStatus() != serving {
			t.Errorf("%s: %v, %v", target, resp, err)
		}
	}
}

// TestReflectionFollowsTheParams: off by default, on when asked.
func TestReflectionFollowsTheParams(t *testing.T) {
	h := newHarness(t, nil)
	for _, on := range []bool{false, true} {
		h.store.Params().Server.GRPC.Reflection = on
		s := grpc.NewServer()
		h.api.Register(s)
		_, has := s.GetServiceInfo()["grpc.reflection.v1.ServerReflection"]
		if has != on {
			t.Errorf("reflection = %v: registered %v", on, has)
		}
	}
}
