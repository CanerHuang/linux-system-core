package reconcile

import (
	"context"
	"errors"
	"slices"
	"testing"

	"systemcore/internal/config"
)

// fakeSub records which method ran, into a log shared by all the steps.
type fakeSub struct {
	name string
	log  *[]string
	err  error
}

func (f fakeSub) Apply(context.Context, *config.Setting) error {
	*f.log = append(*f.log, "apply "+f.name)
	return f.err
}

func (f fakeSub) Reconcile(context.Context, *config.Setting) error {
	*f.log = append(*f.log, "reconcile "+f.name)
	return f.err
}

func TestOrderAndMode(t *testing.T) {
	var got []string
	e := New(
		StepOf("net", fakeSub{"net", &got, nil}, true),
		StepOf("fw", fakeSub{"fw", &got, nil}, false),
		StepOf("svc.ssh", fakeSub{"svc.ssh", &got, nil}, false),
	)
	if err := e.Startup(context.Background(), &config.Setting{}); err != nil {
		t.Fatal(err)
	}
	if err := e.Full(context.Background(), &config.Setting{}); err != nil {
		t.Fatal(err)
	}
	want := []string{"reconcile net", "reconcile fw", "reconcile svc.ssh", "apply net", "apply fw", "apply svc.ssh"}
	if !slices.Equal(got, want) {
		t.Errorf("ran %q, want %q", got, want)
	}
}

// TestNonFatalFailureContinues: a broken service must not keep the steps
// after it — the next service, or anything else — from converging.
func TestNonFatalFailureContinues(t *testing.T) {
	var got []string
	boom := errors.New("restart failed")
	results := map[string]error{}
	e := New(
		StepOf("fw", fakeSub{"fw", &got, nil}, false),
		StepOf("svc.snmp", fakeSub{"svc.snmp", &got, boom}, false),
		StepOf("svc.ntp", fakeSub{"svc.ntp", &got, nil}, false),
	)
	e.OnResult = func(step string, err error) { results[step] = err }

	err := e.Startup(context.Background(), &config.Setting{})
	if !errors.Is(err, boom) || errors.Is(err, ErrAborted) {
		t.Errorf("err = %v, want the snmp failure and no abort", err)
	}
	var se *StepError
	if !errors.As(err, &se) || se.Step != "svc.snmp" {
		t.Errorf("err does not name the step: %v", err)
	}
	if !slices.Equal(got, []string{"reconcile fw", "reconcile svc.snmp", "reconcile svc.ntp"}) {
		t.Errorf("ran %q", got)
	}
	if results["svc.snmp"] != boom || results["svc.ntp"] != nil || len(results) != 3 {
		t.Errorf("results = %v", results)
	}
}

func TestFatalFailureStops(t *testing.T) {
	var got []string
	boom := errors.New("no such device")
	e := New(
		StepOf("net", fakeSub{"net", &got, boom}, true),
		StepOf("fw", fakeSub{"fw", &got, nil}, false),
	)
	err := e.Full(context.Background(), &config.Setting{})
	if !errors.Is(err, boom) || !errors.Is(err, ErrAborted) {
		t.Errorf("err = %v, want the failure and ErrAborted", err)
	}
	if !slices.Equal(got, []string{"apply net"}) {
		t.Errorf("ran %q, want only net", got)
	}
}

// TestStartupNeverStops: at startup there is no setting to put back, so the
// steps after a fatal one run as well, and the run still fails, without being
// aborted.
func TestStartupNeverStops(t *testing.T) {
	var got []string
	boom := errors.New("no such device")
	e := New(
		StepOf("net", fakeSub{"net", &got, boom}, true),
		StepOf("fw", fakeSub{"fw", &got, nil}, false),
		StepOf("svc.ssh", fakeSub{"svc.ssh", &got, nil}, false),
	)
	err := e.Startup(context.Background(), &config.Setting{})
	var se *StepError
	if !errors.Is(err, boom) || errors.Is(err, ErrAborted) || !errors.As(err, &se) || se.Step != "net" {
		t.Errorf("err = %v, want the failure of net and no abort", err)
	}
	if !slices.Equal(got, []string{"reconcile net", "reconcile fw", "reconcile svc.ssh"}) {
		t.Errorf("ran %q", got)
	}
}

func TestCanceledContextStops(t *testing.T) {
	var got []string
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e := New(StepOf("net", fakeSub{"net", &got, nil}, true))
	if err := e.Startup(ctx, &config.Setting{}); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	if len(got) != 0 {
		t.Errorf("ran %q after cancel", got)
	}
}
