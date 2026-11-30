package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Runner runs an external command and returns its stdout. stdin may be nil.
//
// Everything the daemon execs — systemctl, iptables, iptables-restore — goes
// through this interface, so a subsystem can be tested by handing it a fake
// that records the calls instead of running them.
type Runner interface {
	Run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)
}

// ExecRunner is the real Runner. Every command gets Timeout on top of whatever
// deadline ctx already carries: a systemctl call that hangs on a unit stuck in
// "deactivating" must not hold up the caller forever.
type ExecRunner struct {
	Timeout time.Duration
}

// CmdError is a command that ran and failed, or did not finish in time.
//
// The stdout is returned alongside it, because some commands report state
// through their exit code — systemctl is-active prints "inactive" and exits 3
// — and the caller still wants what was printed.
type CmdError struct {
	Cmd    string
	Args   []string
	Stderr string
	// ExitCode is -1 when the command never produced one: it could not be
	// started, or it was killed for running past its deadline.
	ExitCode int
	Err      error
}

func (e *CmdError) Error() string {
	var b strings.Builder
	b.WriteString(e.Cmd)
	for _, a := range e.Args {
		b.WriteByte(' ')
		b.WriteString(a)
	}
	b.WriteString(": ")
	b.WriteString(e.Err.Error())
	if s := strings.TrimSpace(e.Stderr); s != "" {
		b.WriteString(": ")
		b.WriteString(s)
	}
	return b.String()
}

func (e *CmdError) Unwrap() error { return e.Err }

// Run executes name with args. A timeout is reported as an error wrapping
// context.DeadlineExceeded, which the gRPC layer maps to its own
// DeadlineExceeded code.
func (r ExecRunner) Run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	if r.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.Timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	// A child that forks a grandchild holding the pipes open would otherwise
	// keep Wait blocked past the kill.
	cmd.WaitDelay = time.Second

	err := cmd.Run()
	if err == nil {
		return stdout.Bytes(), nil
	}
	cerr := &CmdError{Cmd: name, Args: args, Stderr: stderr.String(), ExitCode: -1, Err: err}
	if ctxErr := ctx.Err(); ctxErr != nil {
		cerr.Err = fmt.Errorf("%w (%v)", ctxErr, err)
	} else if exitErr := (*exec.ExitError)(nil); errors.As(err, &exitErr) {
		cerr.ExitCode = exitErr.ExitCode()
	}
	return stdout.Bytes(), cerr
}

// ExitCode returns the exit code carried by err, or -1 when err did not come
// from a command that exited.
func ExitCode(err error) int {
	if cerr := (*CmdError)(nil); errors.As(err, &cerr) {
		return cerr.ExitCode
	}
	return -1
}
