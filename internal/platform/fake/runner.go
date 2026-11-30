// Package fake holds test doubles for the platform seams. They record what
// was asked of them, so a test can assert on the exact command sequence a
// subsystem produced without running any of it.
package fake

import (
	"context"
	"strconv"
	"strings"
	"sync"

	"systemcore/internal/platform"
)

// Call is one recorded command.
type Call struct {
	Name  string
	Args  []string
	Stdin string
}

// String renders the call as a shell-like line, which is what tests compare
// against: "iptables -N SYSTEMCORE".
func (c Call) String() string {
	return strings.Join(append([]string{c.Name}, c.Args...), " ")
}

// Runner records every call and answers it with Handle, or with empty output
// and no error when Handle is nil.
type Runner struct {
	// Handle decides what a call returns. It sees the call as recorded.
	Handle func(c Call) ([]byte, error)

	mu    sync.Mutex
	calls []Call
}

var _ platform.Runner = (*Runner)(nil)

func (r *Runner) Run(_ context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	c := Call{Name: name, Args: append([]string(nil), args...), Stdin: string(stdin)}
	r.mu.Lock()
	r.calls = append(r.calls, c)
	handle := r.Handle
	r.mu.Unlock()
	if handle == nil {
		return nil, nil
	}
	return handle(c)
}

// Calls returns what was run so far, in order.
func (r *Runner) Calls() []Call {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Call(nil), r.calls...)
}

// Lines returns the calls as strings, the form most assertions want.
func (r *Runner) Lines() []string {
	calls := r.Calls()
	out := make([]string, len(calls))
	for i, c := range calls {
		out[i] = c.String()
	}
	return out
}

// Reset forgets the recorded calls.
func (r *Runner) Reset() {
	r.mu.Lock()
	r.calls = nil
	r.mu.Unlock()
}

// ExitError builds the error a real command that exited with code would
// produce, for handlers that simulate is-active answering "inactive".
func ExitError(name string, args []string, code int, stderr string) error {
	return &platform.CmdError{Cmd: name, Args: args, Stderr: stderr, ExitCode: code, Err: exitStatus(code)}
}

type exitStatus int

func (e exitStatus) Error() string { return "exit status " + strconv.Itoa(int(e)) }
