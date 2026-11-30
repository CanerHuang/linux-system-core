package platform_test

import (
	"context"
	"errors"
	"testing"

	"systemcore/internal/platform"
	"systemcore/internal/platform/fake"
)

// TestActiveStateReadsTheExitCodeAndOutput: is-active answers through both
// channels, and only "printed nothing" or "never ran" is a failure.
func TestActiveStateReadsTheExitCodeAndOutput(t *testing.T) {
	for _, tc := range []struct {
		name    string
		out     string
		err     error
		want    string
		wantErr bool
	}{
		{"active exits 0", "active\n", nil, "active", false},
		{"inactive exits 3", "inactive\n", fake.ExitError("systemctl", nil, 3, ""), "inactive", false},
		{"failed exits 3", "failed\n", fake.ExitError("systemctl", nil, 3, ""), "failed", false},
		{"no output", "", nil, "", true},
		{"did not run", "", errors.New("exec: not found"), "", true},
	} {
		r := &fake.Runner{Handle: func(fake.Call) ([]byte, error) { return []byte(tc.out), tc.err }}
		sc := platform.Systemctl{Path: "/bin/systemctl", Run: r}
		got, err := sc.ActiveState(context.Background(), "x.service")
		if got != tc.want || (err != nil) != tc.wantErr {
			t.Errorf("%s: got %q, %v; want %q, error %v", tc.name, got, err, tc.want, tc.wantErr)
		}
	}
}

func TestIsEnabled(t *testing.T) {
	exit1 := fake.ExitError("systemctl", nil, 1, "")
	for _, tc := range []struct {
		out     string
		err     error
		want    platform.UnitFileState
		wantErr bool
	}{
		{"enabled\n", nil, platform.UnitEnabled, false},
		{"enabled-runtime\n", nil, platform.UnitEnabled, false},
		{"disabled\n", exit1, platform.UnitDisabled, false},
		{"linked\n", exit1, platform.UnitDisabled, false},
		{"static\n", nil, platform.UnitStatic, false},
		{"indirect\n", nil, platform.UnitStatic, false},
		{"generated\n", nil, platform.UnitStatic, false},
		{"transient\n", nil, platform.UnitStatic, false},
		{"alias\n", nil, platform.UnitAlias, false},
		// Not is-enabled's to answer: LoadState says installed and masked.
		{"masked\n", exit1, platform.UnitDisabled, true},
		{"not-found\n", fake.ExitError("systemctl", nil, 4, ""), platform.UnitDisabled, true},
		// systemd 252 on a unit that does not exist.
		{"", fake.ExitError("systemctl", nil, 1, "Failed to get unit file state for x.service: No such file or directory"),
			platform.UnitDisabled, true},
		{"", nil, platform.UnitDisabled, true},
	} {
		r := &fake.Runner{Handle: func(fake.Call) ([]byte, error) { return []byte(tc.out), tc.err }}
		got, err := platform.Systemctl{Path: "/bin/systemctl", Run: r}.IsEnabled(context.Background(), "x.service")
		if got != tc.want || (err != nil) != tc.wantErr {
			t.Errorf("%q: got %v, %v; want %v, error %v", tc.out, got, err, tc.want, tc.wantErr)
		}
	}
}

// TestIdComesBackForAnyName: an alias resolves to its unit, and a name with no
// unit behind it is echoed back with exit status 0, which is why callers ask
// LoadState first.
func TestIdComesBackForAnyName(t *testing.T) {
	ids := map[string]string{"sshd.service": "ssh.service", "ssh.service": "ssh.service"}
	r := &fake.Runner{Handle: func(c fake.Call) ([]byte, error) {
		unit := c.Args[len(c.Args)-1]
		if id, ok := ids[unit]; ok {
			return []byte(id + "\n"), nil
		}
		return []byte(unit + "\n"), nil
	}}
	sc := platform.Systemctl{Path: "/bin/systemctl", Run: r}
	for _, tc := range []struct{ unit, want string }{
		{"sshd.service", "ssh.service"},
		{"ssh.service", "ssh.service"},
		{"nope.service", "nope.service"},
	} {
		if got, err := sc.Id(context.Background(), tc.unit); got != tc.want || err != nil {
			t.Errorf("Id(%s) = %q, %v; want %q", tc.unit, got, err, tc.want)
		}
	}
	if got := r.Lines()[0]; got != "/bin/systemctl show --property=Id --value sshd.service" {
		t.Errorf("ran %q", got)
	}
}

func TestConditionResult(t *testing.T) {
	for _, tc := range []struct {
		name    string
		out     string
		want    string
		wantErr bool
	}{
		{"held", "ConditionResult=yes\nConditionTimestampMonotonic=2888705\n", "yes", false},
		{"skipped", "ConditionResult=no\nConditionTimestampMonotonic=2888705\n", "no", false},
		// What systemd says about a unit that was never started.
		{"never checked", "ConditionResult=no\nConditionTimestampMonotonic=0\n", "", false},
		{"either order", "ConditionTimestampMonotonic=5\nConditionResult=no\n", "no", false},
		{"nothing printed", "", "", true},
	} {
		r := &fake.Runner{Handle: func(fake.Call) ([]byte, error) { return []byte(tc.out), nil }}
		sc := platform.Systemctl{Path: "/bin/systemctl", Run: r}
		got, err := sc.ConditionResult(context.Background(), "x.service")
		if got != tc.want || (err != nil) != tc.wantErr {
			t.Errorf("%s: got %q, %v; want %q, error %v", tc.name, got, err, tc.want, tc.wantErr)
		}
		if line := r.Lines()[0]; line != "/bin/systemctl show --property=ConditionResult --property=ConditionTimestampMonotonic x.service" {
			t.Errorf("ran %q", line)
		}
	}
}
