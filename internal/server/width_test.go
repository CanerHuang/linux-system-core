package server

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"systemcore/internal/platform"
	api "systemcore/pkg/api/v1"
)

// TestChangeTooLargeIsRefused: a NetworkSet that would make the setting too
// wide to write back is InvalidArgument, and nothing goes onto the host.
func TestChangeTooLargeIsRefused(t *testing.T) {
	h := newHarness(t, nil)
	ips := make([]string, platform.MaxTOMLItems)
	for i := range ips {
		ips[i] = fmt.Sprintf("10.%d.%d.%d/32", i>>16, i>>8&0xff, i&0xff)
	}
	h.nl.ResetCalls()
	_, err := h.api.NetworkSet(context.Background(), &api.NetworkSetRequest{Name: "mgmt", Ips: ips})
	if status.Code(err) != codes.InvalidArgument || !strings.Contains(status.Convert(err).Message(), "more than 20000 keys, tables and array values") {
		t.Errorf("NetworkSet: %v", err)
	}
	if calls := h.nl.Calls(); len(calls) != 0 {
		t.Errorf("applied: %q", calls)
	}
}

// TestConfigBlobRefusals: a ConfigImport whose caller has gone before its
// payload is parsed is Canceled, with nothing done; a payload over the limit
// is InvalidArgument. Waiting for the turn to parse is config's test.
func TestConfigBlobRefusals(t *testing.T) {
	h := newHarness(t, nil)
	raw, err := h.store.Export()
	if err != nil {
		t.Fatal(err)
	}
	gone, stop := context.WithCancel(context.Background())
	stop()
	h.run.Reset()
	if _, err := h.api.ConfigImport(gone, &api.ConfigBlob{Content: raw}); status.Code(err) != codes.Canceled {
		t.Errorf("an import whose caller went away: %v", err)
	}
	if lines := h.run.Lines(); len(lines) != 0 {
		t.Errorf("ran %q", lines)
	}
	wide := []byte(strings.Repeat("[[x]]\n", platform.MaxTOMLItems+1))
	big := []byte("a = '" + strings.Repeat("x", 2<<20) + "'\n")
	for name, err := range map[string]error{
		"ConfigValidate, items": second(h.api.ConfigValidate(context.Background(), &api.ConfigBlob{Content: wide})),
		"ConfigImport, items":   second(h.api.ConfigImport(context.Background(), &api.ConfigBlob{Content: wide})),
		"ConfigValidate, size":  second(h.api.ConfigValidate(context.Background(), &api.ConfigBlob{Content: big})),
		"ConfigImport, size":    second(h.api.ConfigImport(context.Background(), &api.ConfigBlob{Content: big})),
	} {
		want := "line 20001: more than 20000"
		if strings.HasSuffix(name, "size") {
			want = fmt.Sprintf("%d bytes, more than the 1048576 allowed", len(big))
		}
		if status.Code(err) != codes.InvalidArgument || !strings.Contains(status.Convert(err).Message(), want) {
			t.Errorf("%s over the limit: %v", name, err)
		}
	}
}
