package server

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"systemcore/internal/platform/fake"
	api "systemcore/pkg/api/v1"
)

// TestImportListsEveryProblem: a setting with two mistakes is refused as
// InvalidArgument, with both in the message; ConfigValidate says the same.
func TestImportListsEveryProblem(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	blob := &api.ConfigBlob{Content: []byte("[hostname]\nhostname = \"bad_host!\"\n\n[timezone]\ntimezone = \"Asia/Taipe\"\n")}
	for name, err := range map[string]error{
		"import":   second(h.api.ConfigImport(ctx, blob)),
		"validate": second(h.api.ConfigValidate(ctx, blob)),
	} {
		msg := status.Convert(err).Message()
		if code(err) != codes.InvalidArgument || !strings.Contains(msg, `hostname.hostname "bad_host!"`) ||
			!strings.Contains(msg, `timezone.timezone "Asia/Taipe"`) || strings.Count(msg, "\n") != 1 {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestServiceConfigSetListsEveryVar: every var that is wrong is in the
// answer.
func TestServiceConfigSetListsEveryVar(t *testing.T) {
	h := newHarness(t, nil)
	var name string
	for _, svc := range h.store.Params().ServiceNames() {
		if spec := h.store.Params().Service[svc]; spec.Control && len(spec.Vars) > 0 {
			name = svc
			break
		}
	}
	if name == "" {
		t.Skip("no controllable service with vars")
	}
	_, err := h.api.ServiceConfigSet(context.Background(), &api.ServiceConfigSetRequest{Name: name,
		Vars: map[string]string{"bogus1": "x", "bogus2": "y"}})
	msg := status.Convert(err).Message()
	if code(err) != codes.InvalidArgument || !strings.Contains(msg, "vars.bogus1") || !strings.Contains(msg, "vars.bogus2") {
		t.Errorf("got %v", err)
	}
}

// TestTooDeepIsInvalidArgument: a payload nested millions deep is a mistake
// of the caller's, said briefly; nothing is applied.
func TestTooDeepIsInvalidArgument(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	before := h.store.Setting()
	for _, table := range []string{"", "service.snmp.vars"} {
		for shape, doc := range fake.DeepTOML(table, 3_000_000) {
			blob := &api.ConfigBlob{Content: []byte(doc)}
			for name, err := range map[string]error{
				"import":   second(h.api.ConfigImport(ctx, blob)),
				"validate": second(h.api.ConfigValidate(ctx, blob)),
			} {
				msg := status.Convert(err).Message()
				if code(err) != codes.InvalidArgument || !strings.HasPrefix(msg, "parse: line ") || len(msg) > 200 {
					t.Errorf("%s, %s %s: %v: %.200s", name, shape, table, code(err), msg)
				}
			}
		}
	}
	if h.store.Setting() != before {
		t.Error("the setting changed")
	}
}
