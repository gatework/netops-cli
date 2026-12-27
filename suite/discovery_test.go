package suite

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/operator"
)

func TestDiscoveryIndexAndCallerProjection(t *testing.T) {
	ops := make([]operator.Operation, 0, 31)
	for i := 30; i >= 0; i-- {
		module := "fabric"
		if i == 30 {
			module = "baseline"
		}
		ops = append(ops, operator.Operation{ID: fmt.Sprintf("%s.change.test%02d", module, i), Description: "fixture", Effect: "read",
			InputSchema: input{"type": "object"}, OutputSchema: operator.ResultSchema()})
	}
	op := catalogOperation(func() []operator.Operation { return ops })
	call := func(ctx context.Context, in input) input {
		t.Helper()
		doc, err := op.Invoke(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	first := call(t.Context(), input{"task": "change", "module": "fabric"})
	rows := first["result"].([]catalogRow)
	if first["schema"] != "netops.describe.v2" || len(rows) != 25 || rows[0].ID != "fabric.change.test00" || first["pagination"].(input)["next_offset"] != 25 {
		t.Fatal(first)
	}
	body, _ := json.Marshal(first)
	if strings.Contains(string(body), "input_schema") {
		t.Fatal("schemas included in summaries")
	}
	last := call(t.Context(), input{"module": "fabric", "offset": 25})
	tail := last["result"].([]catalogRow)
	if len(tail) != 5 || tail[0].ID != "fabric.change.test25" || last["pagination"].(input)["next_offset"] != nil {
		t.Fatal(last)
	}
	ctx, projected := op.ProjectCatalog(t.Context(), ops[:1])
	if !projected {
		t.Fatal("discovery does not expose its caller visibility hook")
	}
	if got := call(ctx, nil)["result"].([]catalogRow); len(got) != 1 || got[0].Module != "baseline" {
		t.Fatal(got)
	}
	if _, err := op.Invoke(ctx, input{"operation": "fabric.change.test00"}); err == nil {
		t.Fatal("invisible operation returned")
	}
	detail := call(ctx, input{"operation": ops[0].ID})
	if detail["schema"] != "netops.describe.v1" || detail["result"].(operator.Operation).OutputSchema == nil {
		t.Fatal("missing detail schema")
	}
	full := call(ctx, input{"full": true})
	got := full["result"].([]operator.Operation)
	if full["schema"] != "netops.describe.v1" || len(got) != 1 || got[0].InputSchema == nil {
		t.Fatal("legacy full catalog bypassed visibility")
	}
}
