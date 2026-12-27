package suite

import (
	"testing"

	domain "github.com/gatework/netops-cli/internal/netops"
	"github.com/gatework/netops/v2/operator"
)

func TestOperationResultSchemasArePrivate(t *testing.T) {
	shape := domain.OperationResultSchema("netops.inventory.list")
	props := schemaAt(shape, "properties")
	props["unexpected"] = true
	defer delete(props, "unexpected")
	for _, id := range []string{"netops.inventory.list", "netops.inventory.list.live"} {
		if schemaAt(domain.OperationResultSchema(id), "properties")["unexpected"] != nil {
			t.Errorf("%s retained a previous operation's edits", id)
		}
	}
	if domain.OperationResultSchema("netops.unknown") != nil {
		t.Fatal("unknown operation gained a schema")
	}
}

func TestDiscoveryOwnsVisibleOperationsAndResults(t *testing.T) {
	op := catalogOperation(func() []operator.Operation { return nil })
	visible := []operator.Operation{{
		ID: "netops.fixture", Route: []string{"netops", "fixture"}, Aliases: []string{"inspect"},
		InputSchema:  input{"required": []string{"name"}},
		OutputSchema: input{"items": []any{input{"type": "object"}}},
	}}
	ctx := WithVisibleOperations(t.Context(), visible)
	mutate := func(item operator.Operation) {
		item.Route[0], item.Aliases[0] = "other", "other"
		item.InputSchema["required"].([]string)[0] = "other"
		item.OutputSchema["items"].([]any)[0].(input)["type"] = "other"
	}
	check := func(stage string) {
		t.Helper()
		doc, err := op.Invoke(ctx, input{"operation": "netops.fixture"})
		if err != nil {
			t.Fatal(err)
		}
		item := doc["result"].(operator.Operation)
		if item.Description != "" || item.Route[0] != "netops" || item.Aliases[0] != "inspect" || item.InputSchema["required"].([]string)[0] != "name" ||
			item.OutputSchema["items"].([]any)[0].(input)["type"] != "object" {
			t.Errorf("%s changed the projected catalog", stage)
		}
	}
	detail, err := op.Invoke(ctx, input{"operation": "netops.fixture"})
	if err != nil {
		t.Fatal(err)
	}
	mutate(detail["result"].(operator.Operation))
	check("descriptor result")
	full, err := op.Invoke(ctx, input{"full": true})
	if err != nil {
		t.Fatal(err)
	}
	items := full["result"].([]operator.Operation)
	mutate(items[0])
	items[0].Description = "changed"
	check("full result")
	mutate(visible[0])
	visible[0].ID = "other.fixture"
	check("source")
}

func TestOperationsKeepDiscoveryPrivate(t *testing.T) {
	ops := Operations()
	find := func(id string) operator.Operation {
		t.Helper()
		item, err := lookup(ops, id)
		if err != nil {
			t.Fatal(err)
		}
		return item
	}
	discovery := find("netops.describe")
	path := find("netops.path")
	props := schemaAt(path.OutputSchema, "properties")
	props["unexpected"] = true
	defer delete(props, "unexpected")
	doc, err := discovery.Invoke(t.Context(), input{"operation": path.ID})
	if err != nil {
		t.Fatal(err)
	}
	item := doc["result"].(operator.Operation)
	if schemaAt(item.OutputSchema, "properties")["unexpected"] != nil {
		t.Error("caller mutated the catalog captured by discovery")
	}
	if schemaAt(pathOperation().OutputSchema, "properties")["unexpected"] != nil {
		t.Error("caller mutated the shared path contract")
	}
}

func TestProjectedCatalogResultsArePrivate(t *testing.T) {
	t.Parallel()
	op := catalogOperation(func() []operator.Operation { return nil })
	visible := []operator.Operation{{
		ID: "netops.fixture", Route: []string{"netops", "fixture"},
		OutputSchema: input{"properties": input{"name": input{"type": "string"}}},
	}}
	ctx, ok := op.ProjectCatalog(t.Context(), visible)
	if !ok {
		t.Fatal("missing projection hook")
	}
	full, err := op.Invoke(ctx, input{"full": true})
	if err != nil {
		t.Fatal(err)
	}
	items := full["result"].([]operator.Operation)
	items[0].Route[0] = "other"
	delete(schemaAt(items[0].OutputSchema, "properties"), "name")
	detail, err := op.Invoke(ctx, input{"operation": visible[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	item := detail["result"].(operator.Operation)
	if item.Route[0] != "netops" || schemaAt(item.OutputSchema, "properties", "name")["type"] != "string" {
		t.Fatal("editing a full result changed a later detail")
	}
	delete(schemaAt(item.OutputSchema, "properties"), "name")
	if schemaAt(visible[0].OutputSchema, "properties", "name")["type"] != "string" {
		t.Fatal("editing a detail changed the request's visible operations")
	}
}
