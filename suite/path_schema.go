package suite

import (
	"slices"
	"sync"

	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/swtele"
)

// RouteStep embeds a Go NextHop but names that field in JSON. Its optional
// preference and metric also emit numbers rather than their Go option structs.
var pathResultSchema = sync.OnceValue(func() input {
	schema := taskSchema(operator.ResultSchemaFor[pathReport]())
	shape := inferredResult(schema)
	steps := schemaAt(shape, "properties", "swtele", "properties", "trace", "properties", "routes", "items", "properties", "steps", "items")
	fields := schemaAt(steps, "properties")
	next := inferredResult(operator.ResultSchemaFor[swtele.NextHop]())
	nextFields := schemaAt(next, "properties")
	for _, key := range []string{"preference", "metric"} {
		nextFields[key] = input{"type": []string{"integer", "null"}, "minimum": 0}
	}
	for key := range nextFields {
		delete(fields, key)
	}
	fields["next_hop"] = next
	fields["vrf"] = input{"type": "string"}
	required, _ := steps["required"].([]any)
	required = slices.DeleteFunc(required, func(v any) bool { s, _ := v.(string); return nextFields[s] != nil || s == "next_hop" })
	steps["required"] = append(required, "vrf", "next_hop")
	return schema
})

func schemaAt(node input, path ...string) input {
	for _, key := range path {
		node, _ = node[key].(map[string]any)
	}
	return node
}

func inferredResult(envelope input) input {
	choices, _ := schemaAt(envelope, "properties", "result")["anyOf"].([]any)
	shape, _ := choices[0].(map[string]any)
	return shape
}
