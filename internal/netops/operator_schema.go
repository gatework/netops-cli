package netops

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/gatework/netops/v2/bootstrap"
	settingscli "github.com/gatework/netops/v2/cli/settings"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/store/snapshot"
)

type settingsResult struct {
	settingscli.Locations
	Collection  *bootstrap.ResolvedCollection `json:"collection,omitempty"`
	PathSources map[string]string             `json:"path_sources,omitempty"`
	Settings    settings                      `json:"settings"`
}

type memberIntegrity struct {
	snapshot.Member
	Integrity string `json:"integrity"`
}

type snapshotResult struct {
	snapshot.Manifest
	Members []memberIntegrity `json:"members"`
}

var resultTypes = sync.OnceValue(func() map[string]map[string]any {
	run := operator.ResultSchemaFor[runResult]()
	settings := operator.ResultSchemaFor[settingsResult]()
	plan := operator.ResultSchemaFor[review]()
	attempt := operator.ResultSchemaFor[attemptSummary]()
	planResult := ResultVariants(plan, run)
	return map[string]map[string]any{
		"netops.inventory.list.live": run, "netops.topology.discover.live": run, "netops.topology.discover.collect": run, "netops.inventory.list": run, "netops.topology.discover": run, "netops.collect": run,
		"netops.cache.status":  operator.ResultSchemaFor[collectionObservations](),
		"netops.settings.show": settings, "netops.settings.defaults": settings,
		"netops.settings.validate": operator.ResultSchemaFor[validationResult](),
		"netops.snapshot.list":     operator.ResultSchemaFor[[]string](), "netops.snapshot.show": operator.ResultSchemaFor[snapshotResult](),
		"netops.backup.plan": run, "netops.change.plan.collect": planResult, "netops.change.plan.live": planResult, "netops.change.plan": planResult, "netops.change.verify": attempt,
		"netops.change.plan.save": plan,
		"netops.change.show":      ResultVariants(plan, attempt),
	}
})

// ResultVariants describes an action that can return results from multiple providers.
// Qualifying each provider's definitions keeps references local to the originating type.
func ResultVariants(schemas ...map[string]any) map[string]any {
	defs := map[string]any{}
	variants := make([]any, 0, len(schemas))
	for i, schema := range schemas {
		prefix := "v" + strconv.Itoa(i) + "_"
		fields, _ := schema["properties"].(map[string]any)
		variants = append(variants, cloneSchemaValue(fields["result"], prefix))
		source, _ := schema["$defs"].(map[string]any)
		for name, def := range source {
			defs[prefix+name] = cloneSchemaValue(def, prefix)
		}
	}
	result := map[string]any{"anyOf": variants}
	if len(defs) > 0 {
		result["$defs"] = defs
	}
	return operator.WithResultSchema(result)
}

// cloneSchema preserves concrete argument types such as []string. A variant
// prefix qualifies local references when composing several providers.
func cloneSchema(fields map[string]any, prefix string) map[string]any {
	clone := maps.Clone(fields)
	for name, child := range fields {
		if ref, ok := child.(string); prefix != "" && ok && name == "$ref" && strings.HasPrefix(ref, "#/$defs/") {
			clone[name] = "#/$defs/" + prefix + strings.TrimPrefix(ref, "#/$defs/")
			continue
		}
		clone[name] = cloneSchemaValue(child, prefix)
	}
	return clone
}

func cloneSchemaValue(value any, prefix string) any {
	switch v := value.(type) {
	case map[string]any:
		return cloneSchema(v, prefix)
	case []any:
		clone := slices.Clone(v)
		for i, child := range v {
			clone[i] = cloneSchemaValue(child, prefix)
		}
		return clone
	case []map[string]any:
		clone := slices.Clone(v)
		for i, child := range v {
			clone[i] = cloneSchema(child, prefix)
		}
		return clone
	case []string:
		return slices.Clone(v)
	case json.RawMessage:
		return slices.Clone(v)
	default:
		return value
	}
}

// OperationResultSchema returns a private copy of a built-in task's result contract.
func OperationResultSchema(id string) map[string]any { return cloneSchema(resultTypes()[id], "") }

// CloneOperation copies the public descriptor while retaining its bound handler.
func CloneOperation(op operator.Operation) operator.Operation {
	op.Route = slices.Clone(op.Route)
	op.Aliases = slices.Clone(op.Aliases)
	op.InputSchema = cloneSchema(op.InputSchema, "")
	op.OutputSchema = cloneSchema(op.OutputSchema, "")
	return op
}
