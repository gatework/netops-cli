package netops

import (
	"strconv"
	"strings"
	"sync"

	settingscli "github.com/gatework/netops/cli/settings"
	"github.com/gatework/netops/operator"
	"github.com/gatework/netops/store/snapshot"
)

type settingsResult struct {
	settingscli.Locations
	Settings settings `json:"settings"`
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
		"netops.settings.validate": operator.ResultSchemaFor[struct {
			Valid bool   `json:"valid"`
			Path  string `json:"path"`
		}](),
		"netops.snapshot.list": operator.ResultSchemaFor[[]string](), "netops.snapshot.show": operator.ResultSchemaFor[snapshotResult](),
		"netops.backup.plan": run, "netops.change.plan.collect": planResult, "netops.change.plan.live": planResult, "netops.change.plan": planResult, "netops.change.verify": attempt,
		"netops.change.show": ResultVariants(plan, attempt),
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
		variants = append(variants, qualifyRefs(fields["result"], prefix))
		source, _ := schema["$defs"].(map[string]any)
		for name, def := range source {
			defs[prefix+name] = qualifyRefs(def, prefix)
		}
	}
	result := map[string]any{"anyOf": variants}
	if len(defs) > 0 {
		result["$defs"] = defs
	}
	return operator.WithResultSchema(result)
}

func qualifyRefs(value any, prefix string) any {
	switch v := value.(type) {
	case map[string]any:
		clone := make(map[string]any, len(v))
		for name, child := range v {
			if ref, ok := child.(string); ok && name == "$ref" && strings.HasPrefix(ref, "#/$defs/") {
				clone[name] = "#/$defs/" + prefix + strings.TrimPrefix(ref, "#/$defs/")
			} else {
				clone[name] = qualifyRefs(child, prefix)
			}
		}
		return clone
	case []any:
		clone := make([]any, len(v))
		for i, child := range v {
			clone[i] = qualifyRefs(child, prefix)
		}
		return clone
	default:
		return value
	}
}

// OperationResultSchema returns the public result of a built-in executable task.
func OperationResultSchema(id string) map[string]any { return resultTypes()[id] }
