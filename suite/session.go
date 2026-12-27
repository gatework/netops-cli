package suite

import (
	"slices"

	baseline "github.com/gatework/baseline/operator"
	"github.com/gatework/netops/v2/operator"
	wireless "github.com/gatework/wireless/operator"
)

// Session opens a client-owned operation catalog. Release it when the client
// disconnects to cancel and join its active watch jobs.
func Session() ([]operator.Operation, func()) {
	return session(assistantCatalog())
}

// AssistantSession selects the atomic Baseline surface before binding any
// cross-module handlers. Hidden legacy routes cannot be reached indirectly.
func AssistantSession(baselineOnly bool, grants operator.Grants) ([]operator.Operation, func()) {
	base := slices.DeleteFunc(baseline.AtomicOperations(), func(item operator.Operation) bool {
		ok, _ := grants.Permits(item.Effect)
		return !ok
	})
	if baselineOnly {
		return base, func() {}
	}
	return session(assistantView(assemble(withBaseline(wireless.AssistantOperations(), base))))
}

func session(catalog []operator.Operation) ([]operator.Operation, func()) {
	ops, closeSession := operator.WatchSession(catalog)
	for i := range ops {
		if ops[i].ID == "netops.describe" {
			ops[i] = catalogOperation(func() []operator.Operation { return ops })
		}
	}
	return cloneOperations(ops), closeSession
}
