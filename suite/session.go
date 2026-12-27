package suite

import (
	"github.com/gatework/netops/v2/operator"
)

// Session opens a client-owned operation catalog. Release it when the client
// disconnects to cancel and join its active watch jobs.
func Session() ([]operator.Operation, func()) {
	ops, closeSession := operator.WatchSession(assistantCatalog())
	for i := range ops {
		if ops[i].ID == "netops.describe" {
			ops[i] = catalogOperation(func() []operator.Operation { return ops })
		}
	}
	return cloneOperations(ops), closeSession
}
