package suite

import "github.com/gatework/netops/operator"

// Session opens a client-owned operation catalog. Release it when the client
// disconnects to cancel and join its active watch jobs.
func Session() ([]operator.Operation, func()) {
	return operator.WatchSession(Operations())
}
