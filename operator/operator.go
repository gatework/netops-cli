// Package operator exposes the netops-cli operator tasks to linked clients.
package operator

import (
	domain "github.com/gatework/netops-cli/internal/netops"
	op "github.com/gatework/netops/operator"
)

// Operations returns the executable tasks and human-operated routes.
func Operations() []op.Operation {
	return op.Catalog(domain.OperatorCommands(), domain.RunOperation, []op.Route{
		{Path: "inventory.list", Effect: "read"},
		{Path: "topology.discover", Effect: "read", Flags: "snapshot"},
		{Path: "settings.defaults", Effect: "read"},
		{Path: "cache.status", Effect: "read"},
		{Path: "collect", Effect: "collect", Flags: "max-age"},
		{Path: "change", Effect: "plan", Action: "plan", Fixed: []string{"--kind=topology"}},
		{Path: "settings.show", Effect: "read"},
		{Path: "settings.validate", Effect: "read"},
		{Path: "snapshot.list", Effect: "read"},
		{Path: "snapshot.show", Effect: "read", Operands: "target"},
		{Path: "change", Effect: "read", Action: "show"},
		{Path: "change", Effect: "operator_cli", Action: "apply"},
		{Path: "change", Effect: "verify", Action: "verify"},
	})
}
