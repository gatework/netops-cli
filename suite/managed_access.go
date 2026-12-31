package suite

import native "github.com/gatework/netops/v2/operator"

// managedAccess records the reviewed side effects and supported resource bounds.
func managedAccess(ops []native.Operation) []native.Operation {
	groups := []native.AccessGroup{
		{Effect: "collect", Permission: "collect", Scope: "environment", Names: "collect topology.discover.collect topology.discover.live"},
		{Effect: "collect", Permission: "online_read", Scope: "device_filter", Names: "inventory.list.live"},
		{Effect: "collect+plan", Permission: "collect+plan", Scope: "environment", Names: "change.plan.collect change.plan.live"},
		{Effect: "operator_cli", Permission: "operator_cli", Scope: "environment", Names: "backup.diff backup.export backup.remote backup.tftp cache.import change.apply change.plan.deploy collect.commands exec.plan export settings.import settings.init settings.validate.file"},
		{Effect: "plan", Permission: "plan", Scope: "environment", Names: "backup.plan change.plan change.plan.save"},
		{Effect: "read", Permission: "read", Scope: "device_filter", Names: "check locate inventory.list"},
		{Effect: "read", Permission: "read", Scope: "catalog", Names: "describe"},
		{Effect: "read", Permission: "read", Scope: "cross_module", Names: "history.status settings.explain jobs.status schedule.sample.status"},
		{Effect: "read", Permission: "read", Scope: "diagnostic_sources", Names: "diagnose diagnose.endpoint"},
		{Effect: "read", Permission: "read", Scope: "patrol_sources", Names: "patrol review"},
		{Effect: "read", Permission: "read", Scope: "path_sources", Names: "path"},
		{Effect: "read", Permission: "read", Scope: "environment", Names: "cache.status snapshot.list topology.discover"},
		{Effect: "read", Permission: "sensitive_read", Scope: "device_filter", Names: "fabric.compliance"},
		{Effect: "read", Permission: "sensitive_read", Scope: "cross_module", Names: "change.show compare"},
		{Effect: "read", Permission: "sensitive_read", Scope: "environment", Names: "settings.defaults settings.show settings.validate snapshot.show"},
		{Effect: "verify", Permission: "verify", Scope: "receipt", Names: "change.verify"},
	}
	for _, spec := range inspections {
		groups = append(groups, spec.grant())
	}
	return native.DeclareAccess(ops, groups)
}
