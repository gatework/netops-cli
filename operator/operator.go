// Package operator exposes the netops-cli operator tasks to linked clients.
package operator

import (
	domain "github.com/gatework/netops-cli/internal/netops"
	op "github.com/gatework/netops/v2/operator"
)

// Operations returns the executable tasks and human-operated routes.
func Operations() []op.Operation {
	ops := op.Catalog(domain.OperatorCommands(), domain.RunOperation, []op.Route{
		{Path: "inventory.list", Effect: "read"},
		{Path: "inventory.list", Action: "live", Effect: "collect", Fixed: []string{"--live"}},
		{Path: "topology.discover", Effect: "read", Flags: "snapshot"},
		{Path: "topology.discover", Action: "collect", Effect: "collect", Flags: "max-age", Fixed: []string{"--collect"}},
		{Path: "topology.discover", Action: "live", Effect: "collect", Fixed: []string{"--live"}},
		{Path: "settings.defaults", Effect: "read"},
		{Path: "cache.status", Effect: "read"},
		{Path: "backup.plan", Effect: "plan"},
		{Path: "collect", Effect: "collect", Flags: "max-age parallel"},
		{Path: "change", Effect: "plan", Action: "plan.save", Flags: "snapshot", Required: "snapshot", Fixed: []string{"--plan", "--kind=save"}},
		{Path: "change", Effect: "plan", Action: "plan", Flags: "snapshot", Fixed: []string{"--kind=topology", "--offline"}},
		{Path: "change", Action: "plan.collect", Effect: "collect+plan", Flags: "max-age", Fixed: []string{"--plan", "--kind=topology", "--collect"}},
		{Path: "change", Action: "plan.live", Effect: "collect+plan", Fixed: []string{"--plan", "--kind=topology", "--live"}},
		{Path: "settings.show", Effect: "read"},
		{Path: "settings.validate", Effect: "read"},
		{Path: "snapshot.list", Effect: "read"},
		{Path: "snapshot.show", Effect: "read", Operands: "target"},
		{Path: "change", Effect: "read", Action: "show"},
		{Path: "change", Effect: "operator_cli", Action: "apply"},
		{Path: "change", Effect: "verify", Action: "verify", ExecutionIDOnly: true},
	})
	for i := range ops {
		switch ops[i].ID {
		case "netops.change.plan.save":
			ops[i].Route = []string{"netops", "change", "--plan", "--kind=save"}
		case "netops.change.plan":
			ops[i].Route = []string{"netops", "change", "--plan", "--kind=topology", "--offline"}
		case "netops.change.plan.live":
			ops[i].Route = []string{"netops", "change", "--plan", "--kind=topology", "--live"}
		case "netops.change.plan.collect":
			ops[i].Route = []string{"netops", "change", "--plan", "--kind=topology", "--collect"}
		}
		if ops[i].ID == "netops.settings.defaults" {
			ops[i] = domain.DefaultsOperation(ops[i])
		} else if ops[i].Effect == "operator_cli" {
			ops[i] = manualTask(ops[i])
		} else {
			ops[i].OutputSchema = domain.OperationResultSchema(ops[i].ID)
		}
	}
	ops = append(ops, manualTask(op.Operation{ID: "netops.settings.validate.file", Route: []string{"netops", "settings", "validate"}, Description: "在本地 CLI 校验指定设置文件", Effect: "operator_cli"}), manualTask(op.Operation{ID: "netops.collect.commands", Route: []string{"netops", "collect"}, Description: "使用本地命令清单，由运维人员在 CLI 发起采集", Effect: "operator_cli"}),
		manualTask(op.Operation{ID: "netops.change.plan.deploy", Route: []string{"netops", "change", "--plan", "--kind=deploy"}, Description: "在专业 CLI 按脚本创建变更计划", Effect: "operator_cli"}))
	return ops
}
