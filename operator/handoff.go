package operator

import (
	"context"
	"strings"

	"github.com/gatework/netops/operator"
)

// CLIHandoff describes a task whose filesystem or device effects require the operator's CLI.
func CLIHandoff(action, description string) operator.Operation {
	return manualTask(operator.Operation{ID: "netops." + action, Route: []string{"netops", action}, Description: description, Effect: "operator_cli"})
}

type fields = map[string]any

func manualTask(op operator.Operation) operator.Operation {
	properties := fields{}
	flag := func(name, kind string) { properties[name] = fields{"type": kind, "x-gatework-cli-flag": name} }
	var required []string
	operand := func(name, marker string) {
		properties[name] = fields{"type": "string", "minLength": 1, "x-gatework-cli-placeholder": marker}
		required = append(required, name)
		op.Route = append(op.Route, "--", marker)
	}
	properties["environment"] = fields{"type": "string", "pattern": "^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$", "x-gatework-cli-flag": "environment"}
	switch op.ID {
	case "netops.change.apply":
		op.Route = []string{"netops", "change", "--apply", "PLAN_ID", "--confirm", "PLAN_ID"}
		properties["reference"] = fields{"type": "string", "pattern": "^[a-f0-9]{64}$", "x-gatework-cli-placeholder": "PLAN_ID"}
		// An omitted reference leaves a reviewable placeholder in the handoff.
	case "netops.settings.validate.file":
		operand("file", "FILE")
	case "netops.settings.import":
		operand("file", "FILE")
		flag("dry-run", "boolean")
		flag("replace", "boolean")
	case "netops.cache.import":
		operand("directory", "DIR")
		flag("dry-run", "boolean")
	case "netops.export":
		flag("output", "string")
		flag("evidence", "string")
		flag("private", "boolean")
		required = append(required, "output")
	case "netops.migrate":
		flag("dry-run", "boolean")
		flag("restore-names", "boolean")
	case "netops.backup.export":
		operand("target", "DEVICE")
		flag("batch", "string")
		flag("output", "string")
		required = append(required, "batch", "output")
	case "netops.backup.diff":
		operand("target", "DEVICE")
		flag("from", "string")
		flag("to", "string")
		required = append(required, "from", "to")
	case "netops.change.plan.deploy":
		flag("script", "string")
		properties["script-for"] = handoffList("script-for")
	case "netops.collect.commands", "netops.exec.plan":
		flag("commands-file", "string")
		required = append(required, "commands-file")
	}
	if strings.HasPrefix(op.ID, "netops.backup.") && op.ID != "netops.backup.export" && op.ID != "netops.backup.diff" || op.ID == "netops.exec.plan" || op.ID == "netops.collect.commands" || op.ID == "netops.change.plan.deploy" || op.ID == "netops.cache.import" {
		for _, name := range []string{"select", "exclude"} {
			properties[name] = handoffList(name)
		}
	}
	return handoffContract(op, properties, required)
}

func handoffContract(op operator.Operation, properties fields, required []string) operator.Operation {
	op.InputSchema = fields{"type": "object", "properties": properties, "additionalProperties": false}
	switch op.ID {
	case "netops.change.plan.deploy":
		properties["snapshot"] = fields{"type": "string", "pattern": "^[a-f0-9]{64}$", "x-gatework-cli-flag": "snapshot", "description": "托管下发的配置基线快照"}
		op.InputSchema["anyOf"] = []any{fields{"required": []string{"script"}}, fields{"required": []string{"script-for"}}}
	case "netops.export":
		op.InputSchema["not"] = fields{"required": []string{"private", "evidence"}}
	case "netops.migrate":
		op.InputSchema["not"] = fields{"required": []string{"restore-names", "dry-run"}}
	}
	if len(required) > 0 {
		op.InputSchema["required"] = required
	}
	op.Usage = strings.Join(op.Route, " ")
	op.OutputSchema = operator.HandoffSchema()
	op.Invoke = func(ctx context.Context, args fields) (fields, error) {
		return operator.HandoffWithArguments(op, args), ctx.Err()
	}
	return op
}

func handoffList(name string) fields {
	return fields{"type": "array", "items": fields{"type": "string", "minLength": 1, "maxLength": 4096}, "minItems": 1, "maxItems": 256, "x-gatework-cli-flag": name}
}
