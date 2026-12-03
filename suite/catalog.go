// Package suite assembles the operator interfaces shared by netops and net-mcp.
package suite

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	bam "github.com/gatework/bam-cli/operator"
	baseline "github.com/gatework/baseline/operator"
	fabric "github.com/gatework/fabric/operator"
	firemon "github.com/gatework/firemon/operator"
	domain "github.com/gatework/netops-cli/internal/netops"
	network "github.com/gatework/netops-cli/operator"
	"github.com/gatework/netops/operator"
	swtele "github.com/gatework/swtele/operator"
	wireless "github.com/gatework/wireless/operator"
)

// Operations lists stable, individually routable operations for this build.
func Operations() []operator.Operation {
	ops := slices.Concat(network.Operations(), bam.Operations(), baseline.Operations(), fabric.Operations(), firemon.Operations(), swtele.Operations(), wireless.Operations())
	ops = append(ops, queryOperation("locate", "从当前环境的历史观测定位 IP 或 MAC", locate), queryOperation("check", "查看所选设备的检查结果和证据缺口", check))
	ops = append(ops, pathOperation(), catalogOperation(func() []operator.Operation { return ops }), network.CLIHandoff("export", "导出公开结构、私有备份或证据文件"), network.CLIHandoff("migrate", "检查或迁移旧数据"))
	routeChangeOperations(ops)
	slices.SortFunc(ops, func(a, b operator.Operation) int { return cmp.Compare(a.ID, b.ID) })
	return ops
}

// routedChange preserves the owning provider's result and authorization effect.
func routedChange(source operator.Operation, ops []operator.Operation) operator.Operation {
	action := strings.TrimPrefix(source.ID, "netops.change.")
	variants := []input{source.OutputSchema}
	for _, candidate := range ops {
		if candidate.ID != source.ID && candidate.Effect == source.Effect && strings.HasSuffix(candidate.ID, ".change."+action) {
			variants = append(variants, candidate.OutputSchema)
		}
	}
	routed := source
	routed.OutputSchema = domain.ResultVariants(variants...)
	routed.Invoke = func(ctx context.Context, in input) (input, error) {
		op, name, found, err := ownerOperation(ctx, property(in, "environment"), property(in, "reference"), action, ops)
		if err != nil {
			return nil, err
		}
		if !found {
			return source.Invoke(ctx, in)
		}
		if op.Effect != source.Effect {
			return nil, fmt.Errorf("%s requires a different grant", op.ID)
		}
		return op.Invoke(ctx, input{"reference": in["reference"], "environment": name})
	}
	return routed
}

func routeChangeOperations(ops []operator.Operation) {
	for i := range ops {
		if ops[i].ID == "netops.change.show" || ops[i].ID == "netops.change.verify" {
			ops[i] = routedChange(ops[i], ops)
		}
	}
}

type input = map[string]any

func catalogOperation(visible func() []operator.Operation) operator.Operation {
	op := operator.Operation{ID: "netops.describe", Route: []string{"netops", "describe"}, Description: "查看链接模块的操作与输入输出契约", Effect: "read", InputSchema: input{"type": "object", "properties": input{"operation": input{"type": "string"}}, "additionalProperties": false}, OutputSchema: descriptorSchema()}
	op.Invoke = func(_ context.Context, args input) (input, error) {
		ops := visible()
		doc := newOutcome("describe").document()
		if id := property(args, "operation"); id != "" {
			item, err := lookup(ops, id)
			if err != nil {
				return nil, err
			}
			doc["result"] = item
		} else {
			doc["result"] = ops
		}
		return doc, nil
	}
	return op
}

func queryOperation(action, description string, run func(context.Context, input) (input, error)) operator.Operation {
	properties := input{
		"limit":  input{"type": "integer", "minimum": 1, "maximum": maxQueryRows, "default": defaultQueryRows},
		"offset": input{"type": "integer", "minimum": 0, "maximum": maxQueryOffset, "default": 0},
	}
	for _, field := range []string{"environment", "collection"} {
		properties[field] = input{"type": "string", "minLength": 1}
	}
	required := []string{}
	if action == "locate" {
		properties["target"] = input{"type": "string", "minLength": 1}
		required = append(required, "target")
	} else {
		for _, key := range []string{"select", "exclude"} {
			properties[key] = input{"type": "array", "items": input{"type": "string", "minLength": 1}}
		}
	}
	return operator.Operation{
		ID:           "netops." + action,
		Route:        []string{"netops", action},
		Description:  description,
		Effect:       "read",
		InputSchema:  input{"type": "object", "properties": properties, "required": required, "additionalProperties": false},
		OutputSchema: queryResultSchema(action),
		Invoke:       run,
	}
}

func queryResultSchema(action string) input {
	output := taskSchema(operator.ResultSchema())
	fields, _ := output["properties"].(map[string]any)
	row := input{}
	required := []string{"module"}
	keys := "module collection_id device_id rule severity status observation_id failure"
	if action == "locate" {
		keys = "module collection_id device_key view site subject kind location observed_at observation_id lookup_id server network_cidr ip mac port vrf remote coverage"
		required = append(required, "subject", "kind", "observed_at", "stale")
		row["configuration_id"] = input{"type": "integer"}
		row["vlan"] = input{"type": "integer"}
		row["stale"] = input{"type": "boolean"}
		row["incomplete"] = input{"type": "boolean"}
		address := input{}
		for _, name := range []string{"address", "mac", "name", "state"} {
			address[name] = input{"type": "string"}
		}
		row["addresses"] = input{"type": []string{"array", "null"}, "items": input{"type": "object", "properties": address, "required": []string{"address", "state"}}}
	} else {
		required = append(required, "collection_id", "device_id", "status")
	}
	for key := range strings.FieldsSeq(keys) {
		row[key] = input{"type": "string"}
	}
	fields["result"] = input{"type": "array", "items": input{"type": "object", "required": required, "properties": row}}
	page := input{}
	for _, k := range []string{"offset", "limit", "total", "next_offset"} {
		page[k] = input{"type": "integer", "minimum": 0}
	}
	fields["pagination"] = input{"type": "object", "properties": page, "required": []string{"offset", "limit", "total"}}
	return output
}

// taskSchema describes the evidence gaps and the runnable follow-ups for suite queries.
func taskSchema(envelope input) input {
	props, _ := envelope["properties"].(input)
	text := input{"type": "string"}
	props["evidence"] = input{"type": "array", "items": text}
	props["issues"] = input{"type": "array", "items": input{"type": "object", "required": []string{"code"}, "properties": input{"code": text, "collection_id": text}}}
	list := input{"type": "array", "items": text}
	scope := input{"type": "object", "properties": input{"environment": text, "select": list, "exclude": list}}
	http := input{"type": "object", "required": []string{"endpoint", "tool", "arguments"}, "properties": input{"endpoint": text, "tool": text, "arguments": scope}}
	props["next_actions"] = input{"type": "array", "items": input{"type": "object", "required": []string{"operation", "arguments", "http"}, "properties": input{"operation": text, "arguments": scope, "http": http}}}
	return envelope
}

func property(in input, name string) string { v, _ := in[name].(string); return v }

type taskResult struct {
	schema, status       string
	generated            time.Time
	rows, issues, next   []input
	evidence             []string
	limit, offset, total int
}

func newOutcome(action string) *taskResult {
	return &taskResult{schema: "netops." + action + ".v1", status: "ok", generated: time.Now().UTC(), rows: []input{}, issues: []input{}, next: []input{}, evidence: []string{}}
}

func (d *taskResult) document() input {
	doc := input{"schema": d.schema, "generated": d.generated, "status": d.status, "result": d.rows, "issues": d.issues, "next_actions": d.next, "evidence": d.evidence}
	if d.limit > 0 {
		page := input{"limit": d.limit, "offset": d.offset, "total": d.total}
		if d.offset+len(d.rows) < d.total {
			page["next_offset"] = d.offset + len(d.rows)
		}
		doc["pagination"] = page
	}
	return doc
}

func (d *taskResult) addEvidence(id string) {
	if id != "" && !slices.Contains(d.evidence, id) {
		d.evidence = append(d.evidence, id)
	}
}

// gap records missing coverage independently of a confirmed threshold violation.
func (d *taskResult) gap(reason string) {
	if d.status == "ok" {
		d.status = "partial"
	}
	if !slices.ContainsFunc(d.issues, func(issue input) bool { return issue["code"] == reason }) {
		d.issues = append(d.issues, input{"code": reason})
	}
}

func (d *taskResult) suggest(operation, env string, scope input) {
	args := input{"environment": env}
	for _, key := range []string{"select", "exclude"} {
		values, _ := conditions(scope[key])
		if len(values) != 0 {
			args[key] = values
		}
	}
	endpointArgs := maps.Clone(args)
	delete(endpointArgs, "environment")
	module, _, _ := strings.Cut(operation, ".")
	action := input{"operation": operation, "arguments": args, "http": input{"endpoint": "/mcp/" + module, "tool": strings.ReplaceAll(operation, ".", "_"), "arguments": endpointArgs}}
	if !slices.ContainsFunc(d.next, func(a input) bool { return reflect.DeepEqual(a, action) }) {
		d.next = append(d.next, action)
	}
}

func lookup(ops []operator.Operation, id string) (operator.Operation, error) {
	for _, op := range ops {
		if op.ID == id {
			return op, nil
		}
	}
	return operator.Operation{}, fmt.Errorf("未知操作 %s", strings.TrimSpace(id))
}

func descriptorSchema() input {
	props := input{}
	for _, k := range []string{"usage", "id", "description", "effect"} {
		props[k] = input{"type": "string"}
	}
	props["aliases"] = input{"type": "array", "items": input{"type": "string"}}
	// Session-only tasks such as watch.status have no CLI route.
	props["route"] = input{"type": []string{"array", "null"}, "items": input{"type": "string"}}
	for _, k := range []string{"input_schema", "output_schema"} {
		props[k] = input{"type": "object"}
	}
	desc := input{"type": "object", "required": []string{"id", "description", "effect", "input_schema", "output_schema"}, "properties": props}
	return operator.WithResultSchema(input{"anyOf": []any{desc, input{"type": "array", "items": desc}}})
}
