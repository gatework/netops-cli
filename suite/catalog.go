// Package suite assembles the operator interfaces shared by netops and net-mcp.
package suite

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	bam "github.com/gatework/bam-cli/operator"
	baseline "github.com/gatework/baseline/operator"
	fabric "github.com/gatework/fabric/operator"
	firemon "github.com/gatework/firemon/operator"
	network "github.com/gatework/netops-cli/operator"
	"github.com/gatework/netops/operator"
	swtele "github.com/gatework/swtele/operator"
	wireless "github.com/gatework/wireless/operator"
)

// Operations lists stable, individually routable operations for this build.
func Operations() []operator.Operation {
	ops := slices.Concat(network.Operations(), bam.Operations(), baseline.Operations(), fabric.Operations(), firemon.Operations(), swtele.Operations(), wireless.Operations())
	ops = append(ops, queryOperation("locate", "从当前环境的历史观测定位 IP 或 MAC", locate), queryOperation("check", "查看所选设备的检查结果和证据缺口", check))
	ops = append(ops, catalogOperation(), cliHandoff("export", "导出公开结构、私有备份或证据文件"), cliHandoff("migrate", "检查或迁移旧数据"))
	for i := range ops {
		if ops[i].ID == "netops.change.show" || ops[i].ID == "netops.change.verify" {
			source := ops[i]
			action := strings.TrimPrefix(source.ID, "netops.change.")
			ops[i].Invoke = func(ctx context.Context, in input) (input, error) {
				op, found, err := ownerOperation(ctx, property(in, "environment"), property(in, "reference"), action, ops)
				if err != nil {
					return nil, err
				}
				if !found {
					return source.Invoke(ctx, in)
				}
				return op.Invoke(ctx, in)
			}
		}
	}
	slices.SortFunc(ops, func(a, b operator.Operation) int { return cmp.Compare(a.ID, b.ID) })
	return ops
}

type input = map[string]any

func cliHandoff(action, description string) operator.Operation {
	op := operator.Operation{ID: "netops." + action, Route: []string{"netops", action}, Description: description, Effect: "operator_cli",
		InputSchema: input{"type": "object", "properties": input{}, "additionalProperties": false}, OutputSchema: operator.ResultSchema()}
	op.Invoke = func(context.Context, input) (input, error) { return operator.Handoff(op), nil }
	return op
}

func catalogOperation() operator.Operation {
	op := operator.Operation{ID: "netops.describe", Route: []string{"netops", "describe"}, Description: "查看链接模块的操作与输入输出契约", Effect: "read", InputSchema: input{"type": "object", "properties": input{"operation": input{"type": "string"}}, "additionalProperties": false}, OutputSchema: operator.ResultSchema()}
	op.Invoke = func(_ context.Context, args input) (input, error) {
		ops := Operations()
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
	output := operator.ResultSchema()
	// ResultSchema provides the common envelope and a fresh properties map.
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
		row["addresses"] = input{"type": []string{"array", "null"}, "items": input{"type": "object"}}
	} else {
		required = append(required, "collection_id", "device_id", "status")
	}
	for key := range strings.FieldsSeq(keys) {
		row[key] = input{"type": "string"}
	}
	fields["result"] = input{"type": "array", "items": input{"type": "object", "required": required, "properties": row}}
	fields["evidence"] = input{"type": "array", "items": input{"type": "string"}}
	page := input{}
	for _, k := range []string{"offset", "limit", "total", "next_offset"} {
		page[k] = input{"type": "integer", "minimum": 0}
	}
	fields["pagination"] = input{"type": "object", "properties": page, "required": []string{"offset", "limit", "total"}}
	return output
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

func (d *taskResult) gap(reason, env string) {
	d.status = "partial"
	d.issues = append(d.issues, input{"code": reason})
	if len(d.next) > 0 {
		return
	}
	ops := []string{"swtele.collect", "wireless.collect"}
	if d.schema == "netops.check.v1" {
		ops = []string{"baseline.check.collect", "wireless.health.collect"}
	}
	for _, op := range ops {
		d.next = append(d.next, input{"operation": op, "arguments": input{"environment": env}})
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
