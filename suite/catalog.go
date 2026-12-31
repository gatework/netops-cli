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
	"sync"
	"time"

	bam "github.com/gatework/bam-cli/operator"
	baseline "github.com/gatework/baseline/operator"
	fabric "github.com/gatework/fabric/operator"
	firemon "github.com/gatework/firemon/operator"
	domain "github.com/gatework/netops-cli/internal/netops"
	network "github.com/gatework/netops-cli/operator"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/patrol"
	swtele "github.com/gatework/swtele/operator"
	wireless "github.com/gatework/wireless/operator"
)

func patrolSources() []patrol.Provider {
	return []patrol.Provider{
		{Module: "fabric", Read: fabric.ReadPatrol},
		{Module: "swtele", Read: swtele.ReadPatrol},
		{Module: "wireless", Read: wireless.ReadPatrol},
		{Module: "baseline", Read: baseline.ReadPatrol},
		{Module: "bam", Read: bam.ReadPatrol},
		{Module: "firemon", Read: firemon.ReadPatrol},
	}
}
func domainOperations(wirelessOps []operator.Operation) []operator.Operation {
	return withBaseline(wirelessOps, baseline.Operations())
}

func withBaseline(wirelessOps, base []operator.Operation) []operator.Operation {
	ops := slices.Concat(network.Operations(), bam.Operations(), base, fabric.Operations(), firemon.Operations(), swtele.Operations(), wirelessOps)
	for i, op := range ops {
		if op.ID == "fabric.collect.preview" {
			ops[i] = fabric.ScopedCollectionPreview(op)
		}
	}
	ops = append(ops, fabricComplianceOperation())
	bindEvidenceReads(ops)
	return ops
}

// Operations lists individually routable operations for this build. Each
// caller owns the descriptors independently of the discovery handler.
func Operations() []operator.Operation {
	return cloneOperations(buildCatalog())
}

func cloneOperations(ops []operator.Operation) []operator.Operation {
	cloned := slices.Clone(ops)
	for i, op := range ops {
		cloned[i] = domain.CloneOperation(op)
	}
	return cloned
}

// buildCatalog keeps the descriptors captured by the handlers private.
func buildCatalog() []operator.Operation {
	return buildWithWireless(wireless.Operations())
}

func buildWithWireless(wirelessOps []operator.Operation) []operator.Operation {
	return assemble(domainOperations(wirelessOps))
}

func assemble(ops []operator.Operation) []operator.Operation {
	ops = append(ops, patrol.OverviewOperation(patrolSources()), patrol.ReviewOperation(patrolSources(), reviewCases()), queryOperation("locate", "从当前环境的历史观测定位 IP 或 MAC", locate), queryOperation("check", "查看所选设备的检查结果和证据缺口", check))
	for _, spec := range inspections {
		ops = append(ops, spec.operation())
	}
	ops = append(ops, diagnosticOperation("settings.explain"), diagnosticOperation("jobs.status"), sampleStatusOperation(), historyOperation(), compareOperation(), diagnoseOperation(), endpointOperation(), pathOperation(), catalogOperation(func() []operator.Operation { return ops }), network.CLIHandoff("export", "导出公开结构、私有备份或证据文件"))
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
	validate := operator.InputValidator(source.InputSchema)
	routed := source
	routed.OutputSchema = domain.ResultVariants(variants...)
	routed.Invoke = func(ctx context.Context, in input) (input, error) {
		if err := validate(in); err != nil {
			return nil, err
		}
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
		// A provider may narrow the public contract. Reject unsupported input
		// instead of silently dropping a constraint before calling the owner.
		args := maps.Clone(in)
		args["environment"] = name
		if err := operator.InputValidator(op.InputSchema)(args); err != nil {
			return nil, err
		}
		return op.Invoke(ctx, args)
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

func environmentInput() input {
	return input{"type": "string", "pattern": bootstrap.EnvironmentNamePattern}
}

func queryOperation(action, description string, run func(context.Context, input) (input, error)) operator.Operation {
	properties := input{
		"limit":  input{"type": "integer", "minimum": 1, "maximum": maxQueryRows, "default": defaultQueryRows},
		"offset": input{"type": "integer", "minimum": 0, "maximum": maxQueryOffset, "default": 0},
	}
	properties["environment"] = environmentInput()
	properties["collection"] = input{"type": "string", "minLength": 1}
	required := []string{}
	if action == "locate" {
		properties["target"] = input{"type": "string", "minLength": 1}
		required = append(required, "target")
		properties["vlan"] = input{"type": "integer", "minimum": 1, "maximum": maxLocationVLAN}
		properties["site"] = input{"type": "string", "minLength": 1}
		properties["region"] = input{"type": "string", "minLength": 1}
		properties["vrf"] = input{"type": "string", "minLength": 1}
		properties["vni"] = input{"type": "integer", "minimum": 1, "maximum": maxFabricVNI}
	} else {
		for _, key := range []string{"select", "exclude", "dimension"} {
			properties[key] = input{"type": "array", "minItems": 1, "items": input{"type": "string", "minLength": 1}}
		}
	}
	op := operator.Operation{
		ID:           "netops." + action,
		Route:        []string{"netops", action},
		Description:  description,
		Effect:       "read",
		InputSchema:  input{"type": "object", "properties": properties, "required": required, "additionalProperties": false},
		OutputSchema: queryResultSchema(action),
		Invoke: func(ctx context.Context, in input) (input, error) {
			if err := validateQueryScope(in); err != nil {
				return nil, err
			}
			return run(ctx, in)
		},
	}
	if action == "locate" {
		return bindLocationRoute(op)
	}
	return op
}

func queryResultSchema(action string) input {
	output := taskSchema(operator.ResultSchema())
	fields, _ := output["properties"].(map[string]any)
	row := input{}
	required := []string{"module"}
	keys := "module collection_id device_id rule severity status observation_id failure"
	if action == "locate" {
		keys = "module collection_id device_key device_id view site region subject kind location observed_at observation_id lookup_id server network_cidr ip mac port vrf remote coverage"
		required = append(required, "subject", "kind", "observed_at", "stale")
		row["configuration_id"] = input{"type": "integer"}
		row["vlan"] = input{"type": "integer"}
		row["vni"] = input{"type": "integer"}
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
	props["issues"] = input{"type": "array", "items": input{"type": "object", "required": []string{"code"}, "properties": input{"code": text, "collection_id": text, "device_key": text}}}
	list := input{"type": "array", "items": text}
	scope := input{"type": "object", "properties": input{"environment": text, "select": list, "exclude": list}}
	http := input{"type": "object", "required": []string{"endpoint", "tool", "arguments"}, "properties": input{"endpoint": text, "tool": text, "arguments": scope}}
	props["next_actions"] = input{"type": "array", "items": input{"type": "object", "required": []string{"operation", "arguments", "cli", "http"}, "properties": input{"operation": text, "arguments": scope, "cli": list, "http": http}}}
	return envelope
}

func property(in input, name string) string { v, _ := in[name].(string); return v }

type taskResult struct {
	environment          string // Resolved once by paged queries for same-environment CLI follow-ups.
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
	d.gapAt(reason, "", "")
}

func (d *taskResult) gapAt(code, collectionID, deviceKey string) {
	if d.status == "ok" {
		d.status = "partial"
	}
	issue := input{"code": code}
	if collectionID != "" {
		issue["collection_id"] = collectionID
	}
	if deviceKey != "" {
		issue["device_key"] = deviceKey
	}
	if !slices.ContainsFunc(d.issues, func(existing input) bool { return reflect.DeepEqual(existing, issue) }) {
		d.issues = append(d.issues, issue)
	}
}

// CLI follow-ups use the same bindings as direct calls to the owning provider.
var followUpOperations = sync.OnceValue(func() []operator.Operation { return domainOperations(wireless.Operations()) })

func (d *taskResult) suggestTargets(operation, env string, scope input, targets []string) {
	slices.Sort(targets)
	targets = slices.Compact(targets)
	if operation == "swtele.collect" {
		scope["select"] = targets
		d.suggest(operation, env, scope)
		return
	}
	for devices := range slices.Chunk(targets, 256) {
		scope["select"] = devices
		d.suggest(operation, env, scope)
	}
}

func (d *taskResult) suggest(operation, env string, scope input) {
	// A provider preview cannot reproduce per-endpoint region constraints.
	if (property(scope, "src-region") != "" || property(scope, "dst-region") != "") && strings.HasSuffix(operation, ".collect") {
		return
	}
	if operation == "swtele.collect" {
		operation = "swtele.collect.preview"
	}
	target, err := lookup(followUpOperations(), operation)
	if err != nil {
		return
	}
	args := input{"environment": env}

	for _, key := range []string{"select", "exclude", "dimension"} {
		values, err := conditions(scope[key])
		if err != nil {
			return
		}
		if len(values) > 0 {
			args[key] = values
		}
	}
	if operation == "swtele.collect.preview" {
		// Keep the exact selector together. Splitting an oversized request
		// would conceal the scope limit from the operator.
		selected, _ := args["select"].([]string)
		if len(selected) == 0 || len(selected) > swtele.MaxQueryRefresh {
			return
		}
		switchPreviewOptions(args)
	}
	if target.Effect == "collect" && args["select"] == nil {
		return
	}
	// A repeatable historical scope is only applicable to operations that
	// accept the same collection. Live collection cannot reproduce it.
	switch pin := scope["collection"].(type) {
	case string:
		if pin != "" {
			args["collection"] = pin
		}
	case []string:
		if len(pin) != 0 {
			args["collection"] = pin
		}
	case []any:
		if len(pin) != 0 {
			args["collection"] = pin
		}
	}
	d.addAction(target, args)
}

func (d *taskResult) addAction(target operator.Operation, args input) {
	action, err := operator.NextAction(target, args)
	if err != nil {
		return
	}
	if argv, ok := action["cli"].([]string); ok && len(argv) > 0 && argv[0] == "swtele" {
		action["cli"] = append([]string{"netops"}, argv...)
	}
	if !slices.ContainsFunc(d.next, func(existing input) bool { return reflect.DeepEqual(existing, action) }) {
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
