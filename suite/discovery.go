package suite

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	domain "github.com/gatework/netops-cli/internal/netops"
	"github.com/gatework/netops/v2/operator"
)

const catalogPageSize = 25

// catalogRow is the lightweight entry point for both people and agents.
// An exact operation ID retrieves the unsummarized wire contract.
type catalogRow struct {
	ID          string `json:"id"`
	Module      string `json:"module"`
	Task        string `json:"task"`
	Description string `json:"description"`
	Effect      string `json:"effect"`
}

type visibleOperationsKey struct{}

// WithVisibleOperations snapshots the caller's descriptors for discovery.
func WithVisibleOperations(ctx context.Context, visible []operator.Operation) context.Context {
	return bindVisibleOperations(ctx, cloneOperations(visible))
}

// ProjectCatalog supplies an immutable request-local view. Avoid copying all
// schema trees for a page of summary rows. describe copies any returned contracts.
func bindVisibleOperations(ctx context.Context, visible []operator.Operation) context.Context {
	return context.WithValue(ctx, visibleOperationsKey{}, visible)
}

func catalogOperation(visible func() []operator.Operation) operator.Operation {
	text := input{"type": "string", "minLength": 1}
	fields := input{
		"operation": text, "module": text, "task": text,
		"limit":  input{"type": "integer", "minimum": 1, "maximum": 100, "default": catalogPageSize},
		"offset": input{"type": "integer", "minimum": 0, "maximum": maxQueryOffset, "default": 0},
		"full":   input{"type": "boolean", "description": "返回完整的 v1 目录；与筛选和分页互斥。"},
	}
	op := operator.Operation{ID: "netops.describe", Route: []string{"netops", "describe"}, Description: "按模块或业务任务查看操作索引，按操作 ID 查询详细契约", Effect: "read",
		InputSchema: input{"type": "object", "properties": fields, "additionalProperties": false,
			"if":   input{"anyOf": []any{input{"required": []string{"operation"}}, input{"required": []string{"full"}, "properties": input{"full": input{"const": true}}}}},
			"then": input{"maxProperties": 1}}, OutputSchema: descriptorSchema(),
		Invoke: func(ctx context.Context, args input) (input, error) {
			if ops, ok := ctx.Value(visibleOperationsKey{}).([]operator.Operation); ok {
				return describe(ops, args)
			}
			return describe(visible(), args)
		}}
	return op.WithCatalogScope(bindVisibleOperations)
}

func describe(ops []operator.Operation, args input) (input, error) {
	doc := newOutcome("describe").document()
	id := property(args, "operation")
	full, _ := args["full"].(bool)
	if full || id != "" {
		if len(args) != 1 {
			return nil, fmt.Errorf("%w: 具名详情与完整目录分别单独查询", operator.ErrArguments)
		}
		if full {
			doc["result"] = cloneOperations(ops)
			return doc, nil
		}
		item, err := lookup(ops, id)
		if err != nil {
			return nil, operator.ErrNotFound
		}
		doc["result"] = domain.CloneOperation(item)
		return doc, nil
	}
	limit, err := pageNumber(args, "limit", catalogPageSize, 1, 100)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", operator.ErrArguments, err)
	}
	offset, err := pageNumber(args, "offset", 0, 0, maxQueryOffset)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", operator.ErrArguments, err)
	}
	moduleFilter, taskFilter := property(args, "module"), property(args, "task")
	workflow, aliases := fabricTaskAliases(taskFilter)
	rows := make([]catalogRow, 0, len(ops))
	for _, op := range ops {
		module, rest, _ := strings.Cut(op.ID, ".")
		task, _, _ := strings.Cut(rest, ".")
		preferred := workflow != "" && op.ID == "fabric.workflow"
		matches := taskFilter == "" || taskFilter == task || preferred || module == "fabric" && slices.Contains(aliases, task)
		if moduleFilter != "" && moduleFilter != module || !matches {
			continue
		}
		description := op.Description
		if preferred {
			description = "task=" + workflow + "。" + description
		}
		rows = append(rows, catalogRow{ID: op.ID, Module: module, Task: task, Description: description, Effect: op.Effect})
	}
	slices.SortFunc(rows, func(a, b catalogRow) int {
		if workflow != "" && a.ID != b.ID {
			if a.ID == "fabric.workflow" {
				return -1
			}
			if b.ID == "fabric.workflow" {
				return 1
			}
		}
		return cmp.Compare(a.ID, b.ID)
	})
	total := len(rows)
	start := min(total, offset)
	end := min(total, start+limit)
	page := input{"offset": offset, "limit": limit, "total": total}
	if end < total {
		page["next_offset"] = end
	}
	doc["schema"] = "netops.describe.v2"
	doc["result"], doc["pagination"] = rows[start:end], page
	return doc, nil
}

func descriptorSchema() input {
	text := input{"type": "string"}
	props := input{"id": text, "usage": text, "description": text, "effect": text, "aliases": input{"type": "array", "items": text},
		"route": input{"type": []string{"array", "null"}, "items": text}, "input_schema": input{"type": "object"}, "output_schema": input{"type": "object"}}
	desc := input{"type": "object", "required": []string{"id", "description", "effect", "input_schema", "output_schema"}, "properties": props}
	rows := input{"type": "array", "items": input{"type": "object", "additionalProperties": false, "required": []string{"id", "module", "task", "description", "effect"},
		"properties": input{"id": text, "module": text, "task": text, "description": text, "effect": text}}}
	out := operator.WithResultSchema(input{"anyOf": []any{desc, input{"type": "array", "items": desc}, rows}})
	envelope, _ := out["properties"].(input)
	count := input{"type": "integer", "minimum": 0}
	envelope["pagination"] = input{"type": "object", "required": []string{"offset", "limit", "total"}, "properties": input{"offset": count, "limit": count, "total": count, "next_offset": count}}
	return out
}
