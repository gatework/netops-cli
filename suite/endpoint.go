package suite

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/gatework/netops-cli/internal/netops"
	"github.com/gatework/netops/v2/operator"
)

// ForEnvironment lists NetOps tasks for one HTTP deployment. All environment
// resolution is owned by the server. File operations return a CLI handoff.
func ForEnvironment(environment, _ string) []operator.Operation {
	var ops []operator.Operation
	for _, op := range assistantCatalog() {
		if !strings.HasPrefix(op.ID, "netops.") {
			continue
		}
		if op.ID == "netops.describe" {
			op = catalogOperation(func() []operator.Operation { return ops })
		}
		ops = append(ops, boundOperation(op, environment))
	}
	bound := operator.BindManagedChange(managedAccess(ops), "netops", environment, func(ctx context.Context, argv []string, out, diagnostics io.Writer) int {
		return netops.RunOperation(netops.WithOperatorEnvironment(ctx, environment), argv, out, diagnostics)
	})
	return cloneOperations(bound)
}

func boundOperation(op operator.Operation, environment string) operator.Operation {
	schema := maps.Clone(op.InputSchema)
	fields, _ := schema["properties"].(input)
	fields = maps.Clone(fields)
	_, acceptsEnvironment := fields["environment"]
	delete(fields, "environment")
	schema["properties"] = fields
	op.InputSchema = schema
	if op.Effect == "operator_cli" {
		// Keep the environment flag before any positional argument terminator.
		at := slices.Index(op.Route, "--")
		if at < 0 {
			at = len(op.Route)
		}
		op.Route = slices.Insert(slices.Clone(op.Route), at, "--environment", cmp.Or(environment, "default"))
		op.Usage = strings.Join(op.Route, " ")
	}
	original := op.Invoke
	op.Invoke = func(ctx context.Context, args input) (input, error) {
		for field := range args {
			if _, ok := fields[field]; !ok {
				return nil, fmt.Errorf("%s: unknown argument %q", op.ID, field)
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if op.Effect == "operator_cli" {
			return operator.HandoffWithArguments(op, args), nil
		}
		if acceptsEnvironment {
			args = maps.Clone(args)
			if args == nil {
				args = input{}
			}
			args["environment"] = cmp.Or(environment, "default")
		}
		return original(netops.WithOperatorEnvironment(ctx, environment), args)
	}
	return op
}
