package suite

import (
	"context"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	fabricop "github.com/gatework/fabric/operator"
	"github.com/gatework/netops/v2/assess"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
	store "github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

// Comparison retains the IDs of both evaluations even for an empty diff.
type Comparison struct {
	BeforeEvaluation string              `json:"before_evaluation_id,omitempty"`
	AfterEvaluation  string              `json:"after_evaluation_id,omitempty"`
	Environment      string              `json:"environment"`
	Module           string              `json:"module"`
	Before           string              `json:"before"`
	After            string              `json:"after"`
	Changes          []assess.Transition `json:"changes"`
}

// Compare checks two exact private evaluations, never the latest run or the
// current inventory. The observation timestamps determine comparability.
func Compare(ctx context.Context, environment, module, before, after string) (Comparison, error) {
	return compareEvaluations(ctx, Comparison{Environment: environment, Module: module, Before: before, After: after})
}

func compareEvaluations(ctx context.Context, q Comparison) (Comparison, error) {
	environment, module, before, after := q.Environment, q.Module, q.Before, q.After
	if (q.BeforeEvaluation == "") != (q.AfterEvaluation == "") {
		return Comparison{}, fmt.Errorf("%w: 评估 ID 须成对指定", ncli.ErrUsage)
	}
	if (module != "wireless" && module != "baseline" && module != "fabric" && module != "swtele") || before == "" || after == "" || before == after && q.BeforeEvaluation == q.AfterEvaluation {
		return Comparison{}, fmt.Errorf("%w: 请指定 baseline、fabric、swtele 或 wireless 以及两个不同的采集 ID", ncli.ErrUsage)
	}
	if operator.DeviceAuthorization(ctx) != nil {
		return Comparison{}, errors.New("compare: full source access required")
	}
	_, name, path, err := database(ctx, environment)
	if err != nil {
		return Comparison{}, err
	}
	q.Environment = name
	if module == "fabric" {
		q.Changes, err = fabricop.CompareOutcomes(ctx, path, name, before, after, q.BeforeEvaluation, q.AfterEvaluation)
		if err != nil {
			return Comparison{}, err
		}
		return q, nil
	}
	read := func(id, version string) ([]assess.Observation, error) {
		return store.EvaluatedOutcomes(ctx, path, store.CollectionRef{Environment: name, Module: module, ID: id}, version, nil)
	}
	a, err := read(before, q.BeforeEvaluation)
	if err != nil {
		return Comparison{}, fmt.Errorf("读取较早批次的对象评估: %w", err)
	}
	b, err := read(after, q.AfterEvaluation)
	if err != nil {
		return Comparison{}, fmt.Errorf("读取较晚批次的对象评估: %w", err)
	}
	q.Changes = assess.Compare(a, b)
	return q, nil
}

func (r Comparison) document() input {
	t := newOutcome("compare")
	for _, v := range r.Changes {
		if v.State == "new" || v.State == "persistent" {
			t.status = "findings"
		}
		if v.State == "incomparable" {
			t.gap(v.Reason)
		}
	}
	doc := t.document()
	doc["result"] = r
	doc["evidence"] = []string{r.Before, r.After}
	return doc
}

func compareOperation() operator.Operation {
	// Keep the published module vocabulary independent of private retention
	// namespaces. A point-query receipt has no pair of evaluations.
	modules := []string{"baseline", "fabric", "swtele", "wireless"}
	props := input{"environment": environmentInput(), "module": input{"type": "string", "enum": modules}}
	for _, k := range []string{"before", "after", "before_evaluation_id", "after_evaluation_id"} {
		props[k] = input{"type": "string", "minLength": 1, "maxLength": 160}
	}
	return operator.Operation{ID: "netops.compare", Route: []string{"netops", "compare"}, Usage: "netops compare MODULE BEFORE AFTER", Description: "比较同一业务模块两次固定评估中的对象状态变化", Effect: "read",
		InputSchema:  input{"type": "object", "properties": props, "required": []string{"module", "before", "after"}, "additionalProperties": false},
		OutputSchema: taskSchema(operator.ResultSchemaFor[Comparison]()),
		Invoke: func(ctx context.Context, in input) (input, error) {
			r, err := compareEvaluations(ctx, Comparison{Environment: property(in, "environment"), Module: property(in, "module"), Before: property(in, "before"), After: property(in, "after"), BeforeEvaluation: property(in, "before_evaluation_id"), AfterEvaluation: property(in, "after_evaluation_id")})
			if err != nil {
				return nil, err
			}
			return r.document(), nil
		}}
}

func compareCommand() *cobra.Command {
	var beforeID, afterID string
	c := &cobra.Command{Use: "compare (baseline|wireless|fabric|swtele) BEFORE AFTER", Short: "对比两次评估中同一设备、规则和对象的变化", GroupID: "network", Args: cobra.ExactArgs(3), RunE: func(c *cobra.Command, args []string) error {
		env, _ := c.Flags().GetString("environment")
		result, err := compareEvaluations(c.Context(), Comparison{Environment: env, Module: args[0], Before: args[1], After: args[2], BeforeEvaluation: beforeID, AfterEvaluation: afterID})
		if err != nil {
			return err
		}
		doc := result.document()
		if machine(c) {
			if err := writeOperation(c, doc); err != nil {
				return err
			}
		} else {
			w := c.OutOrStdout()
			if _, err := fmt.Fprintln(w, term.SingleLine(fmt.Sprintf("%s  %s → %s  %d 项", result.Module, result.Before, result.After, len(result.Changes)))); err != nil {
				return err
			}
			for _, v := range result.Changes {
				o := v.After
				if o == nil {
					o = v.Before
				}
				if _, err := fmt.Fprintln(w, term.SingleLine(fmt.Sprintf("%s  %s  %s  %s  %s", v.State, o.DeviceKey, o.Rule, o.Subject, v.Reason))); err != nil {
					return err
				}
			}
		}
		return reportedStatus(doc)
	}}
	c.Flags().StringVar(&beforeID, "before-evaluation-id", "", "前一批次的评估 ID")
	c.Flags().StringVar(&afterID, "after-evaluation-id", "", "后一批次的评估 ID")
	ncli.SetResultSchema(c, "netops.compare.v1")
	return c
}
