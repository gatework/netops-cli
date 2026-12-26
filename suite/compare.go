package suite

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/assess"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/operator"
	store "github.com/gatework/netops/store/environment"
	"github.com/gatework/netops/term"
)

// Comparison retains the IDs of both evaluations even for an empty diff.
type Comparison struct {
	Environment string              `json:"environment"`
	Module      string              `json:"module"`
	Before      string              `json:"before"`
	After       string              `json:"after"`
	Changes     []assess.Transition `json:"changes"`
}

// Compare checks two exact private evaluations, never the latest run or the
// current inventory. The observation timestamps determine comparability.
func Compare(ctx context.Context, environment, module, before, after string) (Comparison, error) {
	if (module != "wireless" && module != "baseline") || before == "" || after == "" || before == after {
		return Comparison{}, fmt.Errorf("%w: 请指定 baseline 或 wireless 以及两个不同的采集 ID", ncli.ErrUsage)
	}
	if operator.DeviceAuthorization(ctx) != nil {
		return Comparison{}, errors.New("compare: full source access required")
	}
	_, name, path, err := database(ctx, environment)
	if err != nil {
		return Comparison{}, err
	}
	read := func(id string) ([]assess.Observation, error) {
		return store.Outcomes(ctx, path, store.CollectionRef{Environment: name, Module: module, ID: id})
	}
	a, err := read(before)
	if err != nil {
		return Comparison{}, fmt.Errorf("读取较早批次的对象评估: %w", err)
	}
	b, err := read(after)
	if err != nil {
		return Comparison{}, fmt.Errorf("读取较晚批次的对象评估: %w", err)
	}
	return Comparison{Environment: name, Module: module, Before: before, After: after, Changes: assess.Compare(a, b)}, nil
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

func compareCommand() *cobra.Command {
	c := &cobra.Command{Use: "compare (baseline|wireless) BEFORE AFTER", Short: "对比两次评估中同一设备、规则和对象的变化", GroupID: "network", Args: cobra.ExactArgs(3), RunE: func(c *cobra.Command, args []string) error {
		env, _ := c.Flags().GetString("environment")
		result, err := Compare(c.Context(), env, args[0], args[1], args[2])
		if err != nil {
			return err
		}
		doc := result.document()
		if machine(c) {
			if err := json.NewEncoder(c.OutOrStdout()).Encode(doc); err != nil {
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
	ncli.SetResultSchema(c, "netops.compare.v1")
	return c
}
