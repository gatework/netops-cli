package suite

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/term"
)

// The evidence command deliberately accepts only evidence provider operations.
// It cannot invoke arbitrary catalog entries, handoffs, plans or device changes.
func evidenceRoute(op operator.Operation) bool {
	module, action, _ := strings.Cut(op.ID, ".")
	if !slices.Contains([]string{"swtele", "fabric", "wireless", "baseline"}, module) {
		return false
	}
	switch action {
	case "collections", "members", "model", "current":
		return op.Effect == "read"
	case "reproject":
		return op.Effect == "read" && (module == "fabric" || module == "wireless")
	case "refresh":
		return op.Effect == "collect"
	}
	return false
}

func evidenceCommand() *cobra.Command {
	c := &cobra.Command{Use: "evidence 模块.操作", Short: "查看采集批次、成员和模型，或按选择器显式补采", GroupID: "network", Args: cobra.ExactArgs(1),
		Example: "  netops evidence fabric.collections --limit 5\n  netops evidence fabric.members --collection-id ID\n  netops evidence fabric.model --collection-id ID --device-key KEY --table nve_vnis\n  netops evidence wireless.reproject --collection-id ID --device-key KEY\n  netops evidence fabric.refresh --select id=leaf-a",
		RunE:    runEvidence}
	f := c.Flags()
	f.String("collection-id", "", "固定采集批次")
	f.String("device-key", "", "该批次中的设备键")
	f.String("table", "", "模型表名，见 describe 模块.model")
	f.String("before", "", "上一页返回的 next_before")
	f.Int("limit", 50, "每页条数，1 到 100")
	f.Int("offset", 0, "跳过的结果条数")
	f.Bool("all", false, "显式选择整个环境，仅限支持整网刷新的模块，SWTele 不支持")
	f.StringArray("dimension", nil, "查询或刷新指定采集维度，可重复")
	f.StringArray("select", nil, "刷新时必须显式选择设备，可重复")
	f.StringArray("exclude", nil, "从刷新范围排除设备，可重复")
	return c
}

func runEvidence(c *cobra.Command, args []string) error {
	op, err := lookup(followUpOperations(), args[0])
	if err != nil || !evidenceRoute(op) {
		return fmt.Errorf("%w: 仅支持业务模块的 current、collections、members、model、reproject 和 refresh", ncli.ErrUsage)
	}
	ncli.SetResultSchema(c, op.ID+".v1")
	registry, err := operator.NewRegistry([]operator.Operation{op})
	if err != nil {
		return err
	}
	fields := input{}
	f := c.Flags()
	for _, name := range []string{"environment", "collection-id", "device-key", "table", "before", "limit", "offset", "select", "exclude", "dimension"} {
		if !f.Changed(name) {
			continue
		}
		key := strings.ReplaceAll(name, "-", "_")
		switch name {
		case "limit", "offset":
			fields[key], err = f.GetInt(name)
		case "select", "exclude", "dimension":
			fields[key], err = f.GetStringArray(name)
		default:
			fields[key], err = f.GetString(name)
		}
		if err != nil {
			return err
		}
	}
	if all, _ := f.GetBool("all"); all {
		if op.ID == "swtele.refresh" || op.Effect != "collect" || f.Changed("select") {
			return ncli.WithIssue(ncli.ErrUsage, "all", "constraint")
		}
		fields["select"] = allManagementAddresses()
	}
	// This is a netops command. Resolve its suite environment once, before
	// handing off to a provider with potentially different local defaults.
	if !f.Changed("environment") {
		_, env, _, err := database(c.Context(), "")
		if err != nil {
			return err
		}
		fields["environment"] = env
	}
	doc, err := registry.Call(c.Context(), op.ID, fields, operator.Grants{"collect": op.Effect == "collect"})
	if errors.Is(err, operator.ErrArguments) {
		issue := operator.ErrorIssue(err)
		return ncli.WithIssue(fmt.Errorf("%w: %s 参数无效 %s，使用 netops describe %s 查看契约", ncli.ErrUsage, op.ID, issue.Field, op.ID), issue.Field, issue.Reason)
	}
	if err != nil {
		return err
	}
	if machine(c) {
		if err := writeOperation(c, doc); err != nil {
			return err
		}
		return reportedStatus(doc)
	}
	if err := renderEvidence(c, doc); err != nil {
		return err
	}
	return reportedStatus(doc)
}

// Select the full inventory without relying on a hostname or device label.
func allManagementAddresses() []string { return []string{"ip=0.0.0.0/0", "ip=::/0"} }

// Render only the provider's public projection. Structured results keep their native schema.
func renderEvidence(c *cobra.Command, doc input) error {
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	var v struct {
		Operation, Status string
		Result            input
		Issues            []struct{ Code string }
	}
	if err = json.Unmarshal(raw, &v); err != nil {
		return err
	}
	w := tabwriter.NewWriter(c.OutOrStdout(), 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, term.SingleLine(v.Operation), v.Status)
	for _, issue := range v.Issues {
		fmt.Fprintln(w, term.SingleLine(issue.Code))
	}
	var rows []input
	for _, key := range []string{"collections", "members", "rows"} {
		if list, ok := v.Result[key].([]any); ok {
			for _, val := range list {
				if row, ok := val.(input); ok {
					rows = append(rows, row)
				}
			}
			delete(v.Result, key)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(v.Result)) {
		if key != "observations" {
			fmt.Fprintln(w, term.SingleLine(key), " ", term.SingleLine(fmt.Sprint(v.Result[key])))
		}
	}
	headers := map[string]bool{}
	for _, row := range rows {
		for key := range row {
			headers[key] = true
		}
	}
	keys := slices.Sorted(maps.Keys(headers))
	if len(keys) > 0 {
		fmt.Fprintln(w, strings.Join(keys, "	"))
	}
	for _, row := range rows {
		var cells []string
		for _, key := range keys {
			value := "-"
			if v, ok := row[key]; ok {
				value = term.SingleLine(fmt.Sprint(v))
			}
			cells = append(cells, value)
		}
		fmt.Fprintln(w, strings.Join(cells, "	"))
	}
	return w.Flush()
}
