package suite

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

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
	case "controller.list", "controller.get", "ap.list", "ap.get", "radio.list", "bss.list",
		"client.list", "client.associations", "auth.sessions", "client.diagnose", "assessment.list", "risk.list", "risk.compare":
		return module == "wireless" && op.Effect == "read"
	case "reproject":
		return op.Effect == "read" && (module == "fabric" || module == "wireless")
	case "refresh":
		return op.Effect == "collect"
	}
	return false
}

func evidenceCommand() *cobra.Command {
	c := evidenceDeclaration()
	c.RunE = runEvidence
	return c
}

func evidenceDeclaration() *cobra.Command {
	c := &cobra.Command{Use: "evidence 模块.操作", Short: "查询批次、无线对象和风险，或按选择器显式补采", GroupID: "network", Args: cobra.ExactArgs(1),
		Example: "  netops evidence fabric.collections --limit 5\n  netops evidence fabric.members --collection-id ID\n  netops evidence fabric.model --collection-id ID --device-key KEY --table nve_vnis\n  netops evidence wireless.controller.list\n  netops evidence wireless.ap.list --collection-id ID --device-key KEY\n  netops evidence wireless.client.diagnose --collection-id ID --target 192.0.2.10\n  netops evidence wireless.risk.compare --before OLD --after NEW\n  netops evidence fabric.refresh --select id=leaf-a"}
	f := c.Flags()
	// Operator.CommandLine emits literal wire names such as collection_id.
	// Normalize these aliases to the hyphenated flags shown by --help.
	f.SetNormalizeFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		return pflag.NormalizedName(strings.ReplaceAll(name, "_", "-"))
	})
	f.String("collection-id", "", "固定采集批次")
	f.String("device-key", "", "该批次中的设备键")
	f.String("table", "", "模型表名，见 describe 模块.model")
	f.String("ap-key", "", "控制器内的 AP 关联键")
	f.Int("radio-id", 0, "射频编号，从 1 开始")
	f.String("target", "", "终端 IP 或 MAC，认证会话仅支持 MAC")
	f.Bool("weak", false, "筛选弱信号终端")
	f.String("rule", "", "巡检规则 ID")
	f.String("severity", "", "风险级别")
	f.String("before", "", "上一页的 next_before 或风险比较的较早批次 ID")
	f.String("after", "", "风险比较的较晚批次 ID")
	f.Int("limit", 50, "每页条数，1 到 100")
	f.Int("offset", 0, "跳过的结果条数")
	f.Bool("all", false, "显式选择整个环境，仅限支持整网刷新的模块，SWTele 不支持")
	f.StringArray("dimension", nil, "查询或刷新指定采集维度，可重复")
	f.StringArray("select", nil, "刷新时必须显式选择设备，可重复")
	f.StringArray("exclude", nil, "从刷新范围排除设备，可重复")
	return c
}

// bindEvidenceReads captures the actual CLI flag types in the SDK's immutable
// argv renderer. Keep the native read handler and its narrower wire contract.
func bindEvidenceReads(ops []operator.Operation) {
	root := &cobra.Command{Use: "netops"}
	root.PersistentFlags().String("environment", "", "")
	cmd := evidenceDeclaration()
	root.AddCommand(cmd)
	for i, source := range ops {
		if !evidenceRoute(source) {
			continue
		}
		if strings.HasPrefix(source.ID, "wireless.") && strings.Count(source.ID, ".") == 2 {
			props, _ := source.InputSchema["properties"].(input)
			flags := slices.DeleteFunc(slices.Sorted(maps.Keys(props)), func(key string) bool { return key == "environment" })
			route := operator.Route{Path: "evidence", Action: source.ID, Effect: source.Effect,
				Fixed: []string{source.ID}, Flags: strings.Join(flags, " ")}
			bound, err := operator.BindRoute(cmd, nil, route)
			if err != nil {
				panic(err) // Internal catalog and CLI declarations disagree.
			}
			bound.ID, bound.Description, bound.Invoke = source.ID, source.Description, source.Invoke
			bound.InputSchema, bound.OutputSchema = source.InputSchema, source.OutputSchema
			ops[i] = bound
		}
		ops[i].Route = []string{"netops", "evidence", source.ID}
		ops[i].Usage = strings.Join(ops[i].Route, " ")
	}
}

func runEvidence(c *cobra.Command, args []string) error {
	op, err := lookup(followUpOperations(), args[0])
	if err != nil || !evidenceRoute(op) {
		return fmt.Errorf("%w: 仅支持证据查询、无线对象与风险查询、显式补采", ncli.ErrUsage)
	}
	ncli.SetResultSchema(c, op.ID+".v1")
	registry, err := operator.NewRegistry([]operator.Operation{op})
	if err != nil {
		return err
	}
	fields := input{}
	f := c.Flags()
	for _, name := range []string{"environment", "collection-id", "device-key", "table", "before", "limit", "offset", "select", "exclude", "dimension", "ap-key", "radio-id", "target", "weak", "rule", "severity", "after"} {
		if !f.Changed(name) {
			continue
		}
		key := strings.ReplaceAll(name, "-", "_")
		switch name {
		case "weak":
			fields[key], err = f.GetBool(name)
		case "limit", "offset", "radio-id":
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
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err = decoder.Decode(&v); err != nil {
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
	if next, ok := v.Result["next_offset"].(json.Number); ok && next != "0" {
		fmt.Fprintln(w, "下一页 --offset", next)
	}
	return w.Flush()
}
